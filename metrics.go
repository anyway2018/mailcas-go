package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// durationBucketsMS 是耗时的直方图分桶边界（毫秒），上界为 +Inf。
// 覆盖从亚秒到慢查询的常见区间，便于观察 P50 / P90 / P99 分位数。
var durationBucketsMS = []float64{50, 100, 200, 400, 800, 1500, 3000, 5000, 10000}

// knownStages 是已知失败环节，初始化时预置以保证 /metrics 输出稳定
// （即使计数为 0 也输出，避免告警规则因指标缺失而无法计算 rate）。
// 认证环节的实际取值来自 Authenticator.Name()，当前 AUTH_PROVIDER=cas 即 "cas"。
var knownStages = []string{"cas", "resolve", "get_login_url"}

// knownDurationStages 是分环节耗时指标的已知环节名（固定顺序输出）。
// 与失败环节不同，这里用「逻辑环节名」而非实现名：
// 无论认证协议是 CAS 还是将来的 OIDC，认证环节都记为 authenticate，
// 这样耗时分位数曲线不会因切换认证协议而断档。
var knownDurationStages = []string{"authenticate", "resolve", "get_login_url"}

// stageHist 是单个环节的耗时直方图。
type stageHist struct {
	buckets []atomic.Int64
	sum     atomic.Int64
	count   atomic.Int64
}

func newStageHist() *stageHist {
	return &stageHist{buckets: make([]atomic.Int64, len(durationBucketsMS)+1)}
}

func (h *stageHist) observe(ms int64) {
	idx := len(durationBucketsMS) // 默认 +Inf 桶
	for i, upper := range durationBucketsMS {
		if float64(ms) <= upper {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
	h.sum.Add(ms)
	h.count.Add(1)
}

// metrics 以原子计数记录关键运行指标，供 Prometheus 抓取与告警。
// 只记录聚合计数，绝不包含 uid、邮箱、token、客户端 IP 等任何个体或敏感信息。
type metrics struct {
	success  atomic.Int64
	rejected atomic.Int64 // 被限流拒绝的请求数

	durationMS    atomic.Int64   // 成功请求的累计耗时（毫秒）
	durationCount atomic.Int64   // 成功请求总数
	buckets       []atomic.Int64 // 耗时直方图分桶累计计数（含 +Inf）

	// failures 按环节名记录失败次数。使用 map 而非固定字段，是为了避免
	// 接入新认证协议/新目标后 incFailure 收到未知 stage 时被静默丢弃——
	// 那会导致告警漏报且极难排查。
	mu       sync.Mutex
	failures map[string]*atomic.Int64

	// stageHists 按环节记录耗时直方图，用于定位「整链路慢到底慢在哪一环」。
	// 同样使用 map，避免新环节被静默丢弃。
	stageHists map[string]*stageHist

	// limiter 仅用于把限流器内部的淘汰计数暴露到 /metrics（只读引用，不改状态）。
	limiter *rateLimiter
}

func newMetrics() *metrics {
	m := &metrics{
		buckets:    make([]atomic.Int64, len(durationBucketsMS)+1),
		failures:   make(map[string]*atomic.Int64, len(knownStages)),
		stageHists: make(map[string]*stageHist, len(knownDurationStages)),
	}
	for _, s := range knownStages {
		m.failures[s] = &atomic.Int64{}
	}
	for _, s := range knownDurationStages {
		m.stageHists[s] = newStageHist()
	}
	return m
}

// setLimiter 绑定限流器，供 /metrics 输出其淘汰计数。
func (m *metrics) setLimiter(rl *rateLimiter) { m.limiter = rl }

func (m *metrics) incSuccess(elapsedMS int64) {
	m.success.Add(1)
	m.durationMS.Add(elapsedMS)
	m.durationCount.Add(1)
	m.observeDuration(elapsedMS)
}

// observeDuration 把耗时归入直方图分桶（累计计数，含 +Inf 兜底桶）。
func (m *metrics) observeDuration(elapsedMS int64) {
	// 找到第一个 >= elapsedMS 的桶上界；找不到则落入 +Inf 兜底桶。
	idx := len(durationBucketsMS) // 默认 +Inf 桶
	for i, upper := range durationBucketsMS {
		if float64(elapsedMS) <= upper {
			idx = i
			break
		}
	}
	m.buckets[idx].Add(1)
}

// observeStage 记录指定环节的耗时（毫秒）。未知环节会动态新增，不会被丢弃。
func (m *metrics) observeStage(stage string, elapsedMS int64) {
	if stage == "" || elapsedMS < 0 {
		return
	}
	m.mu.Lock()
	h, ok := m.stageHists[stage]
	if !ok {
		h = newStageHist()
		m.stageHists[stage] = h
	}
	m.mu.Unlock()
	h.observe(elapsedMS)
}

// incFailure 记录指定环节的失败次数。
// stage 由调用方传入（认证环节取 Authenticator.Name()），未知 stage 会动态新增，
// 不会被丢弃，保证新协议接入后告警规则仍能覆盖。
func (m *metrics) incFailure(stage string) {
	if stage == "" {
		return
	}
	m.mu.Lock()
	c, ok := m.failures[stage]
	if !ok {
		c = &atomic.Int64{}
		m.failures[stage] = c
	}
	m.mu.Unlock()
	c.Add(1)
}

// incRejected 记录被限流拒绝的请求数。
func (m *metrics) incRejected() {
	m.rejected.Add(1)
}

// handleMetrics 输出 Prometheus 文本格式指标。
// 与 handleHealthz 一致，仅响应 GET / HEAD，其余方法返回 405。
func (m *metrics) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	fmt.Fprintf(w, "# HELP mailcas_sso_success_total 成功单点登录次数\n")
	fmt.Fprintf(w, "# TYPE mailcas_sso_success_total counter\n")
	fmt.Fprintf(w, "mailcas_sso_success_total %d\n", m.success.Load())

	fmt.Fprintf(w, "# HELP mailcas_sso_failure_total 各环节失败次数\n")
	fmt.Fprintf(w, "# TYPE mailcas_sso_failure_total counter\n")
	// 先按已知环节固定顺序输出（保证输出稳定、告警规则可预期），
	// 再把运行期动态出现的环节（如新认证协议）按字典序追加输出。
	for _, stage := range m.stages() {
		fmt.Fprintf(w, "mailcas_sso_failure_total{stage=%s} %d\n", promLabel(stage), m.failureCount(stage))
	}

	fmt.Fprintf(w, "# HELP mailcas_sso_rejected_total 被限流拒绝的请求数\n")
	fmt.Fprintf(w, "# TYPE mailcas_sso_rejected_total counter\n")
	fmt.Fprintf(w, "mailcas_sso_rejected_total %d\n", m.rejected.Load())

	// 限流器桶表淘汰计数：持续增长说明来源 IP 数量超过 RATE_LIMIT_MAX_IPS，
	// 需评估调大该值或确认存在伪造/扫描流量。
	var evicted int64
	if m.limiter != nil {
		evicted = m.limiter.evicted.Load()
	}
	fmt.Fprintf(w, "# HELP mailcas_sso_limiter_evicted_total 限流器因跟踪 IP 数达上限而淘汰的桶数\n")
	fmt.Fprintf(w, "# TYPE mailcas_sso_limiter_evicted_total counter\n")
	fmt.Fprintf(w, "mailcas_sso_limiter_evicted_total %d\n", evicted)

	// 耗时直方图：histogram 类型，sum/count + 分桶（含 +Inf）
	fmt.Fprintf(w, "# HELP mailcas_sso_duration_ms 成功登录整链路耗时（毫秒）\n")
	fmt.Fprintf(w, "# TYPE mailcas_sso_duration_ms histogram\n")
	cumulative := int64(0)
	for i, upper := range durationBucketsMS {
		cumulative += m.buckets[i].Load()
		fmt.Fprintf(w, "mailcas_sso_duration_ms_bucket{le=\"%g\"} %d\n", upper, cumulative)
	}
	cumulative += m.buckets[len(durationBucketsMS)].Load()
	fmt.Fprintf(w, "mailcas_sso_duration_ms_bucket{le=\"+Inf\"} %d\n", cumulative)
	fmt.Fprintf(w, "mailcas_sso_duration_ms_sum %d\n", m.durationMS.Load())
	fmt.Fprintf(w, "mailcas_sso_duration_ms_count %d\n", m.durationCount.Load())

	// 分环节耗时直方图：用于定位整链路慢在哪一环。
	fmt.Fprintf(w, "# HELP mailcas_sso_stage_duration_ms 各环节耗时（毫秒），含成功与失败请求\n")
	fmt.Fprintf(w, "# TYPE mailcas_sso_stage_duration_ms histogram\n")
	for _, stage := range m.durationStages() {
		h := m.stageHist(stage)
		if h == nil {
			continue
		}
		cum := int64(0)
		for i, upper := range durationBucketsMS {
			cum += h.buckets[i].Load()
			fmt.Fprintf(w, "mailcas_sso_stage_duration_ms_bucket{stage=%s,le=\"%g\"} %d\n", promLabel(stage), upper, cum)
		}
		cum += h.buckets[len(durationBucketsMS)].Load()
		fmt.Fprintf(w, "mailcas_sso_stage_duration_ms_bucket{stage=%s,le=\"+Inf\"} %d\n", promLabel(stage), cum)
		fmt.Fprintf(w, "mailcas_sso_stage_duration_ms_sum{stage=%s} %d\n", promLabel(stage), h.sum.Load())
		fmt.Fprintf(w, "mailcas_sso_stage_duration_ms_count{stage=%s} %d\n", promLabel(stage), h.count.Load())
	}

	fmt.Fprintf(w, "# HELP mailcas_build_info 构建版本信息\n")
	fmt.Fprintf(w, "# TYPE mailcas_build_info gauge\n")
	fmt.Fprintf(w, "mailcas_build_info{version=%s,commit=%s} 1\n", promLabel(version), promLabel(commit))
}

// stages 返回需输出的环节名：已知环节按固定顺序在前，动态新增的按字典序在后。
func (m *metrics) stages() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return orderedKeys(m.failures, knownStages)
}

// durationStages 返回需输出耗时直方图的环节名：已知环节固定顺序在前，动态新增按字典序在后。
func (m *metrics) durationStages() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return orderedKeys(m.stageHists, knownDurationStages)
}

// orderedKeys 按「已知项固定顺序在前、动态项字典序在后」返回 keys 列表。
// 调用方必须已持有 m.mu。
func orderedKeys[V any](m map[string]V, known []string) []string {
	out := make([]string, 0, len(m))
	seen := make(map[string]bool, len(m))
	for _, s := range known {
		if _, ok := m[s]; ok {
			out = append(out, s)
			seen[s] = true
		}
	}
	extra := make([]string, 0, len(m))
	for s := range m {
		if !seen[s] {
			extra = append(extra, s)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

// failureCount 读取指定环节的失败次数，未知环节返回 0。
func (m *metrics) failureCount(stage string) int64 {
	m.mu.Lock()
	c, ok := m.failures[stage]
	m.mu.Unlock()
	if !ok {
		return 0
	}
	return c.Load()
}

// stageHist 读取指定环节的耗时直方图，未知环节返回 nil。
func (m *metrics) stageHist(stage string) *stageHist {
	m.mu.Lock()
	h := m.stageHists[stage]
	m.mu.Unlock()
	return h
}

// promLabel 按 Prometheus 文本格式规范转义 label 值：
// 反斜杠、双引号、换行分别转义为 \\、\"、\n。
// 相比直接用 %q，这里只做 Prometheus 认可的三类转义，
// 避免 version/commit 含特殊字符时产生不符合规范的输出。
func promLabel(v string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range v {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
