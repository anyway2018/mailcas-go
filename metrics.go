package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// durationBucketsMS 是成功登录耗时的直方图分桶边界（毫秒），上界为 +Inf。
// 覆盖从亚秒到慢查询的常见区间，便于观察 P50 / P90 / P99 分位数。
// 分桶基于「成功登录」的整链路耗时：CAS 校验 + 邮箱映射 + 换取 login_url。
var durationBucketsMS = []float64{50, 100, 200, 400, 800, 1500, 3000, 5000, 10000}

// knownStages 是已知失败环节，初始化时预置以保证 /metrics 输出稳定
// （即使计数为 0 也输出，避免告警规则因指标缺失而无法计算 rate）。
// 认证环节的实际取值来自 Authenticator.Name()，当前 AUTH_PROVIDER=cas 即 "cas"。
var knownStages = []string{"cas", "resolve", "get_login_url"}

// metrics 以原子计数记录关键运行指标，供 Prometheus 抓取与告警。
// 只记录聚合计数，绝不包含 uid、邮箱、token 等任何个体或敏感信息。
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
}

func newMetrics() *metrics {
	m := &metrics{
		buckets:  make([]atomic.Int64, len(durationBucketsMS)+1),
		failures: make(map[string]*atomic.Int64, len(knownStages)),
	}
	for _, s := range knownStages {
		m.failures[s] = &atomic.Int64{}
	}
	return m
}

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

	fmt.Fprintf(w, "# HELP mailcas_build_info 构建版本信息\n")
	fmt.Fprintf(w, "# TYPE mailcas_build_info gauge\n")
	fmt.Fprintf(w, "mailcas_build_info{version=%s,commit=%s} 1\n", promLabel(version), promLabel(commit))
}

// stages 返回需输出的环节名：已知环节按固定顺序在前，动态新增的按字典序在后。
func (m *metrics) stages() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]string, 0, len(m.failures))
	seen := make(map[string]bool, len(m.failures))
	for _, s := range knownStages {
		if _, ok := m.failures[s]; ok {
			out = append(out, s)
			seen[s] = true
		}
	}
	extra := make([]string, 0, len(m.failures))
	for s := range m.failures {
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
