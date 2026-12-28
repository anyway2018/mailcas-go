package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
)

// durationBucketsMS 是成功登录耗时的直方图分桶边界（毫秒），上界为 +Inf。
// 覆盖从亚秒到慢查询的常见区间，便于观察 P50 / P90 / P99 分位数。
// 分桶基于「成功登录」的整链路耗时：CAS 校验 + 邮箱映射 + 换取 login_url。
var durationBucketsMS = []float64{50, 100, 200, 400, 800, 1500, 3000, 5000, 10000}

// metrics 以原子计数记录关键运行指标，供 Prometheus 抓取与告警。
// 只记录聚合计数，绝不包含 uid、邮箱、token 等任何个体或敏感信息。
type metrics struct {
	success     atomic.Int64
	casFail     atomic.Int64
	resolveFail atomic.Int64
	exmailFail  atomic.Int64
	rejected    atomic.Int64 // 被限流拒绝的请求数

	durationMS    atomic.Int64   // 成功请求的累计耗时（毫秒），用于平均值
	durationCount atomic.Int64   // 成功请求总数
	buckets       []atomic.Int64 // 耗时直方图分桶累计计数（含 +Inf）
}

func newMetrics() *metrics {
	return &metrics{buckets: make([]atomic.Int64, len(durationBucketsMS)+1)}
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

func (m *metrics) incFailure(stage string) {
	switch stage {
	case "cas":
		m.casFail.Add(1)
	case "resolve":
		m.resolveFail.Add(1)
	case "get_login_url":
		m.exmailFail.Add(1)
	}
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
	fmt.Fprintf(w, "mailcas_sso_failure_total{stage=\"cas\"} %d\n", m.casFail.Load())
	fmt.Fprintf(w, "mailcas_sso_failure_total{stage=\"resolve\"} %d\n", m.resolveFail.Load())
	fmt.Fprintf(w, "mailcas_sso_failure_total{stage=\"get_login_url\"} %d\n", m.exmailFail.Load())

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
