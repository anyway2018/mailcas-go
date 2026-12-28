package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestMetricsKnownStagesAlwaysPresent 验证已知环节即使计数为 0 也始终输出，
// 保证告警规则（如 rate(mailcas_sso_failure_total{stage="cas"}[5m])）不会因指标缺失而失效。
func TestMetricsKnownStagesAlwaysPresent(t *testing.T) {
	m := newMetrics()
	rec := httptest.NewRecorder()
	m.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	for _, stage := range knownStages {
		want := `mailcas_sso_failure_total{stage="` + stage + `"} 0`
		if !strings.Contains(body, want) {
			t.Errorf("已知环节 %q 应始终输出（含 0 值），实际缺失: %s", stage, want)
		}
	}
}

// TestMetricsUnknownStageNotDropped 验证未知环节不会被静默丢弃。
//
// 背景：早期实现用硬编码 switch 记录三个固定环节，接入新认证协议后
// incFailure(Authenticator.Name()) 传入未知 stage 会被静默丢弃，
// 导致告警漏报且极难排查。现改为动态记录，本测试固化该行为。
func TestMetricsUnknownStageNotDropped(t *testing.T) {
	m := newMetrics()
	m.incFailure("oidc")
	m.incFailure("oidc")
	m.incFailure("cas")

	if got := m.failureCount("oidc"); got != 2 {
		t.Fatalf("未知环节计数应为 2，实际 %d", got)
	}
	if got := m.failureCount("cas"); got != 1 {
		t.Fatalf("cas 计数应为 1，实际 %d", got)
	}

	rec := httptest.NewRecorder()
	m.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	if !strings.Contains(body, `mailcas_sso_failure_total{stage="oidc"} 2`) {
		t.Errorf("未知环节应出现在 /metrics 输出中，实际:\n%s", body)
	}
	// 已知环节必须仍按固定顺序在前，保证输出稳定
	casIdx := strings.Index(body, `stage="cas"`)
	oidcIdx := strings.Index(body, `stage="oidc"`)
	if casIdx < 0 || oidcIdx < 0 || casIdx > oidcIdx {
		t.Errorf("已知环节应排在动态环节之前，cas=%d oidc=%d", casIdx, oidcIdx)
	}
}

// TestMetricsEmptyStageIgnored 验证空环节名不会被记录（避免污染指标）。
func TestMetricsEmptyStageIgnored(t *testing.T) {
	m := newMetrics()
	m.incFailure("")

	rec := httptest.NewRecorder()
	m.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	if strings.Contains(body, `stage=""`) {
		t.Errorf("空环节名不得出现在输出中，实际:\n%s", body)
	}
}

// TestMetricsStageLabelEscaped 验证环节名含特殊字符时按 Prometheus 规范转义，
// 避免输出非法文本格式导致抓取失败。
func TestMetricsStageLabelEscaped(t *testing.T) {
	m := newMetrics()
	m.incFailure(`weird"stage`)

	rec := httptest.NewRecorder()
	m.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	if !strings.Contains(body, `stage="weird\"stage"`) {
		t.Errorf("环节名应按规范转义双引号，实际:\n%s", body)
	}
}
