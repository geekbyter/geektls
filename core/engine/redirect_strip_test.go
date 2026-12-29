package engine

// 重定向跨域敏感头剥离的回归（与 net/http 的 shouldCopyHeaderOnRedirect 同规则）。
// 此前引擎把调用方显式给的 Authorization / Cookie 原样带到每一跳：目标站点
// 只需回一个 3xx，就能收到发给原站的凭据。

import (
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return u
}

func TestStripSensitiveOnRedirect(t *testing.T) {
	hdrs := [][2]string{
		{"Authorization", "Bearer secret"},
		{"Cookie", "sid=abc"},
		{"cookie2", "x=1"},
		{"WWW-Authenticate", "Basic"},
		{"Accept", "*/*"},
		{"X-Trace", "keep-me"},
	}
	sensitive := map[string]int{"authorization": 1, "cookie": 1, "cookie2": 1, "www-authenticate": 1}

	cases := []struct {
		name    string
		initial string
		dest    string
		// wantKept：期望保留的头名（大小写不敏感）数量与具体项
		wantStripped bool
	}{
		{"same host", "https://a.com/x", "https://a.com/y", false},
		{"same host different scheme/port", "https://a.com/x", "http://a.com:8080/y", false},
		{"subdomain keeps", "https://a.com/x", "https://sub.a.com/y", false},
		{"deep subdomain keeps", "https://a.com/x", "https://a.b.a.com/y", false},
		{"parent strips", "https://sub.a.com/x", "https://a.com/y", true},
		{"sibling strips", "https://a.com/x", "https://b.com/y", true},
		{"suffix trick must not match", "https://a.com/x", "https://not-a.com/y", true},
		{"suffix trick (evil prefix) must not match", "https://a.com/x", "https://evila.com/y", true},
		{"ip literal different", "https://10.0.0.1/x", "https://10.0.0.2/y", true},
		{"ipv6 to hostname", "https://[::1]/x", "https://a.com/y", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := stripSensitiveOnRedirect(hdrs, mustURL(t, tc.initial), mustURL(t, tc.dest))
			var keptSensitive, keptOther int
			for _, kv := range got {
				if _, s := sensitive[lower(kv[0])]; s {
					keptSensitive++
				} else {
					keptOther++
				}
			}
			if tc.wantStripped {
				if keptSensitive != 0 {
					t.Errorf("敏感头未被剥离：仍保留 %d 个（%v）", keptSensitive, got)
				}
				if keptOther != 2 {
					t.Errorf("非敏感头应全部保留（2 个），得到 %d（%v）", keptOther, got)
				}
			} else if keptSensitive != 4 || keptOther != 2 {
				t.Errorf("同域/子域应保留全部 6 个头，得到 %d 个敏感 + %d 个其它（%v）",
					keptSensitive, keptOther, got)
			}
		})
	}
}

func TestStripSensitiveOnRedirectEmptyAndNil(t *testing.T) {
	if got := stripSensitiveOnRedirect(nil, mustURL(t, "https://a.com/"), mustURL(t, "https://b.com/")); got != nil {
		t.Errorf("nil headers should stay nil, got %v", got)
	}
	if got := stripSensitiveOnRedirect([][2]string{}, mustURL(t, "https://a.com/"), mustURL(t, "https://b.com/")); len(got) != 0 {
		t.Errorf("empty headers should stay empty, got %v", got)
	}
	// 目标 URL 为 nil（解析失败的极端形态）不得 panic：按"不同域"处理（保守剥离）。
	got := stripSensitiveOnRedirect([][2]string{{"authorization", "x"}}, mustURL(t, "https://a.com/"), nil)
	if len(got) != 0 {
		t.Errorf("nil dest should strip, got %v", got)
	}
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if 'A' <= b[i] && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

func TestIsDomainOrSubdomain(t *testing.T) {
	yes := [][2]string{
		{"a.com", "a.com"},
		{"sub.a.com", "a.com"},
		{"a.b.a.com", "a.com"},
		{"::1", "::1"}, // 同一 IPv6 字面量 = 精确匹配
	}
	no := [][2]string{
		{"a.com", "sub.a.com"},
		{"b.com", "a.com"},
		{"not-a.com", "a.com"},
		{"evila.com", "a.com"},
		{"", "a.com"},
		{"a.com", ""},
		{"::1%.www.a.com", "a.com"},
	}
	for _, p := range yes {
		if !isDomainOrSubdomain(p[0], p[1]) {
			t.Errorf("isDomainOrSubdomain(%q,%q) = false, want true", p[0], p[1])
		}
	}
	for _, p := range no {
		if isDomainOrSubdomain(p[0], p[1]) {
			t.Errorf("isDomainOrSubdomain(%q,%q) = true, want false", p[0], p[1])
		}
	}
}

// TestEngineRedirectStripsCredentialsAcrossHosts：端到端——从 127.0.0.1 跳到
// localhost（同机、不同 hostname），第二跳不得带 Authorization / Cookie。
// 两个回环名指向同一服务，用 /auth-echo 回显第二跳实际收到的头。
func TestEngineRedirectStripsCredentialsAcrossHosts(t *testing.T) {
	echo := startEchoServer(t)
	s := testSession(t, "chrome_133")
	defer s.Close()

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(echo.URL, "https://"))
	target := "https://localhost:" + port + "/auth-echo"
	resp, err := s.Do(&Request{URL: echo.URL + "/redirect-to?url=" + url.QueryEscape(target),
		Headers: [][2]string{
			{"Authorization", "Bearer top-secret"},
			{"Cookie", "sid=abc"},
			{"X-Trace", "kept"},
		}})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(readBody(t, resp)), &got); err != nil {
		t.Fatal(err)
	}
	if got["authorization"] != "" || got["cookie"] != "" {
		t.Fatalf("跨 hostname 重定向泄漏了凭据：authorization=%q cookie=%q", got["authorization"], got["cookie"])
	}
	if got["x_trace"] != "kept" {
		t.Fatalf("非敏感头应保留，x_trace=%q", got["x_trace"])
	}

	// 同 hostname（仅端口不同）按 net/http 口径视为同域：凭据保留。
	same := echo.URL + "/auth-echo"
	resp, err = s.Do(&Request{URL: echo.URL + "/redirect-to?url=" + url.QueryEscape(same),
		Headers: [][2]string{{"Authorization", "Bearer top-secret"}}})
	if err != nil {
		t.Fatalf("Do same-host: %v", err)
	}
	got = map[string]string{}
	json.Unmarshal([]byte(readBody(t, resp)), &got)
	if got["authorization"] != "Bearer top-secret" {
		t.Fatalf("同域重定向应保留凭据，得到 %q", got["authorization"])
	}
}
