package engine

import (
	"strings"
	"testing"

	"github.com/geekbyter/geektls/core/version"
)

// 指纹栈溯源必须真的接上：core/engine 链接了整条栈（tls + h2/fhttp + h3/quic-go-utls），
// 因此 build info 里必然带着这些模块——若为空，gtls_version 的 utls 字段就退化成空串。
func TestUTLSVersionReportsStack(t *testing.T) {
	got := version.UTLSVersion()
	if got == "" {
		t.Fatal("UTLSVersion() 为空：build info 没接上（utls 溯源字段会退化为空串）")
	}
	// 四个 vendor fork 都已内联进 core 模块（最后一个 utls-refraction 于 2026-12-28 内联），
	// 必须能看出 in-tree 身份，否则"自持 fork"这件事无从断言。这部分不依赖 Deps 列表，
	// 任何平台都必须成立。
	for _, want := range []string{
		"geekbyter/geektls/core/third_party/utls-refraction (in-tree)",
		"geekbyter/geektls/core/third_party/utls-bogdanfinn (in-tree)",
		"geekbyter/geektls/core/third_party/fhttp (in-tree)",
		"geekbyter/geektls/core/third_party/quic-go-utls (in-tree)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("UTLSVersion()=%q 里缺 %s", got, want)
		}
	}
	if strings.Contains(got, "(devel)") {
		t.Errorf("UTLSVersion()=%q 里混进了本地 replace 的占位版本 (devel)", got)
	}
	t.Logf("指纹栈溯源: %s", got)

	// TCP 侧 uTLS 已内联（utls-refraction），不应再以外部模块 refraction-networking/utls
	// 的身份出现在溯源里——否则说明 core 还有某处 import 了上游包（会与 fork 类型不兼容）。
	if strings.Contains(got, "refraction-networking/utls") {
		t.Errorf("UTLSVersion()=%q 里仍含外部 refraction-networking/utls：TCP 侧应已内联", got)
	}
}
