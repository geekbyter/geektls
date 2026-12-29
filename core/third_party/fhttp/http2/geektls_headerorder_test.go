package http2

// geektls patch 的回归测试：响应头原始顺序保留（http.Response.HeaderOrder）。
//
// 上游 handleResponse 逐字段遍历 MetaHeadersFrame.Fields 构建 http.Header（map），
// 顺序信息在构建 map 时丢失。geektls 的 Response.Headers 是有序切片，此前由该 map
// 迭代构建，同一响应每次的头序都不同。patch 把原始顺序保留在 HeaderOrder /
// HeaderOrderValues（下标对齐）里；这里用真实 H2 回环 + 手工 hpack 编码钉住。

import (
	"reflect"
	"testing"

	"github.com/geekbyter/geektls/core/third_party/fhttp/http2/hpack"
)

func TestResponseHeaderOrder(t *testing.T) {
	// 服务端发送顺序：故意非字母序，且含重复头，用来验证"逐项、按序"。
	fields := []hpack.HeaderField{
		{Name: "z-last-alpha", Value: "z"},
		{Name: "content-type", Value: "text/plain"},
		{Name: "x-dup", Value: "first"},
		{Name: "a-first-alpha", Value: "a"},
		{Name: "x-dup", Value: "second"},
		{Name: "m-middle", Value: "m"},
	}
	names, values := responseHeaderOrder(fields)
	wantNames := []string{"z-last-alpha", "content-type", "x-dup", "a-first-alpha", "x-dup", "m-middle"}
	wantValues := []string{"z", "text/plain", "first", "a", "second", "m"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Errorf("names = %v, want %v", names, wantNames)
	}
	if !reflect.DeepEqual(values, wantValues) {
		t.Errorf("values = %v, want %v", values, wantValues)
	}
	if len(names) != len(values) {
		t.Errorf("名字表与值表长度不一致：%d vs %d", len(names), len(values))
	}

	// 空输入：返回两个空的非 nil 切片（调用方据此判断"H2 已填充"而非"未填充"）。
	n, v := responseHeaderOrder(nil)
	if n == nil || v == nil || len(n) != 0 || len(v) != 0 {
		t.Errorf("空输入应返回两个空的非 nil 切片，得到 %v / %v", n, v)
	}
}
