package http3

// geektls patch 的回归测试：响应头原始顺序保留。
//
// parseHeaders 逐字段处理 qpack 解出的 HeaderField 并塞进 http.Header（map），顺序在
// 构建 map 时丢失。patch 让 RequestStream.ReadResponse 在调用方要求时把字段表留到
// ResponseHeaderFields，doRequest 再交给 req.Context() 里的 HeaderOrderSink。
// 这里用 qpack 编码一个"非字母序 + 含重复头 + 含伪头"的响应头块，钉住字段表逐项保序。

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/quic-go/qpack"
)

// encodeQpackFields 按**给定顺序**编码字段。
func encodeQpackFields(t *testing.T, fields []qpack.HeaderField) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := qpack.NewEncoder(&buf)
	for _, f := range fields {
		if err := enc.WriteField(f); err != nil {
			t.Fatalf("WriteField(%v): %v", f, err)
		}
	}
	return buf.Bytes()
}

func TestParseHeadersKeepsFieldOrder(t *testing.T) {
	sent := []qpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "z-last-alpha", Value: "z"},
		{Name: "content-type", Value: "text/plain"},
		{Name: "x-dup", Value: "first"},
		{Name: "a-first-alpha", Value: "a"},
		{Name: "x-dup", Value: "second"},
		{Name: "m-middle", Value: "m"},
	}
	block := encodeQpackFields(t, sent)
	var got []qpack.HeaderField
	hdr, err := parseHeaders(qpack.NewDecoder().Decode(block), false, -1, &got)
	if err != nil {
		t.Fatalf("parseHeaders: %v", err)
	}
	if hdr.Status != "200" {
		t.Fatalf("status = %q, want 200", hdr.Status)
	}
	// 字段表含伪头、按服务端发送顺序逐项保留（重复头各占一项）。
	if !reflect.DeepEqual(got, sent) {
		t.Errorf("字段顺序未保留：\n  got  %v\n  want %v", got, sent)
	}
	// map 仍照常聚合。
	if v := hdr.Headers.Values("x-dup"); !reflect.DeepEqual(v, []string{"first", "second"}) {
		t.Errorf("Headers.Values(x-dup) = %v, want [first second]", v)
	}
}

// TestHeaderOrderSinkRoundTrip 钉住 Sink 的 Context 往返与 geektls 侧的还原规则。
func TestHeaderOrderSinkRoundTrip(t *testing.T) {
	ctx, sink := WithHeaderOrderSink(t.Context())
	if sink == nil {
		t.Fatal("WithHeaderOrderSink 返回了 nil Sink")
	}
	got, ok := ctx.Value(headerOrderSinkKey{}).(*HeaderOrderSink)
	if !ok || got != sink {
		t.Fatalf("Context 里取回的 Sink 与返回的不是同一个：%v", got)
	}
	// 未启用时 Context 里没有 Sink（行为与上游一致）。
	if _, ok := t.Context().Value(headerOrderSinkKey{}).(*HeaderOrderSink); ok {
		t.Fatal("未调用 WithHeaderOrderSink 的 Context 不应含 Sink")
	}
	// geektls 侧的还原规则：跳过伪头，其余按序成对。
	sink.Fields = []qpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "z", Value: "1"},
		{Name: "a", Value: "2"},
	}
	var pairs [][2]string
	for _, hf := range sink.Fields {
		if hf.IsPseudo() {
			continue
		}
		pairs = append(pairs, [2]string{hf.Name, hf.Value})
	}
	want := [][2]string{{"z", "1"}, {"a", "2"}}
	if !reflect.DeepEqual(pairs, want) {
		t.Errorf("还原的头序 = %v, want %v", pairs, want)
	}
}
