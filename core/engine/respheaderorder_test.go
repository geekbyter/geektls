package engine

// 响应头顺序保留的回归测试（见 respheaderorder.go）。
//
// 此前三条路径都从 net/http 的 Header map 构建响应头，map 迭代顺序随机——同一个
// 响应每次拿到的 Headers 顺序都不同，服务端的原始头序完全丢失。这里用**手工写
// 原始字节**的服务端（Go 的 net/http 服务端自己也不保序，不能用 httptest）钉住：
// H1 响应头按服务端发送顺序返回、保留原始大小写、同一响应多次读取结果一致、
// keep-alive 复用连接时每个响应各自取序、折行正确合并。

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	fhttp "github.com/geekbyter/geektls/core/third_party/fhttp"
	"github.com/quic-go/qpack"
)

// startRawH1Server 起一个按给定原始行回复的明文 H1 服务端；每个连接只服务一个请求后关闭。
// 回复行里可含 {path} 占位（用于区分请求）。返回服务端地址。
func startRawH1Server(t *testing.T, statusLine string, headerLines []string, body string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				// 读走请求头（到空行）。
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				fmt.Fprintf(c, "%s\r\n", statusLine)
				for _, h := range headerLines {
					fmt.Fprintf(c, "%s\r\n", h)
				}
				fmt.Fprintf(c, "\r\n%s", body)
			}(c)
		}
	}()
	return "http://" + ln.Addr().String()
}

// rawHeaders 把 Response.Headers 压成 "name=value" 序列，便于整体比对顺序。
func rawHeaders(hs [][2]string) []string {
	out := make([]string, 0, len(hs))
	for _, kv := range hs {
		out = append(out, kv[0]+"="+kv[1])
	}
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestH1ResponseHeaderOrderPreserved：服务端按非字母序发送的头，必须按该顺序返回。
func TestH1ResponseHeaderOrderPreserved(t *testing.T) {
	sent := []string{
		"x-server: geektls-raw",
		"content-type: text/plain",
		"z-custom: last-on-wire",
		"accept-ranges: bytes",
	}
	url := startRawH1Server(t, "HTTP/1.1 200 OK", sent, "hello")

	s := testSession(t, "chrome_133")
	resp, err := s.Do(&Request{Method: "GET", URL: url + "/order"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	// 服务端发的 4 个头 + 引擎视角可见的 Date/Content-Length（本服务端都没发）。
	got := rawHeaders(resp.Headers)
	want := []string{
		"x-server=geektls-raw",
		"content-type=text/plain",
		"z-custom=last-on-wire",
		"accept-ranges=bytes",
	}
	if !sameStrings(got, want) {
		t.Errorf("响应头顺序/大小写与服务端发送的不一致：\n  got  %v\n  want %v", got, want)
	}
	if body := readBody(t, resp); body != "hello" {
		t.Errorf("body = %q, want %q", body, "hello")
	}
	// 同一响应再读一次，结果必须相同（此前 map 顺序每次遍历都可能不同）。
	if again := rawHeaders(resp.Headers); !sameStrings(again, got) {
		t.Errorf("同一响应两次读取的 Headers 顺序不同：%v vs %v", got, again)
	}
}

// TestH1ResponseHeaderOrderStableAcrossRequests：同一服务端连发多个响应，每次顺序都一致。
func TestH1ResponseHeaderOrderStableAcrossRequests(t *testing.T) {
	sent := []string{"m-middle: 1", "a-first-alpha: 0", "z-last-alpha: 2", "b-second-alpha: 3"}
	url := startRawH1Server(t, "HTTP/1.1 200 OK", sent, "x")
	s := testSession(t, "chrome_133")
	var first []string
	for i := 0; i < 5; i++ {
		resp, err := s.Do(&Request{Method: "GET", URL: url + "/s"})
		if err != nil {
			t.Fatalf("Do#%d: %v", i, err)
		}
		readBody(t, resp)
		got := rawHeaders(resp.Headers)
		if i == 0 {
			first = got
			continue
		}
		if !sameStrings(got, first) {
			t.Fatalf("第 %d 个响应的头序与第 1 个不同：%v vs %v", i+1, got, first)
		}
	}
	want := []string{"m-middle=1", "a-first-alpha=0", "z-last-alpha=2", "b-second-alpha=3"}
	if !sameStrings(first, want) {
		t.Errorf("头序 = %v, want %v", first, want)
	}
}

// TestH1ResponseHeaderOrderKeepAliveReuse：keep-alive 复用同一连接时，第二个响应
// 必须取到**它自己**的头序，而不是记录器里残留的上一个响应的头。
func TestH1ResponseHeaderOrderKeepAliveReuse(t *testing.T) {
	// 服务端在一条连接上连续服务两个请求，两次的头序**故意不同**。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		responses := [][]string{
			{"HTTP/1.1 200 OK", "x-n: one", "a-keep: 1", "z-keep: 1", "Content-Length: 2"},
			{"HTTP/1.1 200 OK", "z-keep: 2", "x-n: two", "a-keep: 2", "Content-Length: 2"},
		}
		for _, r := range responses {
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if line == "\r\n" || line == "\n" {
					break
				}
			}
			for _, h := range r {
				fmt.Fprintf(c, "%s\r\n", h)
			}
			fmt.Fprint(c, "\r\nok")
		}
	}()
	url := "http://" + ln.Addr().String()

	s := testSession(t, "chrome_133")
	resp1, err := s.Do(&Request{Method: "GET", URL: url + "/1"})
	if err != nil {
		t.Fatalf("Do1: %v", err)
	}
	if got, want := rawHeaders(resp1.Headers), []string{"x-n=one", "a-keep=1", "z-keep=1", "Content-Length=2"}; !sameStrings(got, want) {
		t.Errorf("第 1 个响应头序 = %v, want %v", got, want)
	}
	readBody(t, resp1)
	resp2, err := s.Do(&Request{Method: "GET", URL: url + "/2"})
	if err != nil {
		t.Fatalf("Do2: %v", err)
	}
	if got, want := rawHeaders(resp2.Headers), []string{"z-keep=2", "x-n=two", "a-keep=2", "Content-Length=2"}; !sameStrings(got, want) {
		t.Errorf("第 2 个响应（复用连接）头序 = %v, want %v", got, want)
	}
	readBody(t, resp2)
}

// TestH1ResponseHeaderOrderFoldedLine：obs-fold 折行的续行并入上一行的值。
func TestH1ResponseHeaderOrderFoldedLine(t *testing.T) {
	// 折行不能经过 startRawH1Server 的逐行 Fprintf（它会给每行加 CRLF），手工写。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		fmt.Fprint(c, "HTTP/1.1 200 OK\r\nx-folded: first part\r\n  continued part\r\ncontent-length: 2\r\n\r\nok")
	}()
	s := testSession(t, "chrome_133")
	resp, err := s.Do(&Request{Method: "GET", URL: "http://" + ln.Addr().String() + "/f"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	readBody(t, resp)
	var folded string
	for _, kv := range resp.Headers {
		if kv[0] == "x-folded" {
			folded = kv[1]
		}
	}
	if folded != "first part continued part" {
		t.Errorf("折行合并结果 = %q, want %q", folded, "first part continued part")
	}
}

// TestHeaderRecorderStopsAtHeaderEnd：记录器在头结束空行后停止记录，body 不会被累积。
func TestHeaderRecorderStopsAtHeaderEnd(t *testing.T) {
	h := newHeaderRecorder(strings.NewReader("HTTP/1.1 200 OK\r\na: 1\r\n\r\n" + strings.Repeat("B", 1<<16)))
	buf := make([]byte, 4096)
	for {
		_, err := h.Read(buf)
		if err != nil {
			break
		}
	}
	if h.buf.Len() > 64 {
		t.Errorf("记录器在头结束后仍在累积 body：buf.Len() = %d", h.buf.Len())
	}
	if got := h.orderedHeaders(); len(got) != 1 || got[0][0] != "a" || got[0][1] != "1" {
		t.Errorf("orderedHeaders() = %v, want [[a 1]]", got)
	}
}

// TestHeadersFromMapIsDeterministic：map 回落路径给出确定次序（可复现）。
func TestHeadersFromMapIsDeterministic(t *testing.T) {
	h := http.Header{
		"Zeta":  []string{"9"},
		"Alpha": []string{"1", "0"},
		"Mid":   []string{"5"},
	}
	var first []string
	for i := 0; i < 20; i++ {
		got := rawHeaders(headersFromMap(h))
		if i == 0 {
			first = got
			continue
		}
		if !sameStrings(got, first) {
			t.Fatalf("headersFromMap 第 %d 次结果与第 1 次不同：%v vs %v", i+1, got, first)
		}
	}
	want := []string{"Alpha=0", "Alpha=1", "Mid=5", "Zeta=9"}
	if !sameStrings(first, want) {
		t.Errorf("headersFromMap = %v, want %v", first, want)
	}
}

// TestHeaderRecorderEndMarkerAcrossReads：结束标记 \r\n\r\n 恰好跨两次 Read 时也能识别，
// 且不把标记之后的 body 记进去。用一个每次只吐 N 字节的源来构造各种切分位置。
func TestHeaderRecorderEndMarkerAcrossReads(t *testing.T) {
	const head = "HTTP/1.1 200 OK\r\na: 1\r\nb: 2\r\n\r\n"
	const body = "BODY-BODY-BODY"
	full := head + body
	for step := 1; step <= len(head)+3; step++ {
		h := newHeaderRecorder(&stepReader{s: full, step: step})
		buf := make([]byte, 512)
		for {
			_, err := h.Read(buf)
			if err != nil {
				break
			}
		}
		if got := h.buf.String(); got != head {
			t.Errorf("step=%d: 记录内容 = %q, want %q", step, got, head)
		}
		if hs := h.orderedHeaders(); len(hs) != 2 || hs[0][0] != "a" || hs[1][0] != "b" {
			t.Errorf("step=%d: orderedHeaders() = %v", step, hs)
		}
	}
}

// stepReader 每次最多吐 step 字节。
type stepReader struct {
	s    string
	step int
	pos  int
}

func (r *stepReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.s) {
		return 0, io.EOF
	}
	n := r.step
	if r.pos+n > len(r.s) {
		n = len(r.s) - r.pos
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p, r.s[r.pos:r.pos+n])
	r.pos += n
	return n, nil
}

// TestHeadersFromOrdered：H2/H3 的"下标对齐的名字表 + 值表"→ 头切片。
// 任一表为空或长度不齐时返回 nil（由 orderedOrFallback 回落到 map）。
func TestHeadersFromOrdered(t *testing.T) {
	got := headersFromOrdered(
		[]string{"z", "content-type", "a", "z"},
		[]string{"1", "text/plain", "2", "3"},
	)
	want := [][2]string{{"z", "1"}, {"content-type", "text/plain"}, {"a", "2"}, {"z", "3"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("headersFromOrdered = %v, want %v", got, want)
	}
	for name, tc := range map[string]struct{ n, v []string }{
		"empty":     {nil, nil},
		"ragged":    {[]string{"a", "b"}, []string{"1"}},
		"no values": {[]string{"a"}, nil},
	} {
		if got := headersFromOrdered(tc.n, tc.v); got != nil {
			t.Errorf("%s: 应返回 nil，得到 %v", name, got)
		}
	}
}

// TestOrderedOrFallbackPrefersOrder：有序结果优先；为空时回落到确定次序的 map 结果。
func TestOrderedOrFallbackPrefersOrder(t *testing.T) {
	ordered := [][2]string{{"z", "1"}, {"a", "2"}}
	if got := orderedOrFallback(ordered, http.Header{"A": {"9"}}); !sameStrings(rawHeaders(got), []string{"z=1", "a=2"}) {
		t.Errorf("有有序结果时应直接采用，得到 %v", got)
	}
	got := orderedOrFallback(nil, http.Header{"Z": {"9"}, "A": {"1"}})
	if !sameStrings(rawHeaders(got), []string{"A=1", "Z=9"}) {
		t.Errorf("无有序结果时应回落到确定次序的 map 结果，得到 %v", got)
	}
	// fhttp.Header 与 quic-go 的 Header 也走同一条回落路径（底层类型约束）。
	got = orderedOrFallback(nil, fhttp.Header{"Z": {"9"}, "A": {"1"}})
	if !sameStrings(rawHeaders(got), []string{"A=1", "Z=9"}) {
		t.Errorf("fhttp.Header 回落结果 = %v", got)
	}
}

// TestHeadersFromH3Fields：H3 字段表 → 头切片（跳过伪头）。
func TestHeadersFromH3Fields(t *testing.T) {
	fields := []qpack.HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "z", Value: "1"},
		{Name: "a", Value: "2"},
		{Name: "z", Value: "3"},
	}
	got := headersFromH3Fields(fields)
	want := [][2]string{{"z", "1"}, {"a", "2"}, {"z", "3"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("headersFromH3Fields = %v, want %v", got, want)
	}
	if got := headersFromH3Fields(nil); got != nil {
		t.Errorf("空字段表应返回 nil，得到 %v", got)
	}
}

// TestH3ResponseHeadersEndToEnd：H3 真实回环（QUIC 握手 → fork 解析 → Sink 回填 →
// Response.Headers）。服务端（quic-go http3.Server）从 map 写响应头，发送顺序本身
// 不确定，所以这里不断言具体顺序，而是断言：
//   - 头内容与服务端设置的一致（每个头恰好出现一次，取值正确）；
//   - 有序链路确实接通：Headers **不是** map 回落的结果。回落路径会把头按名字排序
//     （见 headersFromMap），而服务端实际发送的顺序里 handler 设置的头与 date /
//     content-length 交错，不会恰好是名字序——两次请求都"非名字序"即可排除回落。
//
// 顺序逐项保真由 quic-go fork 的 TestParseHeadersKeepsFieldOrder（qpack 字段表保序）
// 与本包的 TestHeadersFromH3Fields（字段表 → 头切片）钉住。
func TestH3ResponseHeadersEndToEnd(t *testing.T) {
	mux := fhttp.NewServeMux()
	mux.HandleFunc("/h", func(w fhttp.ResponseWriter, r *fhttp.Request) {
		// 名字故意取成"按字母序会与写入次序不同"：z-first 最先设置、a-last 最后设置。
		w.Header().Set("Z-First-Set", "1")
		w.Header().Set("M-Middle-Set", "2")
		w.Header().Set("A-Last-Set", "3")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	})
	addr := h3TestServer(t, mux)

	s := h3Session(t, 0)
	for i := 0; i < 2; i++ {
		resp, err := s.Do(&Request{URL: "https://" + addr + "/h", ForceHTTP3: true})
		if err != nil {
			t.Fatalf("Do#%d force_http3: %v", i, err)
		}
		if resp.UsedProtocol != "h3" {
			resp.Body.Close()
			t.Fatalf("protocol = %q, want h3", resp.UsedProtocol)
		}
		for name, want := range map[string]string{
			"z-first-set": "1", "m-middle-set": "2", "a-last-set": "3", "content-type": "text/plain",
		} {
			if vals := resp.HeaderValues(name); len(vals) != 1 || vals[0] != want {
				t.Errorf("HeaderValues(%q) = %v, want [%s]", name, vals, want)
			}
		}
		// 不是名字序 ⇒ 不是 map 回落 ⇒ 有序链路已接通。
		names := make([]string, 0, len(resp.Headers))
		for _, kv := range resp.Headers {
			names = append(names, strings.ToLower(kv[0]))
		}
		if sort.StringsAreSorted(names) {
			t.Errorf("第 %d 个响应的 Headers 是名字序（%v），说明走了 map 回落，有序链路未接通", i+1, names)
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
}
