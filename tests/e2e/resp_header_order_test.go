package e2e

// 响应头顺序保留的端到端回归（H2）：geektls 发请求 → 服务端用 hpack **按指定顺序**
// 编码响应 HEADERS 帧 → 断言 Response.Headers 与服务端发送顺序逐项一致。
//
// 为什么需要原始帧服务端：Go / fhttp 的 HTTP/2 服务端都从 http.Header（map）写响应头，
// 发送顺序本身就不确定，无法用来验证"顺序被保留"。这里服务端只做最小 H2：
// 读 preface + SETTINGS，回 SETTINGS ACK，读请求 HEADERS，然后写一个按序编码的响应。

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/geekbyter/geektls/core/engine"
	"github.com/geekbyter/geektls/core/profiles"
)

type h2HeaderField struct{ name, value string }

// startRawH2Server 起一个最小 H2 服务端：对每个请求回 status 200，响应头按 given 顺序发送。
func startRawH2Server(t *testing.T, status string, fields []h2HeaderField, body string) string {
	t.Helper()
	cfg := loopbackServerConfig(t)
	cfg.NextProtos = []string{"h2"}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(15 * time.Second))
				c := tls.Server(raw, cfg)
				if err := c.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(c)
				// preface
				pre := make([]byte, 24)
				if _, err := io.ReadFull(br, pre); err != nil {
					return
				}
				var sentSettings bool
				for {
					hdr := make([]byte, 9)
					if _, err := io.ReadFull(br, hdr); err != nil {
						return
					}
					length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
					ftype, flags := hdr[3], hdr[4]
					sid := binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
					payload := make([]byte, length)
					if _, err := io.ReadFull(br, payload); err != nil {
						return
					}
					switch ftype {
					case 0x4: // SETTINGS
						if flags&0x1 == 0 { // 非 ACK：回一个 ACK
							c.Write([]byte{0, 0, 0, 0x4, 0x1, 0, 0, 0, 0})
						}
						if !sentSettings {
							// 服务端自己的空 SETTINGS（客户端在收到前不会发请求）
							c.Write([]byte{0, 0, 0, 0x4, 0x0, 0, 0, 0, 0})
							sentSettings = true
						}
					case 0x1: // HEADERS（请求）
						if sid == 0 {
							continue
						}
						var buf []byte
						enc := hpack.NewEncoder(&sliceWriter{&buf})
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: status})
						for _, f := range fields {
							_ = enc.WriteField(hpack.HeaderField{Name: f.name, Value: f.value})
						}
						_ = enc.WriteField(hpack.HeaderField{Name: "content-length", Value: itoa(len(body))})
						writeH2Frame(c, 0x1, 0x4, sid, buf) // HEADERS, END_HEADERS
						if body != "" {
							writeH2Frame(c, 0x0, 0x1, sid, []byte(body)) // DATA, END_STREAM
						} else {
							// 空 body：需要单独的空 DATA 帧结束流
							writeH2Frame(c, 0x0, 0x1, sid, nil)
						}
					}
				}
			}(raw)
		}
	}()
	return "https://" + ln.Addr().String()
}

type sliceWriter struct{ b *[]byte }

func (w *sliceWriter) Write(p []byte) (int, error) {
	*w.b = append(*w.b, p...)
	return len(p), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func writeH2Frame(c net.Conn, ftype, flags byte, sid uint32, payload []byte) {
	hdr := make([]byte, 9)
	hdr[0] = byte(len(payload) >> 16)
	hdr[1] = byte(len(payload) >> 8)
	hdr[2] = byte(len(payload))
	hdr[3] = ftype
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:], sid)
	c.Write(hdr)
	if len(payload) > 0 {
		c.Write(payload)
	}
}

// TestH2ResponseHeaderOrderPreserved：服务端按非字母序发送的响应头，必须按该顺序返回。
func TestH2ResponseHeaderOrderPreserved(t *testing.T) {
	sent := []h2HeaderField{
		{"x-server", "geektls-raw-h2"},
		{"z-custom", "last-on-wire"},
		{"content-type", "text/plain"},
		{"a-first-alpha", "0"},
	}
	url := startRawH2Server(t, "200", sent, "hello-h2")

	p, err := profiles.Get("chrome_133")
	if err != nil {
		t.Fatal(err)
	}
	s, err := engine.NewSession(p, engine.SessionOptions{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	resp, err := s.Do(&engine.Request{Method: "GET", URL: url + "/order"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.UsedProtocol != "h2" {
		t.Fatalf("UsedProtocol = %q, want h2", resp.UsedProtocol)
	}
	var got []string
	for _, kv := range resp.Headers {
		got = append(got, kv[0]+"="+kv[1])
	}
	want := []string{"x-server=geektls-raw-h2", "z-custom=last-on-wire", "content-type=text/plain", "a-first-alpha=0", "content-length=8"}
	if len(got) != len(want) {
		t.Fatalf("响应头个数 = %d, want %d：\n  got  %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("响应头顺序与服务端发送的不一致：\n  got  %v\n  want %v", got, want)
			break
		}
	}
	b, err := resp.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello-h2" {
		t.Errorf("body = %q", b)
	}
}

// TestH2ResponseHeaderOrderStableAcrossRequests：同一服务端连续多个响应，头序每次
// 都与服务端发送顺序一致（此前 map 迭代每次都可能不同）。
func TestH2ResponseHeaderOrderStableAcrossRequests(t *testing.T) {
	sent := []h2HeaderField{{"m", "1"}, {"a", "2"}, {"z", "3"}}
	url := startRawH2Server(t, "200", sent, "x")
	s, err := engine.NewSession(mustProfile(t, "chrome_133"), engine.SessionOptions{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var first []string
	for i := 0; i < 5; i++ {
		resp, err := s.Do(&engine.Request{Method: "GET", URL: url + "/s"})
		if err != nil {
			t.Fatalf("Do#%d: %v", i, err)
		}
		var got []string
		for _, kv := range resp.Headers {
			got = append(got, kv[0]+"="+kv[1])
		}
		if i == 0 {
			first = got
			continue
		}
		if len(got) != len(first) {
			t.Fatalf("第 %d 个响应头个数变了", i+1)
		}
		for j := range first {
			if got[j] != first[j] {
				t.Fatalf("第 %d 个响应的头序与第 1 个不同：%v vs %v", i+1, got, first)
			}
		}
	}
	want := []string{"m=1", "a=2", "z=3", "content-length=1"}
	for i := range want {
		if first[i] != want[i] {
			t.Errorf("头序 = %v, want %v", first, want)
		}
	}
}

func mustProfile(t *testing.T, name string) *profiles.Profile {
	t.Helper()
	p, err := profiles.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
