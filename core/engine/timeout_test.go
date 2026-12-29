package engine

// A6 读超时测试：慢速/挂死的 body 必须按 read_timeout_ms 断开，且断开要能把
// 服务端 handler 一并放掉（证明"关闭底层"真的是取消入口，而不是只让调用方返回）。

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/geekbyter/geektls/core/profiles"
)

// startStallServer 起一个带 /stall（发一字节后就挂住）与 /trickle（分块慢发）的
// TLS 回环服务。返回 URL、release（放掉挂住的 handler）、handlerDone。
func startStallServer(t *testing.T, alpn []string, stallFor time.Duration) (string, func(), chan struct{}) {
	t.Helper()
	pki := newTestPKI(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{pki.server},
		NextProtos:   alpn,
	}

	releaseCh := make(chan struct{})
	releaseOnce := new(sync.Once)
	release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
	done := make(chan struct{}, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/stall", func(w http.ResponseWriter, r *http.Request) {
		defer func() { done <- struct{}{} }()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(200)
		fmt.Fprint(w, "x")
		w.(http.Flusher).Flush()
		// r.Context() 在对端复位流 / 断开连接时被 server 取消：它是最硬的
		// "取消是否真的到了线上"的证据。
		select {
		case <-releaseCh:
		case <-r.Context().Done():
		case <-time.After(stallFor):
		}
		// 对端已断开时这一笔写会返回错误；无论成败 handler 都要退出。
		fmt.Fprint(w, "y")
		w.(http.Flusher).Flush()
	})
	mux.HandleFunc("/trickle", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		for i := 0; i < 6; i++ {
			fmt.Fprintf(w, "%d", i)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			time.Sleep(30 * time.Millisecond)
		}
		done <- struct{}{}
	})

	srv := &http.Server{Handler: mux}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(tls.NewListener(ln, tlsCfg))
	t.Cleanup(func() { release(); srv.Close(); ln.Close() })
	return "https://" + ln.Addr().String(), release, done
}

func stallSession(t *testing.T, readTimeoutMs int) *Session {
	t.Helper()
	p, err := profiles.Get("chrome_133")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSession(p, SessionOptions{
		InsecureSkipVerify: true,
		ReadTimeoutMs:      readTimeoutMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// waitHandlerDone 等服务端 handler 退出（超时=没被真正取消）。
func waitHandlerDone(t *testing.T, done chan struct{}, d time.Duration) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatal("服务端 handler 没被放掉：超时后连接并未真正取消")
	}
}

func TestReadTimeoutH2(t *testing.T) {
	url, _, done := startStallServer(t, []string{"h2", "http/1.1"}, 30*time.Second)
	s := stallSession(t, 300)

	resp, err := s.Do(&Request{Method: "GET", URL: url + "/stall"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	// 第一字节应当拿得到（超时是"每次 Read"的空闲上限，不是总时长）。
	buf := make([]byte, 16)
	n, err := resp.Body.Read(buf)
	if err != nil || n != 1 || buf[0] != 'x' {
		t.Fatalf("首字节读取 = (%d, %v)，want 1 'x'", n, err)
	}

	start := time.Now()
	_, err = resp.Body.Read(buf)
	if !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("第二次 Read err = %v，want ErrReadTimeout", err)
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond || elapsed > 3*time.Second {
		t.Errorf("超时耗时 %v，不在 [250ms, 3s] 区间", elapsed)
	}
	// 超时后连接作废：后续读仍然是同一个错误，不会卡住。
	if _, err = resp.Body.Read(buf); !errors.Is(err, ErrReadTimeout) {
		t.Errorf("超时后再读 err = %v", err)
	}
	waitHandlerDone(t, done, 5*time.Second)
}

func TestReadTimeoutH1(t *testing.T) {
	url, _, done := startStallServer(t, []string{"http/1.1"}, 30*time.Second)
	s := stallSession(t, 300)

	resp, err := s.Do(&Request{Method: "GET", URL: url + "/stall"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.UsedProtocol != "http/1.1" {
		t.Fatalf("proto = %s", resp.UsedProtocol)
	}
	start := time.Now()
	if _, err := resp.Bytes(); !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("Bytes() err = %v，want ErrReadTimeout", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("超时耗时 %v", elapsed)
	}
	waitHandlerDone(t, done, 5*time.Second)
}

// TestReadTimeoutRequestOverride：会话不设超时、请求级给 300ms ⇒ 请求级生效；
// 同一请求不给超时 ⇒ 慢 body 照常读完整（默认行为零改变）。
func TestReadTimeoutRequestOverride(t *testing.T) {
	url, release, done := startStallServer(t, []string{"h2", "http/1.1"}, 3*time.Second)
	s := stallSession(t, 0)

	resp, err := s.Do(&Request{Method: "GET", URL: url + "/stall", ReadTimeoutMs: 300})
	if err != nil {
		t.Fatal(err)
	}
	_, err = resp.Bytes()
	resp.Body.Close()
	if !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("请求级超时未生效: %v", err)
	}

	// 会话与请求都不给超时：3s 后服务端自己放掉，body 完整读到。
	release()
	waitHandlerDone(t, done, 5*time.Second)
	resp2, err := s.Do(&Request{Method: "GET", URL: url + "/trickle"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	b, err := resp2.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "012345" {
		t.Errorf("body = %q，want 012345", b)
	}
}

// TestReadTimeoutNotFalsePositive：阈值远大于分块间隔时不得误报。
func TestReadTimeoutNotFalsePositive(t *testing.T) {
	url, _, done := startStallServer(t, []string{"h2", "http/1.1"}, time.Second)
	s := stallSession(t, 5000)
	resp, err := s.Do(&Request{Method: "GET", URL: url + "/trickle"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := resp.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "012345" {
		t.Errorf("body = %q", b)
	}
	waitHandlerDone(t, done, 5*time.Second)
}

// ---- 以下针对 timeoutReader 的复用实现（定时器 / 中转缓冲 / 结果 channel）----

// countingBody 是可编程的 body：按脚本逐次返回 (n, err)，并可记录每次 Read 的缓冲容量。
// countingBody 是可编程的 body：按脚本逐次返回 (n, err)，并可记录每次 Read 的缓冲容量。
//
// timeoutReader 在**另一个 goroutine** 里调用 rc.Read，所以 body 会被并发访问：
// 计数与 gate 的读写都在 mu 下进行（真实 body——net.Conn / h2 流——本就并发安全）。
type countingBody struct {
	mu     sync.Mutex
	reads  int
	closed int
	// gate 非 nil 时，Read 会阻塞到 gate 被关闭（用于制造超时）。
	gate chan struct{}
	// onRead 在每次 Read 返回前回调（拿到传入缓冲的长度）。
	onRead func(capLen int)
}

// setGate 换上新的门。
func (b *countingBody) setGate(g chan struct{}) {
	b.mu.Lock()
	b.gate = g
	b.mu.Unlock()
}

func (b *countingBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	b.reads++
	gate := b.gate
	onRead := b.onRead
	b.mu.Unlock()
	if onRead != nil {
		onRead(len(p))
	}
	if gate != nil {
		<-gate
	}
	if len(p) == 0 {
		return 0, io.EOF
	}
	p[0] = 'x'
	return 1, nil
}

func (b *countingBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed++
	if b.gate != nil {
		select {
		case <-b.gate:
		default:
			close(b.gate)
		}
	}
	return nil
}

func (b *countingBody) readCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reads
}

// TestTimeoutReaderReusesAllocations：开启读超时后，连续 N 次 Read 的分配次数应远小于
// "每次新建 buffer + channel + timer"的旧实现，且不随读块大小增长。
func TestTimeoutReaderReusesAllocations(t *testing.T) {
	body := &countingBody{}
	tr := newTimeoutReader(body, time.Minute).(*timeoutReader)
	p := make([]byte, 64<<10)
	// 预热（首次 Read 创建 timer / buffer / 从池里取 channel）。
	if n, err := tr.Read(p); n != 1 || err != nil {
		t.Fatalf("warmup Read = %d, %v", n, err)
	}
	allocs := testing.AllocsPerRun(200, func() {
		_, _ = tr.Read(p)
	})
	// 新实现每次 Read 的稳定分配只剩 goroutine 启动本身（1 次左右）；
	// 旧实现每次至少是 buffer(64KB) + channel + time.After 的 timer，≥3 次且含大对象。
	if allocs > 2 {
		t.Errorf("每次 Read 的分配次数 = %.1f，期望 ≤2（复用失效？）", allocs)
	}
	// AllocsPerRun 自身会先跑 1 次预热：1（手工预热）+ 1 + 200 = 202。
	if n := body.readCount(); n != 202 {
		t.Errorf("底层 Read 次数 = %d, want 202", n)
	}
	// 传给底层的缓冲长度必须等于调用方请求的长度（不多读）。
	lenCh := make(chan int, 1)
	body.onRead = func(n int) { lenCh <- n }
	_, _ = tr.Read(p[:7])
	if gotLen := <-lenCh; gotLen != 7 {
		t.Errorf("传给底层的缓冲长度 = %d, want 7", gotLen)
	}
	_ = tr.Close()
}

// TestTimeoutReaderZeroLengthRead：零长读不应触达底层、不应起 goroutine、返回 (0, nil)。
func TestTimeoutReaderZeroLengthRead(t *testing.T) {
	body := &countingBody{}
	tr := newTimeoutReader(body, time.Minute)
	n, err := tr.Read(nil)
	if n != 0 || err != nil {
		t.Fatalf("Read(nil) = %d, %v, want 0, nil", n, err)
	}
	n, err = tr.Read([]byte{})
	if n != 0 || err != nil {
		t.Fatalf("Read(empty) = %d, %v, want 0, nil", n, err)
	}
	if n := body.readCount(); n != 0 {
		t.Errorf("零长读触达了底层（reads=%d）", n)
	}
	_ = tr.Close()
}

// TestTimeoutReaderTimerResetsPerRead：超时是"每次 Read 重新计时"，不是"首次 Read 起
// 累计"。前几次读取很快完成，最后一次挂住：总耗时超过 d 也不应误报，最后一次应在约 d
// 后超时。钉住复用定时器时 Reset 的正确性（漏 Reset 会让后续读取沿用旧计时）。
func TestTimeoutReaderTimerResetsPerRead(t *testing.T) {
	const d = 150 * time.Millisecond
	body := &countingBody{gate: make(chan struct{})}
	tr := newTimeoutReader(body, d)
	// 让前几次读取立即返回：每次打开一扇新门。
	for i := 0; i < 4; i++ {
		g := make(chan struct{})
		close(g)
		body.setGate(g)
		if _, err := tr.Read(make([]byte, 1)); err != nil {
			t.Fatalf("fast Read #%d: %v", i, err)
		}
		time.Sleep(d / 2) // 累计已超过 d：若计时未重置，下一次会立刻"超时"
	}
	// 最后一次：挂住。
	body.setGate(make(chan struct{}))
	start := time.Now()
	_, err := tr.Read(make([]byte, 1))
	if !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("挂住的读取应 ErrReadTimeout，得到 %v", err)
	}
	if el := time.Since(start); el < d-d/4 {
		t.Errorf("超时在 %v 后触发，短于单次超时 %v（计时沿用了上一次 Read）", el, d)
	}
	// 超时后：后续读取立即报 ErrReadTimeout，不再触达底层。
	before := body.readCount()
	if _, err := tr.Read(make([]byte, 1)); !errors.Is(err, ErrReadTimeout) {
		t.Errorf("超时后的 Read 应立即 ErrReadTimeout，得到 %v", err)
	}
	if body.readCount() != before {
		t.Errorf("超时后的 Read 不应触达底层")
	}
	// Close 幂等且不重复关底层（超时那一刻已 cancel 过一次）。
	_ = tr.Close()
	_ = tr.Close()
	if body.closed != 1 {
		t.Errorf("底层 Close 次数 = %d, want 1", body.closed)
	}
}

// TestTimeoutReaderAbandonedGoroutineDoesNotPolutePool：超时后被放弃的 goroutine 稍后
// 完成时，它写的结果不得被另一个 Read 读到。
func TestTimeoutReaderAbandonedGoroutineDoesNotPolutePool(t *testing.T) {
	gate := make(chan struct{})
	body := &countingBody{gate: gate}
	tr := newTimeoutReader(body, 20*time.Millisecond).(*timeoutReader)
	if _, err := tr.Read(make([]byte, 1)); !errors.Is(err, ErrReadTimeout) {
		t.Fatalf("应超时，得到 %v", err)
	}
	// 被放弃的 goroutine 现在完成：超时路径已调 cancel（= Close），它把门打开了。
	select {
	case <-gate:
	default:
		close(gate)
	}
	time.Sleep(20 * time.Millisecond)

	// 新建一个 reader，它可能从池里拿到刚才那个 channel；必须只读到自己 goroutine 的结果。
	body2 := &countingBody{}
	tr2 := newTimeoutReader(body2, time.Second).(*timeoutReader)
	buf := make([]byte, 4)
	n, err := tr2.Read(buf)
	if err != nil || n != 1 || buf[0] != 'x' {
		t.Fatalf("新 reader 的 Read = %d, %v, buf=%q（读到了被放弃 goroutine 的结果？）", n, err, buf[:n])
	}
	_ = tr2.Close()
}
