package engine

// H3 路径：profile.http3.enabled 驱动；Alt-Svc 学习；H2/H3 竞速。

import (
	"bytes"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	utls "github.com/geekbyter/geektls/core/third_party/utls-refraction"

	fhttp "github.com/geekbyter/geektls/core/third_party/fhttp"
	"github.com/geekbyter/geektls/core/third_party/quic-go-utls/http3"
	"github.com/quic-go/qpack"

	h3core "github.com/geekbyter/geektls/core/h3"
)

// learnAltSvc 从响应头学习 Alt-Svc（h3/h3-29 广告）。显式负缓存优先：
// H3 失败过的主机不再被广告覆盖（否则每次响应都会复活 H3 尝试，实测坑）。
func (s *Session) learnAltSvc(host string, headers [][2]string) {
	for _, kv := range headers {
		if !equalFoldASCII(kv[0], "alt-svc") {
			continue
		}
		if strings.Contains(kv[1], "h3=") || strings.Contains(kv[1], "h3-") {
			if v, ok := s.altSvcH3.Load(host); ok && !v.(bool) {
				return
			}
			s.altSvcH3.Store(host, true)
		}
	}
}

// h3Eligible 判定本次请求是否走 H3。
// G8：H3 必须在会话允许集合里（默认不允许）——预设声明了 http3 节只代表"能走"，
// 不代表"默认走"；Alt-Svc 学习照旧（无害），但消费它要多一道 protocols 检查。
func (s *Session) h3Eligible(req *Request, host string) bool {
	if req.ForceHTTP3 {
		return true
	}
	if !s.protos.h3 {
		return false
	}
	if s.profile.HTTP3 == nil || !s.profile.HTTP3.Enabled {
		return false
	}
	v, known := s.altSvcH3.Load(host)
	return known && v.(bool)
}

// doH3 单次 H3 请求。池开启时用 Session 级共享 transport（quic-go 内部按
// host 复用 QUIC 连接——真 Chrome 的同 origin 单 QUIC 连接形态）；池关闭时
// 维持旧行为：每请求新 transport，随 body 关闭。
func (s *Session) doH3(req *Request, headers [][2]string) (*Response, error) {
	shared := s.poolOn()
	var tr *http3.Transport
	var err error
	if shared {
		tr, err = s.sharedH3Transport()
	} else {
		tr, err = h3core.NewTransport(s.profile, s.h3TLSSettings())
	}
	if err != nil {
		return nil, err
	}
	// transport 不能在这里 Close：QUIC 连接必须活到 body 流读完。

	var body io.Reader
	if req.Body != nil {
		body = bytes.NewReader(req.Body)
	}
	freq, err := fhttp.NewRequest(req.Method, req.URL, body)
	if err != nil {
		return nil, err
	}
	headers = s.orderForWire(headers) // G9：头序策略（random 档在这里打乱）
	order := make([]string, 0, len(headers))
	for _, kv := range headers {
		freq.Header.Set(kv[0], kv[1])
		order = append(order, kv[0])
	}
	if len(order) > 0 {
		freq.Header[fhttp.HeaderOrderKey] = order
	}
	// 响应头顺序保留：把 Sink 放进请求 Context，quic-go fork 解析完响应头后回填
	//（见 respheaderorder.go 与 quic-go-utls/http3/headers.go 的 HeaderOrderSink）。
	ctx, sink := http3.WithHeaderOrderSink(freq.Context())
	freq = freq.WithContext(ctx)

	resp, err := tr.RoundTrip(freq)
	if err != nil {
		if !shared {
			tr.Close()
		}
		return nil, fmt.Errorf("engine: h3 request: %w", err)
	}
	host := ""
	if u, uerr := url.Parse(req.URL); uerr == nil {
		host = u.Hostname()
	}
	out := &Response{
		Status:       resp.StatusCode,
		UsedProtocol: "h3",
	}
	// T2.1：H3 面 selfcheck——报告 QUIC 内层 ClientHello 的实际形态（JA4 为
	// QUIC 变体，首字符 q；Negotiated/Match 的缺省理由见 selfCheckQUIC）。
	if calc := s.h3InnerCalcSpec(); calc != nil {
		out.SelfCheck = selfCheckQUIC(s.profile, calc, host)
	}
	if shared {
		out.Body = resp.Body // 共享 transport 留在池里，body 关闭只收尾当前流
	} else {
		out.Body = &connClosingReader{ReadCloser: resp.Body, onClose: func() {
			tr.Close()
		}}
	}
	// 服务端原始头序（H3 线上为小写名；跳过 :status 等伪头）；Sink 未回填时回落到
	// 确定次序的 map 结果。
	out.Headers = orderedOrFallback(headersFromH3Fields(sink.Fields), resp.Header)
	return out, nil
}

// headersFromH3Fields 把 quic-go 解出的有序响应头字段构建成头切片（跳过伪头）。
func headersFromH3Fields(fields []qpack.HeaderField) [][2]string {
	var out [][2]string
	for _, hf := range fields {
		if hf.IsPseudo() {
			continue
		}
		out = append(out, [2]string{hf.Name, hf.Value})
	}
	return out
}

// sharedH3Transport 懒建并返回 Session 级共享 H3 transport（并发安全）。
// Session.Close 时随池排空。
func (s *Session) sharedH3Transport() (*http3.Transport, error) {
	s.h3mu.Lock()
	defer s.h3mu.Unlock()
	if s.h3tr != nil {
		return s.h3tr, nil
	}
	tr, err := h3core.NewTransport(s.profile, s.h3TLSSettings())
	if err != nil {
		return nil, err
	}
	s.h3tr = tr
	return tr, nil
}

// collectH3Warns 在建会话时收集 H3 transport_params 的"不可表达键"清单（L-4）：
// 这些键会回落上游默认，静默忽略会让指纹悄悄漂移——挂到响应 Warnings 如实告知
// （与 identity_sync 的告警同路）。出错或无事可报时保持为空。
func (s *Session) collectH3Warns() {
	h3p := s.profile.HTTP3
	if h3p == nil || len(h3p.TransportParams) == 0 {
		return
	}
	_, warns, err := h3core.QUICConfigFromProfileWithWarnings(s.profile)
	if err != nil || len(warns) == 0 {
		return
	}
	out := make([]string, 0, len(warns))
	for _, k := range warns {
		out = append(out, fmt.Sprintf(
			"h3 transport_params 键 %q 无法表达（已忽略，回落上游默认）——若为拼写错误请修正", k))
	}
	s.h3Warns = out
}

// h3InnerCalcSpec 返回 QUIC 内层 spec（clamp 之后）的 tlscore 自算镜像，懒建
// 缓存。与 NewTransport 内部走同一个 h3core.QUICConfigFromProfile（确定性，
// 零漂移）；出错返回 nil、不缓存（selfcheck 是附加信息，绝不阻断请求）。
func (s *Session) h3InnerCalcSpec() *utls.ClientHelloSpec {
	s.h3mu.Lock()
	defer s.h3mu.Unlock()
	if s.h3calc != nil {
		return s.h3calc
	}
	qcfg, err := h3core.QUICConfigFromProfile(s.profile)
	if err != nil || qcfg == nil || qcfg.ClientHelloSpec == nil {
		return nil
	}
	s.h3calc = h3core.SpecForJA4(qcfg.ClientHelloSpec)
	return s.h3calc
}

// h3TLSSettings 把会话的证书材料映射到 H3 侧参数（QUIC 内层 TLS 用的是
// bogdanfinn/utls 类型，与 TCP 侧同一份 PEM 解析结果）。
func (s *Session) h3TLSSettings() h3core.TLSSettings {
	return h3core.TLSSettings{
		InsecureSkipVerify: s.opts.InsecureSkipVerify,
		RootCAs:            s.certs.rootPool(),
		Certificates:       s.certs.quicCerts(),
		SessionCache:       s.h3SessionCache, // T1：nil = 不存票（utls 语义）
	}
}

// raceResult 是竞速单路的结果（raceH3H2 与收编逻辑共用）。
type raceResult struct {
	resp *Response
	err  error
}

// drainRaceLosers 异步收编竞速中"未中标"的一路：结果已就绪则关闭其响应体
// （败者的 H2/H3 流不悬空），仍在途则等其到达后关闭。有界等待（超时放弃）——
// 绝不阻塞调用方返回，也不会永久占住 goroutine。
func drainRaceLosers(chs ...chan raceResult) {
	go func() {
		deadline := time.After(5 * time.Second)
		for _, ch := range chs {
			if ch == nil {
				continue
			}
			select {
			case r := <-ch:
				if r.err == nil && r.resp != nil && r.resp.Body != nil {
					r.resp.Body.Close()
				}
			case <-deadline:
				return
			}
		}
	}()
}

// raceH3H2 实现 Chrome 式 H2/H3 竞速：H3 先跑，h2_race_ms 内没拿到响应头
// 就并发发 H2（/H1），先到先得；败者连接关闭（drainRaceLosers）。
func (s *Session) raceH3H2(req *Request, u *url.URL, headers [][2]string) (*Response, error) {
	raceMs := 300
	if s.profile.HTTP3 != nil && s.profile.HTTP3.H2RaceMs > 0 {
		raceMs = s.profile.HTTP3.H2RaceMs
	}

	h3ch := make(chan raceResult, 1)
	go func() {
		r, err := s.doH3(req, headers)
		h3ch <- raceResult{r, err}
	}()

	select {
	case r := <-h3ch:
		if r.err == nil {
			return r.resp, nil // H2 尚未启动，无败者遗留
		}
		// H3 快速失败 → 直接落 H2
	case <-time.After(time.Duration(raceMs) * time.Millisecond):
		// 超时未决 → 并发 H2
	}

	h2ch := make(chan raceResult, 1)
	go func() {
		r, err := s.doTCPLegacy(req, u, headers)
		h2ch <- raceResult{r, err}
	}()

	var firstErr error
	for i := 0; i < 2; i++ {
		select {
		case r := <-h3ch:
			if r.err == nil {
				drainRaceLosers(h2ch)
				return r.resp, nil
			}
			firstErr = r.err
		case r := <-h2ch:
			if r.err == nil {
				drainRaceLosers(h3ch)
				return r.resp, nil
			}
			firstErr = r.err
		}
	}
	return nil, fmt.Errorf("engine: h2/h3 race both failed: %v", firstErr)
}
