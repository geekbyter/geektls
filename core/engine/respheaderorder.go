package engine

// 响应头顺序保留（服务端原始头序）。
//
// 背景：Response.Headers 是 [][2]string（有序切片），但此前三条路径都由
// `for name, vals := range resp.Header` 从 net/http 的 map 构建——Go 的 map 迭代
// 顺序是随机的，服务端发来的头序在这里**完全丢失**，同一个响应每次拿到的
// Headers 顺序都不同。响应头顺序在某些场景是真实信号（服务端软件指纹、
// 中间件/CDN 识别、与抓包逐行对拍），且"同一响应两次结果不同"本身就是不确定行为。
//
// 三条路径的有序数据源各不相同：
//
//	H1  geektls 自己把连接交给 http.ReadResponse；标准库只给 map。这里在连接与
//	    bufio.Reader **之间**放一个记录器：每读一个响应前复位，把读到的字节留一份
//	    副本直到响应头结束的空行，事后按行解析出顺序。http.ReadResponse 的解析、
//	    校验、body 边界语义完全不变（它拿到的仍是真正的 *bufio.Reader）。
//	H2  fhttp 的 handleResponse 逐字段遍历 MetaHeadersFrame.Fields（有序）；fork 把
//	    顺序存到 Response.HeaderOrder / HeaderOrderValues（见 fhttp 的 GEEKTLS_PATCHES.md）。
//	H3  quic-go 的 parseHeaders 同样逐字段处理 []qpack.HeaderField（有序）；fork 通过
//	    req.Context() 里的 HeaderOrderSink 交回字段表（见 quic-go-utls 的 GEEKTLS_PATCHES.md）。
//
// 名字大小写：H1 保留服务端的**原始大小写**（如 "content-type"），这是顺序之外
// 另一项会丢的信号；H2/H3 线上本就是小写，保留线上小写。取值接口
//（Response.Header / HeaderValues）一直大小写不敏感，不受影响。
// 注意：此前 H1 路径给出的是 canonical 形式（"Content-Type"）。依赖该形式的调用方
// 请改用大小写不敏感的 Header()/HeaderValues()。

import (
	"bufio"
	"bytes"
	"io"
	"sort"
)

// headerEnd 是 HTTP/1 响应头的结束标记（空行）。
var headerEnd = []byte("\r\n\r\n")

// headerRecorder 放在连接与 bufio.Reader 之间，记录"当前这次响应的头阶段"读到的字节。
// 每个响应开始前调用 reset；见到头结束空行后停止记录，body 的读取不再产生开销
// （只剩一次 done 判断）。非并发：一条连接同一时刻只有一个响应在读。
type headerRecorder struct {
	r    io.Reader
	buf  bytes.Buffer
	done bool // 已见到头结束空行，停止记录
}

func newHeaderRecorder(r io.Reader) *headerRecorder {
	return &headerRecorder{r: r}
}

// reset 开始记录下一个响应。
func (h *headerRecorder) reset() {
	h.buf.Reset()
	h.done = false
}

func (h *headerRecorder) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if !h.done && n > 0 {
		h.buf.Write(p[:n])
		// 在"已记录 + 本块"上找结束标记（标记可能跨两次 Read）；找到就截断到
		// 标记末尾并停止记录——其后的 body 字节不进入缓冲。
		// 追加前缓冲里一定没有完整标记（否则上一步已 done），所以这里的查找
		// 同时覆盖"标记在本块内"与"标记跨块"两种情形；缓冲始终有界。
		if i := bytes.Index(h.buf.Bytes(), headerEnd); i >= 0 {
			h.buf.Truncate(i + len(headerEnd))
			h.done = true
		}
	}
	return n, err
}

// orderedHeaders 返回按服务端发送顺序排列的响应头（保留原始大小写）。
// 解析不出任何头时返回 nil，调用方回落到 map 顺序。
func (h *headerRecorder) orderedHeaders() [][2]string {
	raw := h.buf.Bytes()
	if i := bytes.Index(raw, headerEnd); i >= 0 {
		raw = raw[:i]
	}
	lines := splitHeaderLines(raw)
	if len(lines) < 2 { // 至少要有状态行 + 1 个头
		return nil
	}
	out := make([][2]string, 0, len(lines)-1)
	for _, line := range lines[1:] {
		// 折行（obs-fold）：以空格/制表符开头的续行并入上一行的值。
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1][1] += " " + string(bytes.TrimLeft(line, " \t"))
			continue
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		out = append(out, [2]string{
			string(name),
			string(bytes.TrimLeft(value, " \t")),
		})
	}
	return out
}

// splitHeaderLines 按 CRLF（兼容裸 LF）切分响应头区块。
func splitHeaderLines(raw []byte) [][]byte {
	var out [][]byte
	for len(raw) > 0 {
		i := bytes.IndexByte(raw, '\n')
		if i < 0 {
			out = append(out, raw)
			break
		}
		line := raw[:i]
		raw = raw[i+1:]
		out = append(out, bytes.TrimSuffix(line, []byte("\r")))
	}
	return out
}

// headerMap 约束所有 Header map 类型（net/http.Header、fhttp.Header、quic-go 的
// Header 底层都是 map[string][]string）。
type headerMap interface {
	~map[string][]string
}

// headersFromMap 是无序回落：由 Header map 构建头切片。
// map 迭代顺序随机，这里排成确定次序，至少同一响应每次结果相同（可复现）。
func headersFromMap[M headerMap](h M) [][2]string {
	out := make([][2]string, 0, len(h))
	for name, vals := range h {
		for _, v := range vals {
			out = append(out, [2]string{name, v})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i][0] != out[j][0] {
			return out[i][0] < out[j][0]
		}
		return out[i][1] < out[j][1]
	})
	return out
}

// orderedOrFallback 优先用有序结果；为空时回落到确定次序的 map 结果。
func orderedOrFallback[M headerMap](ordered [][2]string, h M) [][2]string {
	if len(ordered) > 0 {
		return ordered
	}
	return headersFromMap(h)
}

// h1Reader 返回 entry 的 H1 读缓冲；首次调用时在连接之上套上响应头记录器。
// 之后每次读响应前调用 resetForResponse，读完后用 orderedHeaders 取序。
func (e *poolEntry) h1Reader() *bufio.Reader {
	if e.br == nil {
		e.hr = newHeaderRecorder(e.tc.uconn)
		e.br = bufio.NewReader(e.hr)
	}
	return e.br
}

// resetResponseHeaderRecorder 开始记录下一个响应的头（keep-alive 复用连接时每个响应都要调）。
func (e *poolEntry) resetResponseHeaderRecorder() {
	if e.hr != nil {
		e.hr.reset()
	}
}

// orderedResponseHeaders 返回刚读过的那个响应的服务端原始头序（无法取得时为 nil）。
func (e *poolEntry) orderedResponseHeaders() [][2]string {
	if e.hr == nil {
		return nil
	}
	return e.hr.orderedHeaders()
}

// headersFromOrdered 把"下标对齐的名字表 + 值表"（fhttp / quic-go fork 在响应上
// 保留的服务端原始顺序）构建成头切片。任一表为空或长度不齐时返回 nil（回落到 map）。
func headersFromOrdered(names, values []string) [][2]string {
	if len(names) == 0 || len(names) != len(values) {
		return nil
	}
	out := make([][2]string, 0, len(names))
	for i := range names {
		out = append(out, [2]string{names[i], values[i]})
	}
	return out
}
