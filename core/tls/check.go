package tlscore

// CheckProfile：gtls_check_profile 的核心实现（不发包，离线构造 + 自算回读）。
// 放在 tlscore 而非 ffi 包，保证纯 Go 可测（ffi 包需要 cgo）。

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	utls "github.com/geekbyter/geektls/core/third_party/utls-refraction"

	"github.com/geekbyter/geektls/core/profiles"
)

// CheckResult 是 gtls_check_profile 的返回载荷。
type CheckResult struct {
	JA3      string             `json:"ja3"`
	JA3Hash  string             `json:"ja3_hash"`
	JA4      string             `json:"ja4"`
	WireLen  int                `json:"wire_len"` // 估算的 ClientHello record 总长（session id 按 32 字节计；SNI 主机名握手时才定，整个 SNI 扩展不计入）
	Warnings []profiles.Warning `json:"warnings"`
}

// CheckProfile 统一处理六种入参：完整 profile JSON、
// {"ja3"/"ja4"/"ja4r"/"clienthello_hex":...} 包装 JSON、裸 JA3 串、裸 JA4R 串、
// 裸 JA4 短哈希串（哈希不可逆 ⇒ 反查内置预设，见 ResolveJA4Preset）、
// **内置预设名**（与 CLI 的 `check-profile <预设名>` 同义；放在这里而不是绑定层，
// 是为了让 Python / Node / Go / CLI 四个入口对同一入参给出同一结果）。
func CheckProfile(input string) (*CheckResult, error) {
	p, warnings, err := profileFromInput(input)
	if err != nil {
		return nil, err
	}
	if p.TLS == nil || p.TLS.Detail == nil {
		return nil, fmt.Errorf("profile has no tls.detail to compile")
	}
	// 用户输入统一做重放自洽归一（pre_shared_key 占位双向约束），
	// 让 check 的结果等于"引擎实际会发出的形状"。
	warnings = append(warnings, profiles.NormalizeForReplay(p)...)
	// 用基准序编译：开 extension_permutation 的预设线上每连接洗牌，JA3 不是
	// 常量；离线自检给一个稳定的基准值，并在 warnings 里说明这一点（JA4 因排序
	// 语义不受洗牌影响，两种编译结果一致）。
	if p.TLS.Detail.ExtensionPermutation {
		warnings = append(warnings, profiles.Warning{
			Code: "extension_permutation",
			Message: "该指纹开启 extension_permutation：线上扩展顺序每连接随机洗牌，JA3/JA3Hash 每次连接都不同；" +
				"此处给出的是声明序（基准序）的 JA3，可用于与同一基准的对拍。JA4 按排序计算，不受洗牌影响",
		})
	}
	// padding_to 是"按未填充总长判定"的策略，而 ECH GREASE 负载长度每连接随机：
	// 两者叠加时 padding 扩展可能时有时无，JA3 的扩展段随之多/少一项 21。
	if hasPaddingTo(p.TLS.Detail) && hasECHGrease(p.TLS.Detail) {
		warnings = append(warnings, profiles.Warning{
			Code: "padding_length_dependent",
			Message: "该指纹同时含 padding_to 与 ECH GREASE：padding 是否出现取决于 ClientHello 未填充总长，" +
				"而 ECH GREASE 负载长度每连接随机 ⇒ 线上 JA3 的扩展段可能在连接间多/少一项 21。" +
				"此处按 ECH 的首个候选长度评估（基准形态）",
		})
	}
	// 历史：这里曾对"key_share 在首组之外含经典 NIST 曲线"的形态报
	// key_share_single_key_limitation 告警（上游 uTLS 只保留首个 share 的私钥，服务端
	// 选中非首组时握手失败）。该限制已由 in-tree fork 修复（见
	// third_party/utls-refraction/GEEKTLS_PATCHES.md patch #1），线上握手已由
	// tests/e2e/multi_keyshare_test.go 对全部该形态预设钉住，告警随之移除——
	// 保留一条"会失败"的告警是对用户的误导。形态判定 SecondaryNISTKeyShares 保留，
	// 供测试与其他自检复用。
	spec, err := CompileDetailCanonical(p.TLS.Detail)
	if err != nil {
		return nil, err
	}
	// ECH GREASE 的负载长度每连接随机（Chrome 四选一、Firefox 两组候选），而
	// padding_to 策略按"未填充总长"判定——随机长度会让 padding 在离线结果里
	// 时有时无，JA3/JA3Hash 随之抖动。离线自检把随机项钉到**第一个候选**
	//（基准形态）以得到可复现的值；线上实际发出的长度仍是随机的。
	freezeECHGrease(spec)

	ja3 := ComputeJA3(spec)
	if warnings == nil {
		warnings = []profiles.Warning{}
	}
	return &CheckResult{
		JA3:      ja3,
		JA3Hash:  JA3Hash(ja3),
		JA4:      ComputeJA4(spec),
		WireLen:  estimateClientHelloLen(spec),
		Warnings: warnings,
	}, nil
}

func profileFromInput(input string) (*profiles.Profile, []profiles.Warning, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return nil, nil, fmt.Errorf("empty input")
	}

	if strings.HasPrefix(s, "{") {
		// 先试便捷入口包装：{"ja3":...} / {"ja4r":...} / {"clienthello_hex":...}
		var probe struct {
			JA3            string `json:"ja3"`
			JA4            string `json:"ja4"`
			JA4R           string `json:"ja4r"`
			ClientHelloHex string `json:"clienthello_hex"`
		}
		if err := json.Unmarshal([]byte(s), &probe); err != nil {
			return nil, nil, fmt.Errorf("malformed JSON: %v", err)
		}
		switch {
		case probe.JA3 != "":
			return profiles.FromJA3(probe.JA3)
		case probe.JA4R != "":
			return profiles.FromJA4R(probe.JA4R)
		case probe.JA4 != "":
			return profileFromJA4Input(probe.JA4)
		case probe.ClientHelloHex != "":
			return profiles.FromClientHelloHex(probe.ClientHelloHex)
		}

		// 完整 profile JSON；tls 节内也可带便捷入口。
		p, err := profiles.Parse([]byte(s))
		if err != nil {
			return nil, nil, err
		}
		if p.TLS != nil && p.TLS.Detail == nil {
			switch {
			case p.TLS.JA3 != "":
				return profiles.FromJA3(p.TLS.JA3)
			case p.TLS.JA4R != "":
				return profiles.FromJA4R(p.TLS.JA4R)
			case p.TLS.ClientHelloHex != "":
				return profiles.FromClientHelloHex(p.TLS.ClientHelloHex)
			}
		}
		return p, nil, nil
	}

	// 裸串：JA4 形如 t13d1516h2_<12位>_<12位>；JA4R 形如 t13d1516h2_002f,...（四段）；
	// JA3 形如 771,4865-...-23-...。
	// 注意顺序：JA4 短哈希（三段、无逗号）必须先判——isJA4RShape 对"第一段像 t13d… +
	// 含下划线"是宽松的，会把它一起吞掉。
	if isJA4HashShape(s) {
		return profileFromJA4Input(s)
	}
	if isJA4RShape(s) {
		return profiles.FromJA4R(s)
	}
	if isJA3Shape(s) {
		return profiles.FromJA3(s)
	}
	// 裸 hex：ClientHello record 的原始字节（pcap / 抓包工具 / 采集端直接可得的形态）。
	// 这是"抓包 -> 装载"链路的入口：Wireshark/tshark/服务器端采集器给出的就是这段字节。
	if isClientHelloHexShape(s) {
		return profiles.FromClientHelloHex(s)
	}
	// 内置预设名（含旧名别名）：CLI 的 check-profile 一直支持，这里把它下沉到
	// core，三语言绑定不必各自再实现一遍名字展开。预设已由守门测试保证自洽，
	// 不再过 NormalizeForReplay（与 impersonate 装载路径同口径）。
	if p, err := profiles.Get(s); err == nil {
		return p, nil, nil
	}
	return nil, nil, fmt.Errorf("input is neither a preset name, profile JSON, JA3, JA4, JA4R, nor clienthello hex")
}

// isClientHelloHexShape 判断裸串是否像 ClientHello record 的 hex（只做形状判断，
// 真正解析交给 FromClientHelloHex，报错也是结构化的）：
// 纯 hex 字符、长度 ≥ 32 字节、且开头是 TLS record 头（type=22，版本 0x03 0x0x）
// + handshake type=0x01。宽松度与 isJA3Shape 相当。
func isClientHelloHexShape(s string) bool {
	if len(s) < 64 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	return len(b) >= 32 && b[0] == 22 && b[1] == 3 && b[2] <= 4 && b[5] == 1
}

// profileFromJA4Input 处理 "ja4" 字段与裸 JA4 串（语义见 tlscore.ResolveJA4Profile）。
func profileFromJA4Input(v string) (*profiles.Profile, []profiles.Warning, error) {
	return ResolveJA4Profile(v)
}

func isJA4RShape(s string) bool {
	if len(s) < 10 {
		return false
	}
	if s[0] != 't' && s[0] != 'q' && s[0] != 'd' {
		return false
	}
	if s[3] != 'd' && s[3] != 'i' {
		return false
	}
	for _, c := range s[1:3] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return strings.Contains(s, "_")
}

func isJA3Shape(s string) bool {
	if strings.ContainsAny(s, "_ ") {
		return false
	}
	sections := strings.Split(s, ",")
	if len(sections) != 5 {
		return false
	}
	for _, c := range sections[0] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(sections[0]) > 0
}

// freezeECHGrease 把 spec 里的 ECH GREASE 扩展钉到基准形态：候选套件与候选
// 负载长度各只保留第一项，使 uTLS 的懒初始化（Len 时随机挑选）变成确定性的。
// 仅用于离线自检——线上握手仍按完整候选集逐连接随机。
func freezeECHGrease(spec *utls.ClientHelloSpec) {
	for _, e := range spec.Extensions {
		ech, ok := e.(*utls.GREASEEncryptedClientHelloExtension)
		if !ok {
			continue
		}
		if len(ech.CandidateCipherSuites) > 1 {
			ech.CandidateCipherSuites = ech.CandidateCipherSuites[:1]
		}
		if len(ech.CandidatePayloadLens) > 1 {
			ech.CandidatePayloadLens = ech.CandidatePayloadLens[:1]
		}
	}
}

// estimateClientHelloLen 估算 ClientHello 的 TLS record 总长。
// session id 按 uTLS 默认的 32 字节随机值计；padding 策略按其 functor 对
// 未填充总长求值。这是估算值：真实值以握手时 uTLS 序列化为准。
// 已知偏差（唯一一项）：SNI 扩展的主机名在握手时才由 sni 策略确定，离线 spec 里为空
// （Len()=0），因此 wire_len 比线上少**整个 SNI 扩展**的长度——线上 SNI 扩展长
// 4 + 2 + 1 + 2 + len(host)（如 "example.com" 为 20）。除此之外与 e2e 实测逐字节一致
// （见 tests/e2e TestPresetsLoopback 与 tls/check_test.go 的长度断言）。
func estimateClientHelloLen(spec *utls.ClientHelloSpec) int {
	// unpadded 已经是"base + 全部非 padding 扩展"的未填充总长（见 effectiveExtensions），
	// 这里只需再加上 padding 扩展自身（若策略判定要补）。此前这里把每个扩展又加了一遍
	// ——扩展长度被重复计算，wire_len 恒偏大一个"扩展总长"（Chrome 系预设约 1.4KB）。
	_, unpadded := effectiveExtensions(spec)
	body := unpadded
	for _, e := range spec.Extensions {
		pad, ok := e.(*utls.UtlsPaddingExtension)
		if !ok {
			continue
		}
		if pad.WillPad {
			body += pad.Len()
			continue
		}
		if pad.GetPaddingLen == nil {
			continue
		}
		if n, will := pad.GetPaddingLen(unpadded); will {
			body += 4 + n
		}
	}
	// 未初始化的 PSK 扩展线上省略，但它的长度已计入 unpadded，这里扣回。
	for _, e := range spec.Extensions {
		if psk, ok := e.(*utls.UtlsPreSharedKeyExtension); ok && !psk.IsInitialized() {
			body -= extSpecLen(e)
		}
	}
	return 5 + 4 + body // record 头 + handshake 头
}

// effectiveExtensions 返回线上实际会出现的扩展列表与未填充总长：
// padding 扩展的 WillPad 要到握手时按总长决定，spec 阶段用 functor 对
// 未填充总长求值，不会填充时剔除该扩展（否则自算 JA3/JA4 与线上不一致）。
func effectiveExtensions(spec *utls.ClientHelloSpec) ([]utls.TLSExtension, int) {
	unpadded := clientHelloBaseLen(spec)
	for _, e := range spec.Extensions {
		if _, ok := e.(*utls.UtlsPaddingExtension); ok {
			continue
		}
		unpadded += extSpecLen(e)
	}
	out := make([]utls.TLSExtension, 0, len(spec.Extensions))
	for _, e := range spec.Extensions {
		if pad, ok := e.(*utls.UtlsPaddingExtension); ok && !pad.WillPad {
			if pad.GetPaddingLen == nil {
				continue
			}
			if _, will := pad.GetPaddingLen(unpadded); !will {
				continue
			}
		}
		// 未初始化的 PSK 扩展（无缓存票据）线上省略，不计入指纹
		if psk, ok := e.(*utls.UtlsPreSharedKeyExtension); ok && !psk.IsInitialized() {
			continue
		}
		out = append(out, e)
	}
	return out, unpadded
}

// clientHelloBaseLen 是扩展之前的 ClientHello body 长度
// （legacy_version + random + session_id + ciphers + compression + 扩展总长字段）。
func clientHelloBaseLen(spec *utls.ClientHelloSpec) int {
	return 2 + 32 + // legacy_version + random
		1 + 32 + // session_id（uTLS 默认随机 32 字节）
		2 + 2*len(spec.CipherSuites) +
		1 + len(spec.CompressionMethods) +
		2 // extensions 总长度字段
}

// extSpecLen 是扩展在 spec 阶段的线上长度；key_share 的密钥此时尚未生成，
// 按组的公钥长度补算。
func extSpecLen(e utls.TLSExtension) int {
	if ks, ok := e.(*utls.KeyShareExtension); ok {
		return keyShareExtLen(ks)
	}
	return e.Len()
}

// keyShareExtLen 估算 key_share 扩展长度：spec 阶段密钥未生成（Data 为空），
// 按组的公钥长度补算。
func keyShareExtLen(e *utls.KeyShareExtension) int {
	inner := 0
	for _, ks := range e.KeyShares {
		inner += 4 + keyShareDataLen(ks.Group, len(ks.Data))
	}
	return 4 + 2 + inner
}

func keyShareDataLen(group utls.CurveID, actual int) int {
	if actual > 0 {
		return actual
	}
	switch group {
	case utls.GREASE_PLACEHOLDER:
		return 1
	case utls.X25519:
		return 32
	case utls.X25519MLKEM768:
		return 1184 + 32 // ML-KEM-768 封装钥 + X25519 公钥
	case utls.X25519Kyber768Draft00:
		// Chrome 101–120 时代的 PQ 混合组：Kyber768 草案公钥 1184 + X25519 公钥 32，
		// 与 X25519MLKEM768 等长（实测 uTLS 线上 1216 字节）。此前缺这一条会返回 0：
		// 只要 spec 没被 ApplyPreset 写入真实公钥（离线 CheckProfile 走
		// CompileDetailCanonical 即是如此），含该组的预设的 ClientHello 长度就被
		// 少算 1216 字节，padding_to 的"是否补齐"判定随之出错。
		return 1184 + 32
	case utls.CurveP256:
		return 65
	case utls.CurveP384:
		return 97
	case utls.CurveP521:
		return 133
	}
	return 0
}

// hasPaddingTo 报告 detail 是否含按策略填充的 padding 扩展（padding_to）。
func hasPaddingTo(d *profiles.Detail) bool {
	for _, e := range d.Extensions {
		if e.Type == 21 && e.Data == "" && e.PaddingLen == 0 && e.PaddingTo > 0 {
			return true
		}
	}
	return false
}

// hasECHGrease 报告 detail 是否含 GREASE 形态的 ECH 扩展。
func hasECHGrease(d *profiles.Detail) bool {
	for _, e := range d.Extensions {
		if e.Type == 65037 && e.Data == "" && (e.ECH == nil || e.ECH.Mode == "" || e.ECH.Mode == "grease") {
			return true
		}
	}
	return false
}

// nistCurveIDs 是经典 NIST 素数曲线（P-256/P-384/P-521）。它们在 uTLS 里没有
// 像 X25519MLKEM768 那样的专门私钥字段，多组共存时只有首组的私钥被保留。
var nistCurveIDs = map[uint16]string{
	0x0017: "secp256r1",
	0x0018: "secp384r1",
	0x0019: "secp521r1",
}

// SecondaryNISTKeyShares 返回 key_share 里"排在首个非 GREASE 组之后"的经典 NIST 曲线，
// 分两档：high = P-384/P-521（Go 1.26+ 服务端默认偏好靠前，默认配置即会选中）；
// low = P-256（仅服务端显式偏好时被选中）。两档都为空表示不存在这种形态。
// 这类预设的握手正确性由 in-tree uTLS fork 的逐组私钥表保证（见
// third_party/utls-refraction/GEEKTLS_PATCHES.md），并由 tests/e2e 的
// TestMultiKeyShareHandshake 钉住；本函数供该测试与形态分析复用。
func SecondaryNISTKeyShares(d *profiles.Detail) (high, low []string) {
	if d == nil {
		return nil, nil
	}
	for _, e := range d.Extensions {
		if e.Type != 51 {
			continue
		}
		seenFirst := false
		for _, ks := range e.KeyShares {
			v, ok := groupValue(ks)
			if !ok || profiles.IsGrease(v) {
				continue
			}
			if !seenFirst {
				seenFirst = true
				continue
			}
			switch v {
			case 0x0018, 0x0019:
				high = append(high, nistCurveIDs[v])
			case 0x0017:
				low = append(low, nistCurveIDs[v])
			}
		}
		return high, low
	}
	return nil, nil
}

// groupValue 解析 key_shares/groups 的一个条目（组名或 0x hex）；"grease" 与未知值返回 false。
func groupValue(s string) (uint16, bool) {
	if v, ok := profiles.NamedGroups[s]; ok {
		return v, true
	}
	if v, err := profiles.ParseHex16(s); err == nil {
		return v, true
	}
	return 0, false
}
