package tlscore

// CheckProfile 四种入参形态的覆盖（P1-T6 FFI 的核心逻辑，纯 Go 可测）。

import (
	"strings"
	"testing"

	utls "github.com/geekbyter/geektls/core/third_party/utls-refraction"

	"github.com/geekbyter/geektls/core/profiles"
)

const testJA3 = "771,4865-4866-4867,0-10-11,29-23,0"

const testJA4R = "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"

func TestCheckProfileBareJA3(t *testing.T) {
	r, err := CheckProfile(testJA3)
	if err != nil {
		t.Fatalf("CheckProfile: %v", err)
	}
	// JA3 入口应回算出同结构 JA3（version 恒 771）
	if !strings.HasPrefix(r.JA3, "771,4865-4866-4867,") {
		t.Errorf("ja3 = %q", r.JA3)
	}
	if len(r.JA3Hash) != 32 {
		t.Errorf("ja3_hash = %q", r.JA3Hash)
	}
	if len(r.Warnings) == 0 {
		t.Error("JA3 entry must carry loss warnings")
	}
	if r.WireLen <= 0 {
		t.Errorf("wire_len = %d", r.WireLen)
	}
	// JA4 结构：t 标志 + 10 字符 a 段 + 两段 12 字符 hash
	parts := strings.Split(r.JA4, "_")
	if len(parts) != 3 || len(parts[0]) != 10 || len(parts[1]) != 12 || len(parts[2]) != 12 {
		t.Errorf("ja4 = %q malformed", r.JA4)
	}
}

func TestCheckProfileBareJA4R(t *testing.T) {
	r, err := CheckProfile(testJA4R)
	if err != nil {
		t.Fatalf("CheckProfile: %v", err)
	}
	// JA4R 的 ciphers/extensions 是排序的；JA4 对这两段本来就排序哈希，
	// 因此 JA4R → detail → JA4 应当完全还原原指纹。
	if r.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Errorf("ja4 = %q, want FoxIO spec example value", r.JA4)
	}
}

func TestCheckProfileWrappedEntries(t *testing.T) {
	for name, input := range map[string]string{
		"wrapped ja3":  `{"ja3":"` + testJA3 + `"}`,
		"wrapped ja4r": `{"ja4r":"` + testJA4R + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := CheckProfile(input); err != nil {
				t.Fatalf("CheckProfile: %v", err)
			}
		})
	}
}

func TestCheckProfileFullJSON(t *testing.T) {
	input := `{"name":"t","tls":{"detail":{
	  "ciphers":["0x1301","0x1302"],
	  "extensions":[
	    {"type":0,"sni":"example.com"},
	    {"type":16,"alpn":["h2"]},
	    {"type":43,"versions":["0x0304"]},
	    {"type":13,"sig_algs":["0x0403"]}
	  ]}}}`
	r, err := CheckProfile(input)
	if err != nil {
		t.Fatalf("CheckProfile: %v", err)
	}
	// 自洽归一（core/profiles/replay.go）：该 detail 声明了 TLS 1.3 却没有
	// pre_shared_key(41) 占位 ⇒ 补一个空占位并告警（占位不计入 JA3/JA4、无票据时不上线）。
	if len(r.Warnings) != 1 || r.Warnings[0].Code != "psk_placeholder_added" {
		t.Errorf("detail path 应只报 psk_placeholder_added，实际 %+v", r.Warnings)
	}
	if !strings.HasPrefix(r.JA4, "t13d") {
		t.Errorf("ja4 = %q, want TLS1.3 + SNI-d flag", r.JA4)
	}
}

func TestCheckProfileErrors(t *testing.T) {
	for name, input := range map[string]string{
		"empty":         "",
		"garbage":       "not-a-fingerprint",
		"bad json":      `{"ja3":`,
		"no detail":     `{"name":"x","tls":{}}`,
		"ja3 bad inner": `{"ja3":"771"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := CheckProfile(input); err == nil {
				t.Error("expected error")
			}
		})
	}
}

// TestCheckProfileAcceptsPresetName：内置预设名（含旧名别名）作为入参与 CLI
// `check-profile <预设名>` 同义——此前只有 CLI 做了名字展开，Python / Node 的
// check_profile("chrome_133") 直接报 invalid_profile，三语言行为不一致。
func TestCheckProfileAcceptsPresetName(t *testing.T) {
	for _, name := range []string{"chrome_133", "chrome_133_windows", "firefox_120", "safari_18_6_macos"} {
		res, err := CheckProfile(name)
		if err != nil {
			t.Fatalf("CheckProfile(%q): %v", name, err)
		}
		// 与"展开成 JSON 再检查"必须给出同一指纹（CLI 旧行为的等价性）。
		b, err := profiles.Describe(name)
		if err != nil {
			t.Fatal(err)
		}
		ref, err := CheckProfile(string(b))
		if err != nil {
			t.Fatal(err)
		}
		if res.JA4 != ref.JA4 || res.JA3Hash != ref.JA3Hash {
			t.Errorf("%s: 按名 (%s/%s) 与按 JSON (%s/%s) 结果不一致",
				name, res.JA4, res.JA3Hash, ref.JA4, ref.JA3Hash)
		}
	}
	// 非预设名仍报错，且错误信息列出了预设名这一合法形态。
	if _, err := CheckProfile("not_a_preset_xyz"); err == nil {
		t.Error("未知预设名应报错")
	} else if !strings.Contains(err.Error(), "preset name") {
		t.Errorf("错误信息应提示可用预设名，得到 %q", err)
	}
	// 含路径分隔符的"名字"不得读文件系统。
	if _, err := CheckProfile("../../etc/passwd"); err == nil {
		t.Error("路径形态的入参应被拒绝")
	}
}

// TestCheckProfileJA3IsStableForPermutedPresets：开 extension_permutation 的预设
// 占内置集的一半以上；离线 check_profile 对它们必须给出**稳定**的 JA3/JA3Hash
// （基准序），否则用户拿这个值去对拍必然每次都对不上。同时必须带
// extension_permutation 告警，说明线上 JA3 每连接不同。
func TestCheckProfileJA3IsStableForPermutedPresets(t *testing.T) {
	permuted := 0
	for _, name := range profiles.List() {
		p, err := profiles.Get(name)
		if err != nil || p.TLS == nil || p.TLS.Detail == nil || !p.TLS.Detail.ExtensionPermutation {
			continue
		}
		permuted++
		var first string
		for i := 0; i < 5; i++ {
			res, err := CheckProfile(name)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if i == 0 {
				first = res.JA3Hash
				found := false
				for _, w := range res.Warnings {
					if w.Code == "extension_permutation" {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: 开洗牌的预设应带 extension_permutation 告警", name)
				}
				continue
			}
			if res.JA3Hash != first {
				t.Fatalf("%s: JA3Hash 不稳定（第 %d 次 %s != 首次 %s）", name, i, res.JA3Hash, first)
			}
		}
	}
	if permuted < 100 {
		t.Fatalf("内置集里开洗牌的预设应有 220+ 条，实际数到 %d（测试前提变了？）", permuted)
	}
	t.Logf("验证了 %d 个洗牌预设的 JA3 稳定性", permuted)
}

// TestCheckProfileCanonicalJA3MatchesShuffledJA4：基准序编译不改变 JA4
// （JA4 按排序计算）——保证"换编译方式"没有动到指纹语义。
func TestCheckProfileCanonicalJA3MatchesShuffledJA4(t *testing.T) {
	for _, name := range []string{"chrome_133", "chrome_154_windows", "edge_153_windows", "firefox_156_windows"} {
		p, _ := profiles.Get(name)
		canon, err := CompileDetailCanonical(p.TLS.Detail)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			shuf, err := CompileDetail(p.TLS.Detail)
			if err != nil {
				t.Fatal(err)
			}
			if ComputeJA4(canon) != ComputeJA4(shuf) {
				t.Errorf("%s: 基准序与洗牌序的 JA4 应一致（%s vs %s）", name, ComputeJA4(canon), ComputeJA4(shuf))
			}
		}
	}
}

// TestCheckProfileNoKeyShareLimitationWarning：历史上这里对"key_share 在首组之外含
// 经典 NIST 曲线"的预设报 key_share_single_key_limitation 告警（上游 uTLS 只保留首个
// share 的私钥，服务端选中非首组时握手失败）。该限制已由 in-tree uTLS fork 修复，
// 告警随之移除——离线自检不得再对这种形态说"握手会失败"。同时钉住形态判定
// SecondaryNISTKeyShares 仍然准确：high 档恰为修复前对默认 Go 服务端必失败的 4 条。
func TestCheckProfileNoKeyShareLimitationWarning(t *testing.T) {
	var high, low []string
	for _, name := range profiles.List() {
		res, err := CheckProfile(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, w := range res.Warnings {
			if w.Code == "key_share_single_key_limitation" {
				t.Errorf("%s: 该限制已修复，不应再报 key_share_single_key_limitation（%q）", name, w.Message)
			}
		}
		p, err := profiles.Get(name)
		if err != nil {
			t.Fatalf("Get(%s): %v", name, err)
		}
		h, l := SecondaryNISTKeyShares(p.TLS.Detail)
		if len(h) > 0 {
			high = append(high, name)
		}
		if len(l) > 0 {
			low = append(low, name)
		}
	}
	// high 档：非首组含 P-384/P-521，Go 1.26+ 服务端默认偏好会直接选中——修复前必失败的 4 条。
	wantHigh := []string{"curl_8_14_1_2", "curl_8_16_0", "powershell_5_1_26100_6899_zh_cn", "powershell_7_5_3"}
	if strings.Join(high, ",") != strings.Join(wantHigh, ",") {
		t.Errorf("high 档形态集合应恰为修复前必失败的 4 条： got %v / want %v", high, wantHigh)
	}
	// low 档：非首组含 P-256（Firefox 系），修复前仅在服务端显式偏好 P-256 时失败。
	for _, name := range []string{"firefox_120_windows", "firefox_156_windows"} {
		if !strings.Contains(","+strings.Join(low, ",")+",", ","+name+",") {
			t.Errorf("%s 非首组含 P-256，应属 low 档形态", name)
		}
	}
	if len(low) < 20 {
		t.Errorf("low 档形态应有 20+ 条 Firefox 系预设，实际 %d（预设集变了？）", len(low))
	}
	// 不属该形态的不得被判定进来：ML-KEM+X25519 有专门私钥字段；首个 share 即 NIST 曲线时
	// 首组私钥本来就被保留。
	for _, name := range []string{"chrome_133", "chrome_154_windows", "curl_8_6_0", "safari_18_6_macos"} {
		p, err := profiles.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		if h, l := SecondaryNISTKeyShares(p.TLS.Detail); len(h) > 0 || len(l) > 0 {
			t.Errorf("%s: 不存在该形态，却被判定为 high=%v low=%v", name, h, l)
		}
	}
}

// TestKeyShareDataLenMatchesWire：keyShareDataLen 是离线 JA3/wire_len/padding 判定的
// 长度估算表。spec 未经 ApplyPreset 写入真实公钥时（离线 CheckProfile 即是如此）
// 全靠这张表按组补算；漏一个组就会把 ClientHello 长度少算一整段，padding_to 的
// "是否补齐"判定随之出错。这里把每个组的估算值钉在 uTLS **实测线上长度**上。
func TestKeyShareDataLenMatchesWire(t *testing.T) {
	cases := []struct {
		group utls.CurveID
		want  int
	}{
		{utls.GREASE_PLACEHOLDER, 1},
		{utls.X25519, 32},
		{utls.X25519MLKEM768, 1216},
		{utls.X25519Kyber768Draft00, 1216}, // Chrome 101–120 时代；此前缺这一条（返回 0）
		{utls.CurveP256, 65},
		{utls.CurveP384, 97},
		{utls.CurveP521, 133},
	}
	for _, c := range cases {
		if got := keyShareDataLen(c.group, 0); got != c.want {
			t.Errorf("keyShareDataLen(%#x) = %d, want %d", uint16(c.group), got, c.want)
		}
		// 已有真实 Data 时必须原样使用（actual 优先于估算）。
		if got := keyShareDataLen(c.group, 1234); got != 1234 {
			t.Errorf("keyShareDataLen(%#x, 1234) = %d, want 1234", uint16(c.group), got)
		}
	}
}

// TestCheckProfileWireLenMatchesWire：wire_len 必须与 e2e 实测的**单个 ClientHello record**
// 长度一致（只差不可能是已知的 SNI 主机名部分）。
//
// e2e TestPresetsLoopback 实测 chrome_101_109_safe_windows 的 ClientHello record 为
// 5 + 1528 = 1533 字节（握手全程写入 1597 = ClientHello 1533 + dummy CCS 6 + Finished 61）。
// 离线估算里 SNI 扩展为空（主机名握手时才确定，Len()=0），线上 SNI 为 "example.com"：
// 扩展长 4 + 2 + 1 + 2 + 11 = 20。
// 回归两处历史 bug：(a) 估算表缺 X25519Kyber768Draft00（少算 1216）；
// (b) 扩展长度被重复计算（多算一个"扩展总长"）。
func TestCheckProfileWireLenMatchesWire(t *testing.T) {
	const (
		wireClientHelloRecord = 1533 // e2e 实测：ClientHello record（5 字节 record 头 + 1528）
		// 线上 SNI 扩展：ext 头 4 + server_name list 2 + type 1 + len 2 + "example.com" 11
		sniExtLen = 4 + 2 + 1 + 2 + len("example.com")
	)
	res, err := CheckProfile("chrome_101_109_safe_windows")
	if err != nil {
		t.Fatal(err)
	}
	if want := wireClientHelloRecord - sniExtLen; res.WireLen != want {
		t.Errorf("wire_len = %d, want %d（实测 ClientHello record %d − SNI 扩展 %d）",
			res.WireLen, want, wireClientHelloRecord, sniExtLen)
	}
	// padding_to=512：ClientHello 已远超 512 字节，线上不应出现 padding 扩展 21。
	for _, ext := range strings.Split(strings.Split(res.JA3, ",")[2], "-") {
		if ext == "21" {
			t.Errorf("JA3 含 padding 扩展 21，但线上 ClientHello 1533B 远超 padding_to=512：ja3=%s", res.JA3)
		}
	}
}
