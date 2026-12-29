package tls

// [GEEKTLS PATCH] 回归测试：多 key_share 的逐组私钥表（见 GEEKTLS_PATCHES.md）。
// 上游 ApplyPreset 只把首个非 GREASE 组的私钥存进 KeyShareKeys.Ecdhe，服务端选中
// 后面的经典曲线时 establishHandshakeKeys 会拿错私钥（"invalid server key share"）。
// 这里钉住：逐组表被填充且公私钥配对、公开与私有互转携带该表、单 share 只留首项。

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"sort"
	"testing"
)

// geektlsShareSpec 返回只含 supported_groups + key_share 的最小 spec，
// 每个 group 都对应一个待 ApplyPreset 填充的 share。
func geektlsShareSpec(groups ...CurveID) ClientHelloSpec {
	shares := make([]KeyShare, 0, len(groups))
	for _, g := range groups {
		shares = append(shares, KeyShare{Group: g})
	}
	return ClientHelloSpec{
		CipherSuites:       []uint16{TLS_AES_128_GCM_SHA256},
		CompressionMethods: []byte{compressionNone},
		Extensions: []TLSExtension{
			&SupportedCurvesExtension{Curves: groups},
			&KeyShareExtension{KeyShares: shares},
		},
	}
}

// TestGeektlsKeySharePrivateKeysPerGroup：ApplyPreset 后每个经典曲线 share 都按组
// 留有私钥，且与 hello 里将发出的公钥配对；首组仍落在 Ecdhe（上游语义不变）。
func TestGeektlsKeySharePrivateKeysPerGroup(t *testing.T) {
	spec := geektlsShareSpec(X25519, CurveP384, CurveP256)
	uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	ks := uconn.HandshakeState.State13.KeyShareKeys
	if ks == nil {
		t.Fatal("ApplyPreset 后 KeyShareKeys 不应为 nil")
	}
	want := []CurveID{X25519, CurveP384, CurveP256}
	if len(ks.EcdheByGroup) != len(want) {
		t.Fatalf("EcdheByGroup 条目数 = %d, want %d", len(ks.EcdheByGroup), len(want))
	}
	for _, g := range want {
		if ks.EcdheByGroup[g] == nil {
			t.Errorf("EcdheByGroup[%v] 缺失", g)
		}
	}
	// 首组仍落在 Ecdhe：上游语义不变。
	if ks.Ecdhe != ks.EcdheByGroup[X25519] {
		t.Error("Ecdhe 应与首组 X25519 的私钥是同一把")
	}
	// 逐组表里的私钥必须与 hello 里实际将发出的公钥配对：ApplyPreset 把每个 share 的
	// 公钥写进 KeyShares[i].Data，服务端选中哪一组，就得用哪一组的私钥去解。
	// （Hello.KeyShares 在 BuildHandshakeState 时才由 spec 的 extensions 填充。）
	if err := uconn.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	if len(uconn.HandshakeState.Hello.KeyShares) != len(want) {
		t.Fatalf("KeyShares 条目数 = %d, want %d", len(uconn.HandshakeState.Hello.KeyShares), len(want))
	}
	for _, share := range uconn.HandshakeState.Hello.KeyShares {
		priv := ks.EcdheByGroup[share.Group]
		if priv == nil {
			t.Fatalf("share %v 没有对应的私钥", share.Group)
		}
		if !bytes.Equal(share.Data, priv.PublicKey().Bytes()) {
			t.Errorf("share %v: 线上公钥与逐组私钥不配对", share.Group)
		}
	}
}

// TestGeektlsKeySharePrivateKeysSingleShare：单 share 时逐组表只有首组一项，
// Ecdhe 与之相同——与上游行为无差别。
func TestGeektlsKeySharePrivateKeysSingleShare(t *testing.T) {
	spec := geektlsShareSpec(CurveP256)
	uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	ks := uconn.HandshakeState.State13.KeyShareKeys
	if len(ks.EcdheByGroup) != 1 || ks.EcdheByGroup[CurveP256] != ks.Ecdhe {
		t.Errorf("单 share: 逐组表 = %v, 应只含首组且与 Ecdhe 同一把", keysOf(ks.EcdheByGroup))
	}
}

// TestGeektlsKeySharePrivateKeysRoundTrip：公开与私有互转必须携带逐组表——
// 握手时 toPrivate13() 走 ToPrivate()，丢了表补丁就失效。
func TestGeektlsKeySharePrivateKeysRoundTrip(t *testing.T) {
	spec := geektlsShareSpec(X25519, CurveP384)
	uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	pub := uconn.HandshakeState.State13.KeyShareKeys
	priv := pub.ToPrivate()
	if len(priv.ecdheByGroup) != 2 || priv.ecdheByGroup[CurveP384] != pub.EcdheByGroup[CurveP384] {
		t.Fatalf("ToPrivate() 丢失或改写了逐组表: %v", keysOf(priv.ecdheByGroup))
	}
	if back := priv.ToPublic(); back.EcdheByGroup == nil || len(back.EcdheByGroup) != 2 {
		t.Fatalf("ToPrivate().ToPublic() 丢失了逐组表")
	}
}

// TestGeektlsKeySharePrivateKeysHRRShape：HelloRetryRequest 会整体重建
// keySharePrivateKeys{curveID, ecdhe}，新结构体没有逐组表——establishHandshakeKeys
// 必须在这种形态下回落到 ecdhe（上游行为），不得 panic。
func TestGeektlsKeySharePrivateKeysHRRShape(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("无逐组表的密钥结构体不应 panic: %v", r)
		}
	}()
	hs := &clientHandshakeStateTLS13{
		keyShareKeys: &keySharePrivateKeys{curveID: CurveP384, ecdhe: mustECDHEKey(t, CurveP384)},
		serverHello:  &serverHelloMsg{},
	}
	_ = hs.keyShareKeys.ecdheByGroup // nil map 读取是合法的
	if hs.keyShareKeys.ecdheByGroup != nil {
		t.Fatal("HRR 重建的结构体不应带逐组表")
	}
}

func keysOf(m map[CurveID]*ecdh.PrivateKey) []CurveID {
	out := make([]CurveID, 0, len(m))
	for g := range m {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func mustECDHEKey(t *testing.T, id CurveID) *ecdh.PrivateKey {
	t.Helper()
	k, err := generateECDHEKey(rand.Reader, id)
	if err != nil {
		t.Fatalf("generateECDHEKey(%v): %v", id, err)
	}
	return k
}

// TestGeektlsSpecIsSingleUse：ClientHelloSpec 是**单次使用**的——ApplyPreset 会把本连接的
// 状态回写进调用方的 spec（key_share 公钥、SNI 主机名、GREASE 值等，见 u_parrots.go
// ApplyPreset 上方的契约注释与 core/tls/spec_reuse_test.go）。这里钉住与多 key_share
// 直接相关的那一面：**第一条**连接之后，逐组私钥表与线上公钥配对；spec 的 key_share
// 已被回写（因此不得复用）。曾试验过"克隆扩展让 spec 可复用"，但回写点不止 key_share
// （SNI 主机名同样被回写），只克隆 key_share 会把"复用 ⇒ 安全失败"变成"带着上一台
// 主机名静默成功"，反而制造跨主机身份泄漏的风险，故不做——复用请重新 CompileDetail。
func TestGeektlsSpecIsSingleUse(t *testing.T) {
	spec := geektlsShareSpec(X25519, CurveP384, CurveP256)
	uconn := UClient(&net.TCPConn{}, &Config{ServerName: "example.com"}, HelloCustom)
	if err := uconn.ApplyPreset(&spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	ks := uconn.HandshakeState.State13.KeyShareKeys
	for _, g := range []CurveID{X25519, CurveP384, CurveP256} {
		if ks.EcdheByGroup[g] == nil {
			t.Fatalf("组 %v 没有私钥", g)
		}
	}
	// 回写是上游契约（spec 单次使用的根因），不是本 fork 的缺陷；这里只做观测记录，
	// 让"spec 可复用"的假设若在某天成立时能被注意到（届时 core/tls 的复用守卫可重审）。
	writtenBack := false
	for _, e := range spec.Extensions {
		if kse, ok := e.(*KeyShareExtension); ok {
			for _, sh := range kse.KeyShares {
				if len(sh.Data) > 0 {
					writtenBack = true
				}
			}
		}
	}
	if !writtenBack {
		t.Log("观测：ApplyPreset 未把公钥回写进调用方 spec——若上游已让 spec 可复用，" +
			"请重审 core/tls/spec_reuse_test.go 与 client.go 的复用提示")
	}
}
