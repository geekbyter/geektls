package e2e

// 多 key_share 的线上握手回归（L1）：key_share 在首组之外还含经典 NIST 曲线的预设，
// 服务端选中非首组时握手必须成功。
//
// 背景：上游 uTLS 的 ApplyPreset 只保留**首个**非 GREASE share 的私钥，服务端一旦选中
// 后面的 P-384/P-256/P-521，establishHandshakeKeys 就拿错私钥，握手以
// "tls: invalid server key share" 失败。Go 1.26+ 服务端默认曲线偏好把 P-384/P-521 排在
// X25519 之前，所以默认配置的服务端就能触发。geektls 的 in-tree fork
// （core/third_party/utls-refraction，见其 GEEKTLS_PATCHES.md）为每个 share 按组保留私钥。
//
// 本测试对每条这类预设做多种服务端形态，并且用服务端的 ConnectionState 断言
// **确实**选中了目标组——否则用例可能在服务端恰好选首组时假通过。

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	utls "github.com/geekbyter/geektls/core/third_party/utls-refraction"

	"github.com/geekbyter/geektls/core/profiles"
	tlscore "github.com/geekbyter/geektls/core/tls"
)

// errHandshakeTimeout 表示握手在限定时间内未完成（net.Pipe 同步无缓冲，失败时
// 两侧会互等，必须带超时，否则整个测试二进制会挂到全局超时）。
var errHandshakeTimeout = errors.New("handshake did not complete within 15s")

// handshakeAgainstServer 用预设对 Go 标准库 TLS 服务端做一次真实握手，返回服务端
// 视角协商出的曲线。prefs 为 nil 表示服务端默认曲线偏好。
func handshakeAgainstServer(t *testing.T, p *profiles.Profile, prefs []tls.CurveID) (tls.CurveID, error) {
	t.Helper()

	serverCfg := loopbackServerConfig(t)
	serverCfg.CurvePreferences = prefs

	spec, err := tlscore.CompileDetail(p.TLS.Detail)
	if err != nil {
		t.Fatalf("CompileDetail: %v", err)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	type srvResult struct {
		curve tls.CurveID
		err   error
	}
	srvCh := make(chan srvResult, 1)
	go func() {
		srv := tls.Server(serverConn, serverCfg)
		if err := srv.Handshake(); err != nil {
			srvCh <- srvResult{err: err}
			return
		}
		srvCh <- srvResult{curve: srv.ConnectionState().CurveID}
		// 不调用 srv.Close()：close_notify 在 net.Pipe 上要等对端读，会白等 5s。
		// 两端底层 conn 由 defer 统一关闭。
	}()

	cliCh := make(chan error, 1)
	go func() {
		// 不调用 uconn.Close()：同上，close_notify 在同步无缓冲的 net.Pipe 上会阻塞到
		// uTLS 的写超时（实测每次白等 5s）。握手成功即为断言目标，连接由 defer 关闭。
		_, err := tlscore.Handshake(clientConn, &utls.Config{
			ServerName:         "example.com",
			InsecureSkipVerify: true,
		}, spec)
		cliCh <- err
	}()

	var cliErr error
	select {
	case cliErr = <-cliCh:
	case <-time.After(15 * time.Second):
		clientConn.Close()
		serverConn.Close()
		return 0, errHandshakeTimeout
	}
	var res srvResult
	if cliErr != nil {
		// 客户端先失败：服务端多半还阻塞在读上（net.Pipe 同步无缓冲）。先关两端
		// 解除它的阻塞，再取结果——否则这里要白等满一个超时。
		clientConn.Close()
		serverConn.Close()
	}
	select {
	case res = <-srvCh:
	case <-time.After(15 * time.Second):
		serverConn.Close()
		return 0, errHandshakeTimeout
	}
	if cliErr != nil {
		return res.curve, cliErr
	}
	return res.curve, res.err
}

// secondaryNISTGroups 返回预设 key_share 里排在首个非 GREASE 组之后的经典 NIST 曲线
// （与 core/tls 检查告警同一口径）。
func secondaryNISTGroups(t *testing.T, p *profiles.Profile) []tls.CurveID {
	t.Helper()
	high, low := tlscore.SecondaryNISTKeyShares(p.TLS.Detail)
	var out []tls.CurveID
	for _, name := range append(high, low...) {
		v, ok := profiles.NamedGroups[name]
		if !ok {
			t.Fatalf("未知曲线名 %q", name)
		}
		out = append(out, tls.CurveID(v))
	}
	return out
}

// TestMultiKeyShareHandshake 多 key_share 预设必须能完成握手，且服务端选中非首组时
// （这正是修复前失败的场景）也能成功。
func TestMultiKeyShareHandshake(t *testing.T) {
	var names []string
	for _, name := range profiles.List() {
		p, err := profiles.Get(name)
		if err != nil {
			t.Fatalf("Get(%s): %v", name, err)
		}
		if len(secondaryNISTGroups(t, p)) > 0 {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		t.Fatal("内置集里应存在多 key_share 形态的预设（测试前提变了？）")
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			p, err := profiles.Get(name)
			if err != nil {
				t.Fatal(err)
			}
			// 服务端默认偏好：Go 1.26+ 把 P-384/P-521 排在 X25519 之前，对
			// [X25519, P-384] 这类预设会直接选中 P-384——修复前在此失败。
			if _, err := handshakeAgainstServer(t, p, nil); err != nil {
				t.Errorf("服务端默认曲线偏好：握手失败: %v", err)
			}
			// 对预设里实际存在的每个非首组 NIST 曲线，强制服务端选它，并断言
			// 服务端**确实**选中了它（证明用例没有在"恰好选首组"时空转）。
			for _, g := range secondaryNISTGroups(t, p) {
				curve, err := handshakeAgainstServer(t, p, []tls.CurveID{g})
				if err != nil {
					t.Errorf("服务端强制选 %v：握手失败: %v", g, err)
					continue
				}
				if curve != g {
					t.Errorf("服务端强制选 %v：实际协商出 %v（用例前提不成立）", g, curve)
				}
			}
		})
	}
}

// TestMultiKeyShareHandshakeNegativeControl 反向对照：预设里**没有**非首组 NIST 曲线时，
// 服务端强制偏好该曲线无法被选中——证明上面的用例确实是在测"非首组被选中"，
// 而不是任何情况下都能握手。
func TestMultiKeyShareHandshakeNegativeControl(t *testing.T) {
	p, err := profiles.Get("chrome_133")
	if err != nil {
		t.Fatal(err)
	}
	if len(secondaryNISTGroups(t, p)) != 0 {
		t.Fatal("chrome_133 不应含非首组 NIST 曲线（对照前提变了？）")
	}
	// chrome_133 的 key_share 是 [X25519, P-256]（非首组 P-256），与 curl 不同，
	// 服务端强制选 P-256 时握手应当成功——这是对照的另一半：补丁对"原本就能
	// 握手"的预设没有破坏。强制选一个它**没有**advertise 的组（P-384）则会握手失败。
	for _, g := range []tls.CurveID{tls.CurveP384} {
		if _, err := handshakeAgainstServer(t, p, []tls.CurveID{g}); err == nil {
			t.Errorf("chrome_133 未 advertise %v，服务端强制选它时握手不应成功", g)
		}
	}
}
