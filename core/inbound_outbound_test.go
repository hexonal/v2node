package core

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	stdnet "net"
	"os"
	"path/filepath"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	vconf "github.com/wyx2685/v2node/conf"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/protobuf/proto"
)

func buildValidECHServerKeys(t *testing.T, publicName string) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	pubBytes := priv.PublicKey().Bytes()
	privBytes := priv.Bytes()

	// Build single RFC ECHConfig (0xfe0d).
	var contents []byte
	contents = append(contents, 0x01)                                         // config_id
	contents = binary.BigEndian.AppendUint16(contents, 0x0020)                // DHKEM(X25519, HKDF-SHA256)
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(pubBytes))) // public_key len
	contents = append(contents, pubBytes...)
	suites := []byte{0x00, 0x01, 0x00, 0x01} // HKDF-SHA256, AES-128-GCM
	contents = binary.BigEndian.AppendUint16(contents, uint16(len(suites)))
	contents = append(contents, suites...)
	contents = append(contents, 64)                      // max_name_length
	contents = append(contents, byte(len(publicName)))   // public_name len
	contents = append(contents, []byte(publicName)...)   // public_name
	contents = binary.BigEndian.AppendUint16(contents, 0) // extensions

	var echConfig []byte
	echConfig = binary.BigEndian.AppendUint16(echConfig, 0xfe0d)
	echConfig = binary.BigEndian.AppendUint16(echConfig, uint16(len(contents)))
	echConfig = append(echConfig, contents...)

	// Xray ECHServerKeys format: uint16(len(priv)) || priv || uint16(len(echConfig)) || echConfig
	var keySet []byte
	keySet = binary.BigEndian.AppendUint16(keySet, uint16(len(privBytes)))
	keySet = append(keySet, privBytes...)
	keySet = binary.BigEndian.AppendUint16(keySet, uint16(len(echConfig)))
	keySet = append(keySet, echConfig...)
	return base64.StdEncoding.EncodeToString(keySet)
}

func TestBuildDefaultOutboundHappyEyeballsUsesSocketDomainStrategy(t *testing.T) {
	ob, err := buildDefaultOutbound(vconf.OutboundConfig{})
	if err != nil {
		t.Fatalf("buildDefaultOutbound: %v", err)
	}

	var freedomCfg freedom.Config
	if err := proto.Unmarshal(ob.ProxySettings.Value, &freedomCfg); err != nil {
		t.Fatalf("unmarshal freedom.Config: %v", err)
	}
	if freedomCfg.DomainStrategy != internet.DomainStrategy_USE_IP46 {
		t.Fatalf("FreedomConfig.DomainStrategy must be USE_IP46 to use Xray cached DNS and avoid the AsIs uncached LookupIP trap, got %v", freedomCfg.DomainStrategy)
	}

	var senderCfg proxyman.SenderConfig
	if err := proto.Unmarshal(ob.SenderSettings.Value, &senderCfg); err != nil {
		t.Fatalf("unmarshal SenderConfig: %v", err)
	}
	if senderCfg.StreamSettings == nil || senderCfg.StreamSettings.SocketSettings == nil {
		t.Fatal("expected StreamSettings.SocketSettings on default outbound")
	}
	sock := senderCfg.StreamSettings.SocketSettings
	if sock.DomainStrategy != internet.DomainStrategy_USE_IP46 {
		t.Fatalf("expected SocketConfig.DomainStrategy=USE_IP46, got %v", sock.DomainStrategy)
	}
	if sock.HappyEyeballs == nil || sock.HappyEyeballs.TryDelayMs != vconf.DefaultHappyTryDelayMs || sock.HappyEyeballs.Interleave != vconf.DefaultHappyInterleave || sock.HappyEyeballs.MaxConcurrentTry != vconf.DefaultHappyMaxConcurrentTry {
		t.Fatalf("unexpected HappyEyeballs defaults: %+v", sock.HappyEyeballs)
	}
	if sock.TcpKeepAliveIdle != vconf.DefaultTCPKeepAliveIdle || sock.TcpKeepAliveInterval != vconf.DefaultTCPKeepAliveInterval || sock.TcpUserTimeout != vconf.DefaultTCPUserTimeout {
		t.Fatalf("unexpected default outbound Sockopt: idle=%d interval=%d userTimeout=%d", sock.TcpKeepAliveIdle, sock.TcpKeepAliveInterval, sock.TcpUserTimeout)
	}

	// Verify explicit Sockopt tuning including disabling keepalive (-1) and custom sockopt.
	disableKA := int32(-1)
	mss := int32(1380)
	clamp := int32(65536)
	obCustom, err := buildDefaultOutbound(vconf.OutboundConfig{
		Sockopt: &vconf.SockoptConfig{
			TCPKeepAliveIdle: &disableKA,
			TCPMaxSeg:        &mss,
			TCPWindowClamp:   &clamp,
			CustomSockopt: []vconf.CustomSockoptConfig{
				{System: "linux", Network: "tcp", Level: "6", Opt: "1", Value: "1", Type: "int"},
			},
		},
	})
	if err != nil {
		t.Fatalf("buildDefaultOutbound with custom Sockopt: %v", err)
	}
	var customSender proxyman.SenderConfig
	if err := proto.Unmarshal(obCustom.SenderSettings.Value, &customSender); err != nil {
		t.Fatalf("unmarshal custom SenderConfig: %v", err)
	}
	cs := customSender.StreamSettings.SocketSettings
	if cs.TcpKeepAliveIdle != -1 || cs.TcpKeepAliveInterval != -1 {
		t.Fatalf("disabling keepalive must set both idle and interval to -1, got idle=%d interval=%d", cs.TcpKeepAliveIdle, cs.TcpKeepAliveInterval)
	}
	if cs.TcpMaxSeg != 1380 || cs.TcpWindowClamp != 65536 || len(cs.CustomSockopt) != 1 || cs.CustomSockopt[0].Opt != "1" {
		t.Fatalf("unexpected custom Sockopt: mss=%d clamp=%d custom=%+v", cs.TcpMaxSeg, cs.TcpWindowClamp, cs.CustomSockopt)
	}
}

func TestBuildInboundECHAndTLSFields(t *testing.T) {
	// Write a minimal dummy cert/key file pair for TLSCertConfig.Build() file read.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte("dummy-cert"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("dummy-key"), 0600); err != nil {
		t.Fatal(err)
	}

	validECH := buildValidECHServerKeys(t, "cloudflare-ech.com")

	nodeInfo := &panel.NodeInfo{
		Id:       1,
		Type:     "vless",
		Security: panel.Tls,
		Common: &panel.CommonNode{
			Protocol:   "vless",
			ListenIP:   "0.0.0.0",
			ServerPort: 443,
			Network:    "tcp",
			CertInfo: &panel.CertInfo{
				CertMode: "file",
				CertFile: certPath,
				KeyFile:  keyPath,
			},
			TlsSettings: panel.TlsSettings{
				Ech:        "custom",
				EchKey:     validECH,
				MinVersion: "1.3",
				Alpn:       panel.FlexStringSlice{"h2", "http/1.1"},
			},
		},
	}

	inCfg, err := buildInbound(nodeInfo, "test-ech", nil)
	if err != nil {
		t.Fatalf("buildInbound with valid ECH failed: %v", err)
	}
	var recv proxyman.ReceiverConfig
	if err := proto.Unmarshal(inCfg.ReceiverSettings.Value, &recv); err != nil {
		t.Fatalf("unmarshal ReceiverConfig: %v", err)
	}
	if len(recv.StreamSettings.SecuritySettings) != 1 {
		t.Fatalf("expected 1 security setting, got %d", len(recv.StreamSettings.SecuritySettings))
	}
	var tlsCfg xtls.Config
	if err := proto.Unmarshal(recv.StreamSettings.SecuritySettings[0].Value, &tlsCfg); err != nil {
		t.Fatalf("unmarshal tls.Config: %v", err)
	}
	if len(tlsCfg.EchServerKeys) == 0 {
		t.Fatal("expected non-empty tls.Config.EchServerKeys")
	}
	if tlsCfg.MinVersion != "1.3" {
		t.Fatalf("expected MinVersion=1.3, got %q", tlsCfg.MinVersion)
	}
	if !tlsCfg.EnableSessionResumption {
		t.Fatal("expected EnableSessionResumption to default to true")
	}
	if len(tlsCfg.NextProtocol) != 2 || tlsCfg.NextProtocol[0] != "h2" {
		t.Fatalf("expected ALPN [h2 http/1.1], got %v", tlsCfg.NextProtocol)
	}

	// Verify explicit session_resumption=false disables TLS session resumption.
	disableResumption := panel.FlexBool(false)
	nodeInfo.Common.TlsSettings.SessionResumption = &disableResumption
	inNoResume, err := buildInbound(nodeInfo, "test-ech-no-resume", nil)
	if err != nil {
		t.Fatalf("buildInbound with session_resumption=false failed: %v", err)
	}
	var recvNoResume proxyman.ReceiverConfig
	if err := proto.Unmarshal(inNoResume.ReceiverSettings.Value, &recvNoResume); err != nil {
		t.Fatalf("unmarshal ReceiverConfig: %v", err)
	}
	var tlsNoResume xtls.Config
	if err := proto.Unmarshal(recvNoResume.StreamSettings.SecuritySettings[0].Value, &tlsNoResume); err != nil {
		t.Fatalf("unmarshal tls.Config: %v", err)
	}
	if tlsNoResume.EnableSessionResumption {
		t.Fatal("expected EnableSessionResumption=false when session_resumption=false")
	}
	nodeInfo.Common.TlsSettings.SessionResumption = nil

	// Verify malformed ECH key binary fails loudly at inbound build time.
	nodeInfo.Common.TlsSettings.EchKey = base64.StdEncoding.EncodeToString([]byte{0x01})
	if _, err := buildInbound(nodeInfo, "test-ech-bad", nil); err == nil {
		t.Fatal("expected buildInbound to reject malformed ECH server keys")
	}
}

func TestBuildInboundRealityAdvancedFieldsAndXFFFallback(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())

	nodeInfo := &panel.NodeInfo{
		Id:       2,
		Type:     "vless",
		Security: panel.Reality,
		Common: &panel.CommonNode{
			Protocol:        "vless",
			ListenIP:        "0.0.0.0",
			ServerPort:      443,
			Network:         "tcp",
			NetworkSettings: json.RawMessage(`{"trustedXForwardedFor":["X-Real-IP"]}`),
			TlsSettings: panel.TlsSettings{
				ServerNames:  panel.FlexStringSlice{"www.example.com"},
				Dest:         "www.example.com",
				ServerPort:   panel.FlexString("443"),
				PrivateKey:   privB64,
				ShortIds:     panel.FlexStringSlice{"01234567"},
				MaxTimeDiff:  panel.FlexUint64(60000),
				MinClientVer: "26.1.0",
				MaxClientVer: "27.0.0",
				LimitFallbackUpload: &panel.LimitFallbackConfig{
					AfterBytes:       1000,
					BytesPerSec:      2000,
					BurstBytesPerSec: 3000,
				},
			},
		},
	}

	inCfg, err := buildInbound(nodeInfo, "test-reality", nil)
	if err != nil {
		t.Fatalf("buildInbound reality failed: %v", err)
	}
	var recv proxyman.ReceiverConfig
	if err := proto.Unmarshal(inCfg.ReceiverSettings.Value, &recv); err != nil {
		t.Fatal(err)
	}
	if recv.StreamSettings.SocketSettings == nil || len(recv.StreamSettings.SocketSettings.TrustedXForwardedFor) != 1 || recv.StreamSettings.SocketSettings.TrustedXForwardedFor[0] != "X-Real-IP" {
		t.Fatalf("expected XFF fallback from network_settings, got %+v", recv.StreamSettings.SocketSettings)
	}
	var rCfg reality.Config
	if err := proto.Unmarshal(recv.StreamSettings.SecuritySettings[0].Value, &rCfg); err != nil {
		t.Fatal(err)
	}
	if rCfg.MaxTimeDiff != 60000 || rCfg.LimitFallbackUpload == nil || rCfg.LimitFallbackUpload.BytesPerSec != 2000 {
		t.Fatalf("unexpected reality config: %+v", &rCfg)
	}
}

func TestBuildShadowsocks2022KeysAndValidation(t *testing.T) {
	key16 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	key32 := base64.StdEncoding.EncodeToString(make([]byte, 32))

	// Valid AES-128-GCM and AES-256-GCM multi-user inbounds must succeed.
	for _, tc := range []struct {
		cipher string
		key    string
	}{
		{"2022-blake3-aes-128-gcm", key16},
		{"2022-blake3-aes-256-gcm", key32},
	} {
		ni := &panel.NodeInfo{
			Id:       3,
			Type:     "shadowsocks",
			Security: panel.None,
			Common: &panel.CommonNode{
				Protocol:   "shadowsocks",
				ListenIP:   "0.0.0.0",
				ServerPort: 8388,
				Cipher:     tc.cipher,
				ServerKey:  tc.key,
			},
		}
		if _, err := buildInbound(ni, "ss2022", nil); err != nil {
			t.Fatalf("buildInbound %s failed: %v", tc.cipher, err)
		}
	}

	// Multi-user SS-2022 chacha20 must be rejected cleanly in both inbound and user builders.
	chachaNI := &panel.NodeInfo{
		Id:       4,
		Type:     "shadowsocks",
		Security: panel.None,
		Common: &panel.CommonNode{
			Protocol:   "shadowsocks",
			ListenIP:   "0.0.0.0",
			ServerPort: 8389,
			Cipher:     "2022-blake3-chacha20-poly1305",
			ServerKey:  key32,
		},
	}
	if _, err := buildInbound(chachaNI, "ss2022-chacha", nil); err == nil {
		t.Fatal("expected buildInbound to reject multi-user 2022-blake3-chacha20-poly1305")
	}
	if _, err := buildSSUser("tag", &panel.UserInfo{Id: 1, Uuid: "11111111-1111-1111-1111-111111111111"}, "2022-blake3-chacha20-poly1305", key32); err == nil {
		t.Fatal("expected buildSSUser to reject multi-user 2022-blake3-chacha20-poly1305")
	}

	// Short UUID must return error instead of panicking on slice bounds.
	if _, err := buildSSUser("tag", &panel.UserInfo{Id: 1, Uuid: "short"}, "2022-blake3-aes-256-gcm", key32); err == nil {
		t.Fatal("expected buildSSUser to reject UUID shorter than keyLength")
	}
}

func TestMPTCPDisabledByDefault(t *testing.T) {
	var lc stdnet.ListenConfig
	if lc.MultipathTCP() {
		t.Fatal("expected MultipathTCP to default to false (CVE-2026-98432 mitigation via godebug multipathtcp=0)")
	}
}

func TestBuildInboundSmartSniffingAndDefaultSockopt(t *testing.T) {
	baseNode := func(routes []panel.Route) *panel.NodeInfo {
		return &panel.NodeInfo{
			Id:       10,
			Type:     "vless",
			Security: panel.None,
			Common: &panel.CommonNode{
				Protocol:   "vless",
				ListenIP:   "0.0.0.0",
				ServerPort: 443,
				Network:    "tcp",
				Routes:     routes,
			},
		}
	}

	// 1. No routes -> Sniffing disabled automatically; default inbound Sockopt applied; InboundTFO stays off.
	inNoRoutes, err := buildInbound(baseNode(nil), "no-routes", nil)
	if err != nil {
		t.Fatalf("buildInbound no-routes: %v", err)
	}
	var recv proxyman.ReceiverConfig
	if err := proto.Unmarshal(inNoRoutes.ReceiverSettings.Value, &recv); err != nil {
		t.Fatal(err)
	}
	if recv.SniffingSettings != nil && recv.SniffingSettings.Enabled {
		t.Fatalf("expected sniffing auto-disabled when node has no routes, got %+v", recv.SniffingSettings)
	}
	sock := recv.StreamSettings.SocketSettings
	if sock == nil || sock.TcpKeepAliveIdle != vconf.DefaultTCPKeepAliveIdle || sock.TcpKeepAliveInterval != vconf.DefaultTCPKeepAliveInterval || sock.TcpUserTimeout != vconf.DefaultTCPUserTimeout {
		t.Fatalf("expected default inbound Sockopt, got %+v", sock)
	}
	if sock.Tfo != 0 {
		t.Fatalf("expected InboundTFO unset (0) by default, got %d", sock.Tfo)
	}

	// 2. IP-only route does not require sniffing.
	inIPOnly, err := buildInbound(baseNode([]panel.Route{{Action: "block_ip", Match: []string{"1.1.1.1"}}}), "ip-only", nil)
	if err != nil {
		t.Fatalf("buildInbound ip-only: %v", err)
	}
	var recvIP proxyman.ReceiverConfig
	if err := proto.Unmarshal(inIPOnly.ReceiverSettings.Value, &recvIP); err != nil {
		t.Fatal(err)
	}
	if recvIP.SniffingSettings != nil && recvIP.SniffingSettings.Enabled {
		t.Fatalf("expected sniffing auto-disabled for IP-only route, got %+v", recvIP.SniffingSettings)
	}

	// 3. Domain block route -> auto-enables sniffing with RouteOnly=true.
	inDomainRoute, err := buildInbound(baseNode([]panel.Route{{Action: "block", Match: []string{"example.com"}}}), "domain-route", nil)
	if err != nil {
		t.Fatalf("buildInbound domain-route: %v", err)
	}
	var recvDomain proxyman.ReceiverConfig
	if err := proto.Unmarshal(inDomainRoute.ReceiverSettings.Value, &recvDomain); err != nil {
		t.Fatal(err)
	}
	if recvDomain.SniffingSettings == nil || !recvDomain.SniffingSettings.Enabled || !recvDomain.SniffingSettings.RouteOnly {
		t.Fatalf("expected auto-enabled sniffing with RouteOnly=true, got %+v", recvDomain.SniffingSettings)
	}

	// 4. Explicit Sniffing.Enabled=false overrides route-based auto-enable; explicit Enabled=true overrides no-routes.
	f, tr := false, true
	inExplicitOff, err := buildInbound(baseNode([]panel.Route{{Action: "block", Match: []string{"example.com"}}}), "explicit-off", &vconf.NodeConfig{
		Sniffing: &vconf.SniffingConfig{Enabled: &f},
	})
	if err != nil {
		t.Fatal(err)
	}
	var recvOff proxyman.ReceiverConfig
	if err := proto.Unmarshal(inExplicitOff.ReceiverSettings.Value, &recvOff); err != nil {
		t.Fatal(err)
	}
	if recvOff.SniffingSettings != nil && recvOff.SniffingSettings.Enabled {
		t.Fatalf("expected explicit Sniffing.Enabled=false to disable sniffing, got %+v", recvOff.SniffingSettings)
	}

	inExplicitOn, err := buildInbound(baseNode(nil), "explicit-on", &vconf.NodeConfig{
		Sniffing: &vconf.SniffingConfig{Enabled: &tr, RouteOnly: &f},
	})
	if err != nil {
		t.Fatal(err)
	}
	var recvOn proxyman.ReceiverConfig
	if err := proto.Unmarshal(inExplicitOn.ReceiverSettings.Value, &recvOn); err != nil {
		t.Fatal(err)
	}
	if recvOn.SniffingSettings == nil || !recvOn.SniffingSettings.Enabled || recvOn.SniffingSettings.RouteOnly {
		t.Fatalf("expected explicit Enabled=true RouteOnly=false, got %+v", recvOn.SniffingSettings)
	}
}

func TestBuildInboundQuicParamsHysteria2AndXHTTP3(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte("dummy-cert"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("dummy-key"), 0600); err != nil {
		t.Fatal(err)
	}
	certInfo := &panel.CertInfo{CertMode: "file", CertFile: certPath, KeyFile: keyPath}

	// 1. Hysteria2 with full QuicParams + brutal bandwidth.
	hy2 := &panel.NodeInfo{
		Id:       20,
		Type:     "hysteria2",
		Security: panel.Tls,
		Common: &panel.CommonNode{
			Protocol:   "hysteria2",
			ListenIP:   "0.0.0.0",
			ServerPort: 443,
			UpMbps:     100,
			DownMbps:   200,
			CertInfo:   certInfo,
			QuicParams: &panel.QuicParamsConfig{
				BbrProfile:              "aggressive",
				InitStreamReceiveWindow: 8 * 1024 * 1024,
				MaxStreamReceiveWindow:  16 * 1024 * 1024,
				InitConnReceiveWindow:   20 * 1024 * 1024,
				MaxConnReceiveWindow:    40 * 1024 * 1024,
				MaxIncomingStreams:      2048,
				MaxIdleTimeout:          30,
				KeepAlivePeriod:         10,
				DisablePathMTUDiscovery: panel.FlexBool(true),
			},
		},
	}
	inHy2, err := buildInbound(hy2, "hy2-qp", nil)
	if err != nil {
		t.Fatalf("buildInbound hysteria2: %v", err)
	}
	var recvHy2 proxyman.ReceiverConfig
	if err := proto.Unmarshal(inHy2.ReceiverSettings.Value, &recvHy2); err != nil {
		t.Fatal(err)
	}
	qp := recvHy2.StreamSettings.QuicParams
	if qp == nil {
		t.Fatal("expected non-nil QuicParams on hysteria2 inbound")
	}
	if qp.Congestion != "brutal" || qp.BbrProfile != "aggressive" ||
		qp.InitStreamReceiveWindow != 8*1024*1024 || qp.MaxStreamReceiveWindow != 16*1024*1024 ||
		qp.InitConnReceiveWindow != 20*1024*1024 || qp.MaxConnReceiveWindow != 40*1024*1024 ||
		qp.MaxIncomingStreams != 2048 || qp.MaxIdleTimeout != 30 || qp.KeepAlivePeriod != 10 ||
		!qp.DisablePathMtuDiscovery {
		t.Fatalf("unexpected hysteria2 QuicParams: %+v", qp)
	}

	// 2. Hysteria2 in BBR mode (UpMbps=0, DownMbps=0) with only top-level bbr_profile.
	hy2BBR := &panel.NodeInfo{
		Id:       21,
		Type:     "hysteria2",
		Security: panel.Tls,
		Common: &panel.CommonNode{
			Protocol:   "hysteria2",
			ListenIP:   "0.0.0.0",
			ServerPort: 444,
			CertInfo:   certInfo,
			BbrProfile: "aggressive",
		},
	}
	inHy2BBR, err := buildInbound(hy2BBR, "hy2-bbr", nil)
	if err != nil {
		t.Fatalf("buildInbound hysteria2 BBR: %v", err)
	}
	var recvHy2BBR proxyman.ReceiverConfig
	if err := proto.Unmarshal(inHy2BBR.ReceiverSettings.Value, &recvHy2BBR); err != nil {
		t.Fatal(err)
	}
	if recvHy2BBR.StreamSettings.QuicParams == nil || recvHy2BBR.StreamSettings.QuicParams.BbrProfile != "aggressive" || recvHy2BBR.StreamSettings.QuicParams.Congestion != "" {
		t.Fatalf("unexpected hysteria2 BBR QuicParams: %+v", recvHy2BBR.StreamSettings.QuicParams)
	}

	// 3. XHTTP/3 (alpn=["h3"]) auto-raises MaxIncomingStreams to 1024 and forwards network_settings quicParams.
	xhttp3 := &panel.NodeInfo{
		Id:       22,
		Type:     "vless",
		Security: panel.Tls,
		Common: &panel.CommonNode{
			Protocol:        "vless",
			ListenIP:        "0.0.0.0",
			ServerPort:      445,
			Network:         "xhttp",
			CertInfo:        certInfo,
			NetworkSettings: json.RawMessage(`{"path":"/xhttp","quicParams":{"bbrProfile":"aggressive","initStreamReceiveWindow":4194304}}`),
			TlsSettings: panel.TlsSettings{
				Alpn: panel.FlexStringSlice{"h3"},
			},
		},
	}
	inXH3, err := buildInbound(xhttp3, "xhttp3", nil)
	if err != nil {
		t.Fatalf("buildInbound xhttp3: %v", err)
	}
	var recvXH3 proxyman.ReceiverConfig
	if err := proto.Unmarshal(inXH3.ReceiverSettings.Value, &recvXH3); err != nil {
		t.Fatal(err)
	}
	xhQP := recvXH3.StreamSettings.QuicParams
	if xhQP == nil || xhQP.BbrProfile != "aggressive" || xhQP.InitStreamReceiveWindow != 4194304 || xhQP.MaxIncomingStreams != 1024 {
		t.Fatalf("unexpected XHTTP/3 QuicParams: %+v", xhQP)
	}
}

func TestGetCustomConfigCachedDNSAndLoopBypass(t *testing.T) {
	dnsCfg := &vconf.DNSConfig{
		Servers: []string{"1.1.1.1", "https+local://1.1.1.1/dns-query", "8.8.8.8:5353"},
	}
	builtDNS, _, builtRouter, err := GetCustomConfig(nil, vconf.OutboundConfig{}, dnsCfg)
	if err != nil {
		t.Fatalf("GetCustomConfig with DNSConfig: %v", err)
	}
	if builtDNS.Tag != internalDNSInboundTag {
		t.Fatalf("expected dns tag %q, got %q", internalDNSInboundTag, builtDNS.Tag)
	}
	if builtDNS.DisableCache || !builtDNS.ServeStale || builtDNS.ServeExpiredTTL != vconf.DefaultDNSServeExpiredTTL || !builtDNS.EnableParallelQuery {
		t.Fatalf("unexpected cached DNS flags: disableCache=%v serveStale=%v expiredTTL=%d parallel=%v",
			builtDNS.DisableCache, builtDNS.ServeStale, builtDNS.ServeExpiredTTL, builtDNS.EnableParallelQuery)
	}
	if len(builtDNS.NameServer) != 3 {
		t.Fatalf("expected 3 parsed nameservers, got %d", len(builtDNS.NameServer))
	}
	if builtDNS.NameServer[2].Address.Port != 5353 {
		t.Fatalf("expected host:port nameserver port 5353, got %d", builtDNS.NameServer[2].Address.Port)
	}

	// Rule 0 must route internalDNSInboundTag ("dns_in") -> "Default" BEFORE Rule 1 (UDP:53 -> "dns_out").
	if len(builtRouter.Rule) < 2 {
		t.Fatalf("expected at least 2 base router rules, got %d", len(builtRouter.Rule))
	}
	r0, r1 := builtRouter.Rule[0], builtRouter.Rule[1]
	if len(r0.InboundTag) != 1 || r0.InboundTag[0] != internalDNSInboundTag || r0.GetTag() != "Default" {
		t.Fatalf("expected rule 0 to bypass dns_in -> Default, got inboundTag=%v tag=%q", r0.InboundTag, r0.GetTag())
	}
	if r1.GetTag() != "dns_out" {
		t.Fatalf("expected rule 1 to route UDP:53 -> dns_out, got tag=%q", r1.GetTag())
	}

	// Nil DNSConfig falls back to localhost while keeping stale/parallel defaults active.
	fallbackDNS, _, _, err := GetCustomConfig(nil, vconf.OutboundConfig{}, nil)
	if err != nil {
		t.Fatalf("GetCustomConfig nil DNSConfig: %v", err)
	}
	if len(fallbackDNS.NameServer) != 1 || fallbackDNS.NameServer[0].Address.Address.GetDomain() != "localhost" {
		t.Fatalf("expected localhost fallback nameserver, got %+v", fallbackDNS.NameServer)
	}
	if !fallbackDNS.ServeStale || fallbackDNS.ServeExpiredTTL != vconf.DefaultDNSServeExpiredTTL || !fallbackDNS.EnableParallelQuery {
		t.Fatalf("expected ServeStale/Parallel defaults on nil DNSConfig, got %+v", fallbackDNS)
	}
}
