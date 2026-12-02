package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	stdnet "net"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	vconf "github.com/wyx2685/v2node/conf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/infra/conf"
	coreConf "github.com/xtls/xray-core/infra/conf"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

type NetworkSettingsProxyProtocol struct {
	AcceptProxyProtocol       bool     `json:"acceptProxyProtocol"`
	TrustedXForwardedFor      []string `json:"trusted_x_forwarded_for"`
	TrustedXForwardedForCamel []string `json:"trustedXForwardedFor"`
}

func (v *V2Core) removeInbound(tag string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return v.ihm.RemoveHandler(ctx, tag)
}

func (v *V2Core) addInbound(config *core.InboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(v.Server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(inbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := v.ihm.AddHandler(ctx, handler); err != nil {
		return err
	}
	return nil
}

// nodeNeedsSniffing reports whether the node has any routing rule that matches
// on sniffed domains or protocols. Nodes with no such rules can safely skip
// synchronous first-packet sniffing (avoiding the 200ms TTFB stall on
// server-speaks-first protocols like SSH/MySQL/SMTP and cachedReader overhead).
func nodeNeedsSniffing(routes []panel.Route) bool {
	for _, r := range routes {
		switch r.Action {
		case "block", "protocol", "route", "dns":
			return true
		}
	}
	return false
}

func applyQuicParams(dst *coreConf.QuicParamsConfig, src *panel.QuicParamsConfig) {
	if dst == nil || src == nil {
		return
	}
	if p := src.EffectiveBbrProfile(); p != "" {
		dst.BbrProfile = p
	}
	if v := src.EffectiveInitStreamReceiveWindow(); v > 0 {
		dst.InitStreamReceiveWindow = v
	}
	if v := src.EffectiveMaxStreamReceiveWindow(); v > 0 {
		dst.MaxStreamReceiveWindow = v
	}
	if v := src.EffectiveInitConnReceiveWindow(); v > 0 {
		dst.InitConnectionReceiveWindow = v
	}
	if v := src.EffectiveMaxConnReceiveWindow(); v > 0 {
		dst.MaxConnectionReceiveWindow = v
	}
	if v := src.EffectiveMaxIncomingStreams(); v > 0 {
		dst.MaxIncomingStreams = v
	}
	if v := src.EffectiveMaxIdleTimeout(); v > 0 {
		dst.MaxIdleTimeout = v
	}
	if v := src.EffectiveKeepAlivePeriod(); v > 0 {
		dst.KeepAlivePeriod = v
	}
	if src.EffectiveDisablePathMTUDiscovery() {
		dst.DisablePathMTUDiscovery = true
	}
}

// BuildInbound build Inbound config for different protocol
func buildInbound(nodeInfo *panel.NodeInfo, tag string, nodeCfg *vconf.NodeConfig) (*core.InboundHandlerConfig, error) {
	if nodeCfg == nil {
		nodeCfg = &vconf.NodeConfig{}
	}
	in := &coreConf.InboundDetourConfig{}
	var err error
	switch nodeInfo.Type {
	case "vless":
		err = buildVLess(nodeInfo, in)
	case "vmess":
		err = buildVMess(nodeInfo, in)
	case "trojan":
		err = buildTrojan(nodeInfo, in)
	case "shadowsocks":
		err = buildShadowsocks(nodeInfo, in)
	case "hysteria2":
		err = buildHysteria2(nodeInfo, in)
	case "tuic":
		err = buildTuic(nodeInfo, in)
	case "anytls":
		err = buildAnyTLS(nodeInfo, in)
	default:
		return nil, fmt.Errorf("unsupported node type: %s", nodeInfo.Type)
	}
	if err != nil {
		return nil, err
	}
	// Set network protocol & optional proxy/XFF headers from NetworkSettings
	var fallbackXFF []string
	if len(nodeInfo.Common.NetworkSettings) > 0 {
		n := &NetworkSettingsProxyProtocol{}
		err := json.Unmarshal(nodeInfo.Common.NetworkSettings, n)
		if err != nil {
			return nil, fmt.Errorf("unmarshal network settings error: %s", err)
		}
		if len(n.TrustedXForwardedFor) > 0 {
			fallbackXFF = n.TrustedXForwardedFor
		} else if len(n.TrustedXForwardedForCamel) > 0 {
			fallbackXFF = n.TrustedXForwardedForCamel
		}
		if n.AcceptProxyProtocol {
			if in.StreamSetting == nil {
				t := coreConf.TransportProtocol(nodeInfo.Common.Network)
				in.StreamSetting = &coreConf.StreamConfig{
					Network: &t,
					SocketSettings: &coreConf.SocketConfig{
						AcceptProxyProtocol: n.AcceptProxyProtocol,
					},
				}
			} else {
				if in.StreamSetting.SocketSettings == nil {
					in.StreamSetting.SocketSettings = &coreConf.SocketConfig{}
				}
				in.StreamSetting.SocketSettings.AcceptProxyProtocol = n.AcceptProxyProtocol
			}
		}
	}
	// Set socket settings for trusted X-Forwarded-For headers (top-level canonical,
	// falling back to network_settings if provided there).
	trustedXFF := nodeInfo.Common.TrustedXForwardedFor
	if len(trustedXFF) == 0 {
		trustedXFF = fallbackXFF
	}
	if len(trustedXFF) > 0 {
		if in.StreamSetting == nil {
			in.StreamSetting = &coreConf.StreamConfig{}
		}
		if in.StreamSetting.SocketSettings == nil {
			in.StreamSetting.SocketSettings = &coreConf.SocketConfig{}
		}
		in.StreamSetting.SocketSettings.TrustedXForwardedFor = trustedXFF
	}

	// Set server port
	in.PortList = &coreConf.PortList{
		Range: []coreConf.PortRange{
			{
				From: uint32(nodeInfo.Common.ServerPort),
				To:   uint32(nodeInfo.Common.ServerPort),
			}},
	}
	// Set Listen IP address
	ipAddress := net.ParseAddress(nodeInfo.Common.ListenIP)
	in.ListenOn = &coreConf.Address{Address: ipAddress}
	// Set SniffingConfig: honor explicit per-node Sniffing.Enabled if set;
	// otherwise enable automatically only when the node has domain/protocol
	// routing rules (and default RouteOnly=true so destinations aren't rewritten
	// for redundant exit-side DNS lookups).
	sn := nodeCfg.Sniffing
	sniffEnabled := nodeNeedsSniffing(nodeInfo.Common.Routes)
	if sn.HasExplicitEnabled() {
		sniffEnabled = sn.ResolvedEnabled()
	}
	if sniffEnabled {
		in.SniffingConfig = &coreConf.SniffingConfig{
			Enabled:      true,
			DestOverride: coreConf.StringList(sn.ResolvedDestOverride()),
			MetadataOnly: sn.ResolvedMetadataOnly(),
			RouteOnly:    sn.ResolvedRouteOnly(),
		}
	}

	// Set TLS or Reality settings
	switch nodeInfo.Security {
	case panel.Tls:
		if nodeInfo.Common.CertInfo == nil {
			return nil, errors.New("the CertInfo is not vail")
		}
		switch nodeInfo.Common.CertInfo.CertMode {
		case "none", "":
			break
		default:
			if in.StreamSetting == nil {
				in.StreamSetting = &coreConf.StreamConfig{}
			}
			in.StreamSetting.Security = "tls"
			tlsCfg := &coreConf.TLSConfig{
				Certs: []*coreConf.TLSCertConfig{
					{
						CertFile:     nodeInfo.Common.CertInfo.CertFile,
						KeyFile:      nodeInfo.Common.CertInfo.KeyFile,
						OcspStapling: 3600,
					},
				},
				RejectUnknownSNI:        nodeInfo.Common.CertInfo.RejectUnknownSni,
				MinVersion:              nodeInfo.Common.TlsSettings.EffectiveMinVersion(),
				EnableSessionResumption: nodeInfo.Common.TlsSettings.EffectiveEnableSessionResumption(),
			}
			echKeys, err := nodeInfo.Common.TlsSettings.EffectiveEchServerKeys()
			if err != nil {
				return nil, fmt.Errorf("node %d: invalid ECH server keys: %w", nodeInfo.Id, err)
			}
			if echKeys != "" {
				rawKeys, err := base64.StdEncoding.DecodeString(echKeys)
				if err != nil {
					return nil, fmt.Errorf("node %d: decode ECH server keys: %w", nodeInfo.Id, err)
				}
				if _, err := xtls.ConvertToGoECHKeys(rawKeys); err != nil {
					return nil, fmt.Errorf("node %d: invalid ECH server keys binary format: %w", nodeInfo.Id, err)
				}
				tlsCfg.ECHServerKeys = echKeys
			}
			if len(nodeInfo.Common.TlsSettings.Alpn) > 0 {
				alpnList := coreConf.StringList(nodeInfo.Common.TlsSettings.Alpn)
				tlsCfg.ALPN = &alpnList
			} else if nodeInfo.Type == "hysteria2" || nodeInfo.Type == "tuic" {
				alpnList := &coreConf.StringList{"h3"}
				tlsCfg.ALPN = alpnList
			}
			in.StreamSetting.TLSSettings = tlsCfg
		}
	case panel.Reality:
		if in.StreamSetting == nil {
			in.StreamSetting = &coreConf.StreamConfig{}
		}
		in.StreamSetting.Security = "reality"
		v := nodeInfo.Common
		serverNames := v.TlsSettings.EffectiveServerNames()
		shortIds := v.TlsSettings.EffectiveShortIds()
		dest := v.TlsSettings.Dest
		if dest == "" {
			dest = v.TlsSettings.PrimaryServerName()
		}
		destAddr := dest
		if !strings.HasPrefix(dest, "/") && !strings.HasPrefix(dest, "@") {
			if _, _, splitErr := stdnet.SplitHostPort(dest); splitErr != nil {
				port := string(v.TlsSettings.ServerPort)
				if port == "" {
					port = "443"
				}
				destAddr = stdnet.JoinHostPort(dest, port)
			}
		}
		xver := uint64(v.TlsSettings.Xver)
		d, err := json.Marshal(destAddr)
		if err != nil {
			return nil, fmt.Errorf("marshal reality dest error: %s", err)
		}
		minClientVer := v.TlsSettings.EffectiveMinClientVer()
		if minClientVer == "" {
			minClientVer = "0.0.1"
		}
		realityCfg := &coreConf.REALITYConfig{
			Dest:         d,
			Xver:         xver,
			Show:         false,
			ServerNames:  serverNames,
			PrivateKey:   v.TlsSettings.PrivateKey,
			MinClientVer: minClientVer,
			MaxClientVer: v.TlsSettings.EffectiveMaxClientVer(),
			MaxTimeDiff:  v.TlsSettings.EffectiveMaxTimeDiff(),
			ShortIds:     shortIds,
			Mldsa65Seed:  v.TlsSettings.EffectiveMldsa65Seed(),
		}
		if lfu := v.TlsSettings.EffectiveLimitFallbackUpload(); lfu != nil {
			realityCfg.LimitFallbackUpload = coreConf.LimitFallback{
				AfterBytes:       lfu.EffectiveAfterBytes(),
				BytesPerSec:      lfu.EffectiveBytesPerSec(),
				BurstBytesPerSec: lfu.EffectiveBurstBytesPerSec(),
			}
		}
		if lfd := v.TlsSettings.EffectiveLimitFallbackDownload(); lfd != nil {
			realityCfg.LimitFallbackDownload = coreConf.LimitFallback{
				AfterBytes:       lfd.EffectiveAfterBytes(),
				BytesPerSec:      lfd.EffectiveBytesPerSec(),
				BurstBytesPerSec: lfd.EffectiveBurstBytesPerSec(),
			}
		}
		in.StreamSetting.REALITYSettings = realityCfg
	case panel.None:
		break
	default:
		// An unrecognized Security value used to silently fall through to
		// "no TLS/REALITY at all" (same as panel.None) — the panel's own
		// validation already restricts the tls column to {0,1,2}, so this
		// should be unreachable in practice, but a corrupt/future value
		// silently downgrading a node to plaintext is exactly the kind of
		// failure that should be loud instead of quiet.
		return nil, fmt.Errorf("node %d: unrecognized security type %d", nodeInfo.Id, nodeInfo.Security)
	}
	// Wire XMC (finalmask.tcp) — a TCP-only mask that wraps the raw listener
	// before TLS/REALITY negotiate. Two independent opt-in gates before it
	// ever touches a live listener: the panel must set finalmask_tcp=xmc AND
	// this node's local config.json must set AllowFinalMaskTcp=true. Neither
	// alone is enough — this is a brand-new, ecosystem-unproven transport
	// (no mainstream client ships support yet as of 2026-07) and it must
	// not be possible to flip on with a single fat-fingered panel edit.
	//
	// History: an earlier version of this block hard-rejected
	// security=reality here, because a live local repro
	// (vless+reality+finalmask.tcp:xmc) panicked the whole xray-core process
	// on the first connection ("interface conversion: *xmc.serverConn is not
	// reality.CloseWriteConn: missing method CloseWrite" — REALITY's server
	// side hard type-asserts the wrapped conn for its splice-to-real-website
	// fallback path). Root-caused and fixed upstream in our own xray-core
	// fork (hexonal/Xray-core, tag v1.260711.2): added CloseWrite() to
	// xmc.serverConn, forwarding to the underlying raw conn — safe because
	// half-close is a socket-level operation below XMC's byte-stream cipher.
	// Re-verified with the same local repro post-fix: REALITY handshake
	// completes for real (isHandshakeComplete=true), VLESS+Vision proxies
	// correctly to the actual requested destination (not REALITY's disguise
	// fallback), no panic. The REALITY-specific guard is no longer needed.
	//
	// Upstream position (our PR XTLS/Xray-core#6497 fixing this exact crash
	// was closed by the maintainers, quoting RPRX: REALITY should not be
	// combined with any TCP Finalmask at all — pointless, since REALITY's
	// own TLS mimicry already covers what Finalmask would add; cert-free
	// strong encryption should use VLESS Encryption (mlkem768x25519plus)
	// instead). So this code path is intentionally "won't crash if someone
	// configures it anyway", not something we should actively recommend or
	// enable in production — the two-gate design above already keeps it
	// off by default; don't build UI/docs steering operators toward turning
	// it on for a REALITY node.
	if nodeCfg.AllowFinalMaskTcp && nodeInfo.Common.FinalMaskTcp == "xmc" {
		switch nodeInfo.Type {
		case "vless", "vmess", "trojan", "anytls":
			// buildVLess/buildVMess/buildTrojan/buildAnyTLS all treat an empty
			// Network as "tcp" (see their own normalization above/below) - this
			// gate must use the same rule, or a node with Network left blank
			// (which every one of those builders happily runs as tcp) gets
			// silently refused here instead.
			network := nodeInfo.Common.Network
			if network == "" {
				network = "tcp"
			}
			if network != "tcp" {
				log.Warnf("node %d: finalmask_tcp=xmc requires network=tcp, got %q; ignoring", nodeInfo.Id, nodeInfo.Common.Network)
				break
			}
			xs := nodeInfo.Common.FinalMaskTcpSettings
			if xs.Password == "" {
				// xray-core's XMC.Build() hard-errors on an empty password
				// anyway; fail the whole inbound build loudly here instead
				// of letting it fail deeper with a less obvious message.
				return nil, fmt.Errorf("node %d: finalmask_tcp=xmc requires a non-empty password", nodeInfo.Id)
			}
			raw, err := json.Marshal(xs)
			if err != nil {
				return nil, fmt.Errorf("marshal xmc settings error: %s", err)
			}
			rawMsg := json.RawMessage(raw)
			if in.StreamSetting == nil {
				t := coreConf.TransportProtocol("tcp")
				in.StreamSetting = &coreConf.StreamConfig{Network: &t}
			}
			if in.StreamSetting.FinalMask == nil {
				in.StreamSetting.FinalMask = &coreConf.FinalMask{}
			}
			in.StreamSetting.FinalMask.Tcp = append(in.StreamSetting.FinalMask.Tcp, coreConf.Mask{
				Type:     "xmc",
				Settings: &rawMsg,
			})
		default:
			log.Warnf("node %d: finalmask_tcp=xmc is only wired for vless/vmess/trojan/anytls over tcp; protocol=%s ignored", nodeInfo.Id, nodeInfo.Type)
		}
	}
	// Wire XHTTP/3 QUIC transport parameters when XHTTP/SplitHTTP runs over H3
	// or explicit QuicParams are provided by the panel.
	if netLower := strings.ToLower(nodeInfo.Common.Network); netLower == "xhttp" || netLower == "splithttp" {
		qp := nodeInfo.Common.EffectiveQuicParams()
		isH3 := in.StreamSetting != nil && in.StreamSetting.TLSSettings != nil &&
			in.StreamSetting.TLSSettings.ALPN != nil &&
			len(*in.StreamSetting.TLSSettings.ALPN) == 1 &&
			(*in.StreamSetting.TLSSettings.ALPN)[0] == "h3"
		if qp.HasAny() || isH3 {
			if in.StreamSetting == nil {
				t := coreConf.TransportProtocol("splithttp")
				in.StreamSetting = &coreConf.StreamConfig{Network: &t}
			}
			if in.StreamSetting.FinalMask == nil {
				in.StreamSetting.FinalMask = &coreConf.FinalMask{}
			}
			if in.StreamSetting.FinalMask.QuicParams == nil {
				in.StreamSetting.FinalMask.QuicParams = &coreConf.QuicParamsConfig{}
			}
			applyQuicParams(in.StreamSetting.FinalMask.QuicParams, qp)
			if isH3 && in.StreamSetting.FinalMask.QuicParams.MaxIncomingStreams == 0 {
				// Raise XHTTP/3 max concurrent streams from quic-go's 100 default to match Hysteria2.
				in.StreamSetting.FinalMask.QuicParams.MaxIncomingStreams = 1024
			}
		}
	}

	// Server-side TCP_FASTOPEN remains opt-in per node via InboundTFO (default
	// false: cloud kernels often return ENOPROTOOPT for TCP_FASTOPEN).
	// TCP KeepAlive (30s/15s) and TCP_USER_TIMEOUT (20s) default on so half-open
	// dead clients (including 24h Linux splice connections) are promptly reaped.
	if in.StreamSetting == nil {
		in.StreamSetting = &coreConf.StreamConfig{}
	}
	if in.StreamSetting.SocketSettings == nil {
		in.StreamSetting.SocketSettings = &coreConf.SocketConfig{}
	}
	ss := in.StreamSetting.SocketSettings
	if nodeCfg.InboundTFO {
		ss.TFO = true
	}
	applySockopt(ss, nodeCfg.Sockopt)
	in.Tag = tag
	return in.Build()
}

func buildVLess(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	v := nodeInfo.Common
	inbound.Protocol = "vless"
	var err error
	decryption := "none"
	if nodeInfo.Common.Encryption != "" {
		switch nodeInfo.Common.Encryption {
		case "mlkem768x25519plus":
			encSettings := nodeInfo.Common.EncryptionSettings
			parts := []string{
				"mlkem768x25519plus",
				encSettings.Mode,
				encSettings.Ticket,
			}
			if encSettings.ServerPadding != "" {
				parts = append(parts, encSettings.ServerPadding)
			}
			parts = append(parts, encSettings.PrivateKey)
			decryption = strings.Join(parts, ".")
		default:
			return fmt.Errorf("vless decryption method %s is not support", nodeInfo.Common.Encryption)
		}
	}
	s, err := json.Marshal(&coreConf.VLessInboundConfig{
		Decryption: decryption,
	})
	if err != nil {
		return fmt.Errorf("marshal vless config error: %s", err)
	}
	inbound.Settings = (*json.RawMessage)(&s)
	// An empty NetworkSettings used to skip setting StreamSetting entirely,
	// so a node with Network="ws" but no explicit per-transport settings
	// silently built as xray-core's bare default (plain tcp) instead of ws
	// — matching buildTrojan/buildAnyTLS's always-set-Network pattern below.
	network := v.Network
	if network == "" {
		network = "tcp"
	}
	t := coreConf.TransportProtocol(network)
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	if len(v.NetworkSettings) == 0 {
		return nil
	}
	switch network {
	case "tcp":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.TCPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal tcp settings error: %s", err)
		}
	case "ws":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.WSSettings)
		if err != nil {
			return fmt.Errorf("unmarshal ws settings error: %s", err)
		}
	case "grpc":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.GRPCSettings)
		if err != nil {
			return fmt.Errorf("unmarshal grpc settings error: %s", err)
		}
	case "httpupgrade":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.HTTPUPGRADESettings)
		if err != nil {
			return fmt.Errorf("unmarshal httpupgrade settings error: %s", err)
		}
	case "splithttp", "xhttp":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.SplitHTTPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal xhttp settings error: %s", err)
		}
	default:
		return errors.New("the network type is not vail")
	}
	return nil
}

func buildVMess(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	v := nodeInfo.Common
	// Set vmess
	inbound.Protocol = "vmess"
	var err error
	s, err := json.Marshal(&coreConf.VMessInboundConfig{})
	if err != nil {
		return fmt.Errorf("marshal vmess settings error: %s", err)
	}
	inbound.Settings = (*json.RawMessage)(&s)
	// See the matching comment in buildVLess: an empty NetworkSettings used
	// to skip StreamSetting entirely, silently defaulting to plain tcp
	// regardless of the configured Network.
	network := v.Network
	if network == "" {
		network = "tcp"
	}
	t := coreConf.TransportProtocol(network)
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	if len(v.NetworkSettings) == 0 {
		return nil
	}
	switch network {
	case "tcp":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.TCPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal tcp settings error: %s", err)
		}
	case "ws":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.WSSettings)
		if err != nil {
			return fmt.Errorf("unmarshal ws settings error: %s", err)
		}
	case "grpc":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.GRPCSettings)
		if err != nil {
			return fmt.Errorf("unmarshal grpc settings error: %s", err)
		}
	case "httpupgrade":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.HTTPUPGRADESettings)
		if err != nil {
			return fmt.Errorf("unmarshal httpupgrade settings error: %s", err)
		}
	case "splithttp", "xhttp":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.SplitHTTPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal xhttp settings error: %s", err)
		}
	default:
		return errors.New("the network type is not vail")
	}
	return nil
}

func buildTrojan(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "trojan"
	v := nodeInfo.Common
	s, err := json.Marshal(&coreConf.TrojanServerConfig{})
	if err != nil {
		return fmt.Errorf("marshal trojan settings error: %s", err)
	}
	inbound.Settings = (*json.RawMessage)(&s)
	network := v.Network
	if network == "" {
		network = "tcp"
	}
	t := coreConf.TransportProtocol(network)
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	if len(v.NetworkSettings) == 0 {
		return nil
	}
	switch network {
	case "tcp":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.TCPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal tcp settings error: %s", err)
		}
	case "ws":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.WSSettings)
		if err != nil {
			return fmt.Errorf("unmarshal ws settings error: %s", err)
		}
	case "grpc":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.GRPCSettings)
		if err != nil {
			return fmt.Errorf("unmarshal grpc settings error: %s", err)
		}
	case "httpupgrade":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.HTTPUPGRADESettings)
		if err != nil {
			return fmt.Errorf("unmarshal httpupgrade settings error: %s", err)
		}
	case "splithttp", "xhttp":
		err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.SplitHTTPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal xhttp settings error: %s", err)
		}
	default:
		return errors.New("the network type is not vail")
	}
	return nil
}

type ShadowsocksHTTPNetworkSettings struct {
	AcceptProxyProtocol bool   `json:"acceptProxyProtocol"`
	Path                string `json:"path"`
	Host                string `json:"Host"`
}

func buildShadowsocks(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "shadowsocks"
	s := nodeInfo.Common
	settings := &coreConf.ShadowsocksServerConfig{
		Cipher: s.Cipher,
	}
	var randomPasswd string
	cipher := s.Cipher
	if s.ServerKey != "" {
		// Multi-user Shadowsocks-2022 (SIP022 EIH) only supports AES-GCM ciphers
		// and expects exact 16-byte / 32-byte base64-encoded user PSKs.
		var keyLen int
		switch s.Cipher {
		case "2022-blake3-aes-128-gcm":
			keyLen = 16
		case "2022-blake3-aes-256-gcm":
			keyLen = 32
		default:
			return fmt.Errorf("unsupported multi-user shadowsocks-2022 cipher: %s", s.Cipher)
		}
		p := make([]byte, keyLen)
		if _, err := rand.Read(p); err != nil {
			return fmt.Errorf("generate random password error: %s", err)
		}
		settings.Password = s.ServerKey
		randomPasswd = base64.StdEncoding.EncodeToString(p)
		cipher = ""
	} else {
		p := make([]byte, 32)
		if _, err := rand.Read(p); err != nil {
			return fmt.Errorf("generate random password error: %s", err)
		}
		randomPasswd = hex.EncodeToString(p)
	}
	defaultSSuser := &coreConf.ShadowsocksUserConfig{
		Cipher:   cipher,
		Password: randomPasswd,
	}
	settings.Users = append(settings.Users, defaultSSuser)
	// Default: support both tcp and udp
	settings.NetworkList = &coreConf.NetworkList{"tcp", "udp"}
	// Only set StreamSetting when NetworkSettings is configured
	if len(s.NetworkSettings) != 0 {
		shttp := &ShadowsocksHTTPNetworkSettings{}
		err := json.Unmarshal(s.NetworkSettings, shttp)
		if err != nil {
			return fmt.Errorf("unmarshal shadowsocks settings error: %s", err)
		}
		// HTTP obfuscation requires TCP only (PROXY protocol can work with UDP)
		if shttp.Path != "" || shttp.Host != "" {
			// Restrict protocol-level network list to TCP only for HTTP obfuscation
			settings.NetworkList = &coreConf.NetworkList{"tcp"}
		}

		// Set StreamSetting for TCP features (PROXY protocol and/or HTTP obfuscation)
		if shttp.AcceptProxyProtocol || shttp.Path != "" || shttp.Host != "" {
			t := coreConf.TransportProtocol("tcp")
			inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
			inbound.StreamSetting.TCPSettings = &coreConf.TCPConfig{}
			inbound.StreamSetting.TCPSettings.AcceptProxyProtocol = shttp.AcceptProxyProtocol
			// Set HTTP header settings if path or host is configured
			if shttp.Path != "" || shttp.Host != "" {
				httpHeader := map[string]interface{}{
					"type":    "http",
					"request": map[string]interface{}{},
				}
				request := httpHeader["request"].(map[string]interface{})
				// Use "/" as default path if not specified
				path := shttp.Path
				if path == "" {
					path = "/"
				}
				request["path"] = []string{path}
				if shttp.Host != "" {
					request["headers"] = map[string]interface{}{
						"Host": []string{shttp.Host},
					}
				}
				headerJSON, err := json.Marshal(httpHeader)
				if err != nil {
					return fmt.Errorf("marshal shadowsocks http obfs header error: %s", err)
				}
				inbound.StreamSetting.TCPSettings.HeaderConfig = json.RawMessage(headerJSON)
			}
		}
	}

	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	if err != nil {
		return fmt.Errorf("marshal shadowsocks settings error: %s", err)
	}
	return nil
}

func buildHysteria2(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "hysteria"
	s := nodeInfo.Common
	settings := &coreConf.HysteriaServerConfig{
		Version: 2,
	}

	t := coreConf.TransportProtocol("hysteria")
	up := conf.Bandwidth(strconv.Itoa(s.UpMbps) + "mbps")
	down := conf.Bandwidth(strconv.Itoa(s.DownMbps) + "mbps")
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	hysteriasetting := &coreConf.HysteriaConfig{
		Version: 2,
	}
	finalmask := &coreConf.FinalMask{}
	// Ignore_Client_Bandwidth's own name states the intent: true means
	// force the panel-configured Up/Down regardless of what the client
	// reports ("force-brutal": constant-rate sender, no real congestion
	// backoff — self-congesting if the configured rate exceeds the actual
	// path's capacity). false means respect the client's reported rate,
	// i.e. plain "brutal", which takes min(configured, client-reported).
	// The condition used to be inverted from this (`!s.Ignore_Client_Bandwidth`
	// gated the force-brutal branch, and Ignore_Client_Bandwidth=true fell
	// through to no QuicParams at all / plain BBR) — backwards relative to
	// what the field name promises.
	qp := s.EffectiveQuicParams()
	if s.UpMbps > 0 || s.DownMbps > 0 || qp.HasAny() {
		qpc := &coreConf.QuicParamsConfig{}
		if s.UpMbps > 0 || s.DownMbps > 0 {
			congestion := "brutal"
			if s.Ignore_Client_Bandwidth {
				congestion = "force-brutal"
			}
			qpc.Congestion = congestion
			qpc.BrutalUp = up
			qpc.BrutalDown = down
		}
		applyQuicParams(qpc, qp)
		finalmask.QuicParams = qpc
	}
	if s.Obfs != "" && s.ObfsPassword != "" {
		// Was fmt.Sprintf(`{"password":"%s"}`, s.ObfsPassword) - a password
		// containing a `"` (or backslash) produced malformed JSON, and one
		// containing `","x":"y` would inject an arbitrary extra JSON key.
		// Only reachable via an admin manually setting obfs_password (the
		// normal auto-generated Str::random(16) password never hits this),
		// but "your own config can silently corrupt itself" is worth fixing
		// with a real marshal regardless.
		obfsBytes, err := json.Marshal(map[string]string{"password": s.ObfsPassword})
		if err != nil {
			return fmt.Errorf("marshal obfs password error: %s", err)
		}
		rawobfsJSON := json.RawMessage(obfsBytes)
		finalmask.Udp = []conf.Mask{
			{
				Type:     s.Obfs,
				Settings: &rawobfsJSON,
			},
		}
	}
	inbound.StreamSetting.FinalMask = finalmask
	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	inbound.StreamSetting.HysteriaSettings = hysteriasetting
	if err != nil {
		return fmt.Errorf("marshal hysteria2 settings error: %s", err)
	}
	return nil
}

func buildTuic(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "tuic"
	s := nodeInfo.Common
	// transport/internet/tuic/service.go only special-cases the literal
	// string "bbr"; "cubic"/"new_reno"/anything else (including "") falls
	// through to quic-go's built-in Cubic sender. Leaving this blank when
	// the panel doesn't set it means tuic silently ends up on Cubic while
	// hysteria2 (elsewhere in this file) defaults to BBR when unconfigured
	// — inconsistent with each other, and Cubic is loss-based, which on the
	// cross-border/high-latency links documented for this deployment tends
	// to misread ordinary jitter-induced loss as congestion and needlessly
	// shrink its window (the same reasoning behind standardizing on BBR
	// everywhere else in this project). Default to "bbr" so an unset panel
	// value gets the same congestion control as the hysteria2 default.
	congestionControl := s.CongestionControl
	if congestionControl == "" {
		congestionControl = "bbr"
	}
	settings := &coreConf.TuicServerConfig{
		CongestionControl: congestionControl,
		ZeroRttHandshake:  bool(s.ZeroRTTHandshake),
	}
	t := coreConf.TransportProtocol("tuic")
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	if err != nil {
		return fmt.Errorf("marshal tuic settings error: %s", err)
	}
	return nil
}

func buildAnyTLS(nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "anytls"
	v := nodeInfo.Common
	settings := &coreConf.AnyTLSServerConfig{
		PaddingScheme: v.PaddingScheme,
	}
	// buildTrojan already normalizes an empty network to "tcp" - this builder
	// was missing the same default, so an AnyTLS node with an unset network
	// field (panel validation already restricts it to a known set today, but
	// this shouldn't rely on that alone) would build with an empty transport
	// protocol instead of silently doing the right thing.
	network := v.Network
	if network == "" {
		network = "tcp"
	}
	t := coreConf.TransportProtocol(network)
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	if len(v.NetworkSettings) != 0 {
		switch network {
		case "tcp":
			err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.TCPSettings)
			if err != nil {
				return fmt.Errorf("unmarshal tcp settings error: %s", err)
			}
		case "ws":
			err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.WSSettings)
			if err != nil {
				return fmt.Errorf("unmarshal ws settings error: %s", err)
			}
		case "grpc":
			err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.GRPCSettings)
			if err != nil {
				return fmt.Errorf("unmarshal grpc settings error: %s", err)
			}
		case "httpupgrade":
			err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.HTTPUPGRADESettings)
			if err != nil {
				return fmt.Errorf("unmarshal httpupgrade settings error: %s", err)
			}
		case "splithttp", "xhttp":
			err := json.Unmarshal(v.NetworkSettings, &inbound.StreamSetting.SplitHTTPSettings)
			if err != nil {
				return fmt.Errorf("unmarshal xhttp settings error: %s", err)
			}
		default:
			return errors.New("the network type is not vail")
		}
	}
	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	if err != nil {
		return fmt.Errorf("marshal anytls settings error: %s", err)
	}
	return nil
}
