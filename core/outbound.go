package core

import (
	"encoding/json"
	"fmt"

	vconf "github.com/wyx2685/v2node/conf"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

// applySockopt populates TCP keepalive, user-timeout, congestion control, MSS,
// window clamp, MPTCP, and custom sockopts onto an xray SocketConfig.
func applySockopt(ss *conf.SocketConfig, sock *vconf.SockoptConfig) {
	ss.TCPKeepAliveIdle = sock.ResolvedKeepAliveIdle()
	ss.TCPKeepAliveInterval = sock.ResolvedKeepAliveInterval()
	ss.TCPUserTimeout = sock.ResolvedUserTimeout()
	ss.TCPCongestion = sock.ResolvedCongestion()
	ss.TCPMaxSeg = sock.ResolvedMaxSeg()
	ss.TCPWindowClamp = sock.ResolvedWindowClamp()
	ss.TcpMptcp = sock.ResolvedMptcp()
	if custom := sock.ResolvedCustomSockopt(); len(custom) > 0 {
		ss.CustomSockopt = make([]*conf.CustomSockoptConfig, 0, len(custom))
		for _, c := range custom {
			ss.CustomSockopt = append(ss.CustomSockopt, &conf.CustomSockoptConfig{
				Syetem:  c.System,
				Network: c.Network,
				Level:   c.Level,
				Opt:     c.Opt,
				Value:   c.Value,
				Type:    c.Type,
			})
		}
	}
}

// build default freedom outbound
func buildDefaultOutbound(outCfg vconf.OutboundConfig) (*core.OutboundHandlerConfig, error) {
	outboundDetourConfig := &conf.OutboundDetourConfig{}
	outboundDetourConfig.Protocol = "freedom"
	outboundDetourConfig.Tag = "Default"

	// Keep FreedomConfig.DomainStrategy aligned with outCfg.ResolvedDomainStrategy()
	// rather than "AsIs": hexonal/Xray-core's freedom.go attaches a default
	// private-IP FinalRule to vless/vmess/trojan/hysteria/shadowsocks inbounds,
	// and when FreedomConfig.DomainStrategy is "AsIs" it falls into an uncached
	// net.DefaultResolver.LookupIP("ip4") path that bypasses Xray's app/dns
	// (breaking panel action="dns" unlock rules and in-memory DNS caching).
	// Also keep SocketConfig.DomainStrategy + HappyEyeballs (with Interleave >= 1)
	// populated for protocols/paths that reach DialSystem with a domain target.
	resolvedStrategy := outCfg.ResolvedDomainStrategy()
	proxySetting := &conf.FreedomConfig{
		DomainStrategy: resolvedStrategy,
	}
	var setting json.RawMessage
	setting, err := json.Marshal(proxySetting)
	if err != nil {
		return nil, fmt.Errorf("marshal proxy config error: %s", err)
	}
	outboundDetourConfig.Settings = &setting

	tfo := true
	he := outCfg.HappyEyeballs
	sockSettings := &conf.SocketConfig{
		TFO:            tfo,
		DomainStrategy: resolvedStrategy,
		HappyEyeballsSettings: &conf.HappyEyeballsConfig{
			PrioritizeIPv6:   he.ResolvedPrioritizeIPv6(),
			TryDelayMs:       he.ResolvedTryDelayMs(),
			Interleave:       he.ResolvedInterleave(),
			MaxConcurrentTry: he.ResolvedMaxConcurrentTry(),
		},
	}
	applySockopt(sockSettings, outCfg.Sockopt)
	outboundDetourConfig.StreamSetting = &conf.StreamConfig{
		SocketSettings: sockSettings,
	}
	return outboundDetourConfig.Build()
}

// build block outbound
func buildBlockOutbound() (*core.OutboundHandlerConfig, error) {
	outboundDetourConfig := &conf.OutboundDetourConfig{}
	outboundDetourConfig.Protocol = "blackhole"
	outboundDetourConfig.Tag = "block"
	return outboundDetourConfig.Build()
}

// build dns outbound
func buildDnsOutbound() (*core.OutboundHandlerConfig, error) {
	outboundDetourConfig := &conf.OutboundDetourConfig{}
	outboundDetourConfig.Protocol = "dns"
	outboundDetourConfig.Tag = "dns_out"
	return outboundDetourConfig.Build()
}
