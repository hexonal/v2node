package core

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	panel "github.com/wyx2685/v2node/api/v2board"
	vconf "github.com/wyx2685/v2node/conf"
	"github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

// hasPublicIPv6 checks if the machine has a public IPv6 address
func hasPublicIPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipNet.IP
		// Check if it's IPv6, not loopback, not link-local, not private/ULA
		if ip.To4() == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsPrivate() {
			return true
		}
	}
	return false
}

func hasOutboundWithTag(list []*core.OutboundHandlerConfig, tag string) bool {
	for _, o := range list {
		if o != nil && o.Tag == tag {
			return true
		}
	}
	return false
}

const internalDNSInboundTag = "dns_in"

func parseNameServerConfig(raw string) *coreConf.NameServerConfig {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	ns := &coreConf.NameServerConfig{}
	// Support plain host:port (e.g. "1.1.1.1:5353" or "[2606:4700:4700::1111]:53")
	// while passing URL schemes (https+local://, quic+local://, tcp+local://)
	// and bare IPs/hostnames ("1.1.1.1", "localhost") straight to xnet.ParseAddress.
	if !strings.Contains(raw, "://") {
		if host, portStr, err := net.SplitHostPort(raw); err == nil {
			if p, perr := strconv.ParseUint(portStr, 10, 16); perr == nil && p > 0 {
				ns.Address = &coreConf.Address{Address: xnet.ParseAddress(host)}
				ns.Port = uint16(p)
				return ns
			}
		}
	}
	ns.Address = &coreConf.Address{Address: xnet.ParseAddress(raw)}
	return ns
}

func GetCustomConfig(infos []*panel.NodeInfo, outCfg vconf.OutboundConfig, dnsCfg *vconf.DNSConfig) (*dns.Config, []*core.OutboundHandlerConfig, *router.Config, error) {
	// dns
	queryStrategy := "UseIPv4v6"
	if !hasPublicIPv6() {
		queryStrategy = "UseIPv4"
	}
	if dnsCfg != nil && strings.TrimSpace(dnsCfg.QueryStrategy) != "" {
		queryStrategy = strings.TrimSpace(dnsCfg.QueryStrategy)
	}
	var servers []*coreConf.NameServerConfig
	if dnsCfg.HasServers() {
		for _, raw := range dnsCfg.Servers {
			if ns := parseNameServerConfig(raw); ns != nil {
				servers = append(servers, ns)
			}
		}
	}
	if len(servers) == 0 {
		servers = []*coreConf.NameServerConfig{
			{
				Address: &coreConf.Address{
					Address: xnet.ParseAddress("localhost"),
				},
			},
		}
	}
	coreDnsConfig := &coreConf.DNSConfig{
		Tag:                    internalDNSInboundTag,
		Servers:                servers,
		QueryStrategy:          queryStrategy,
		DisableCache:           dnsCfg.ResolvedDisableCache(),
		ServeStale:             dnsCfg.ResolvedServeStale(),
		ServeExpiredTTL:        dnsCfg.ResolvedServeExpiredTTL(),
		DisableFallback:        dnsCfg.ResolvedDisableFallback(),
		DisableFallbackIfMatch: dnsCfg.ResolvedDisableFallbackIfMatch(),
		EnableParallelQuery:    dnsCfg.ResolvedEnableParallelQuery(),
	}
	// outbound
	defaultoutbound, err := buildDefaultOutbound(outCfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build default outbound error: %s", err)
	}
	coreOutboundConfig := append([]*core.OutboundHandlerConfig{}, defaultoutbound)
	block, err := buildBlockOutbound()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build block outbound error: %s", err)
	}
	coreOutboundConfig = append(coreOutboundConfig, block)
	dnsOut, err := buildDnsOutbound()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build dns outbound error: %s", err)
	}
	coreOutboundConfig = append(coreOutboundConfig, dnsOut)

	// route
	domainStrategy := "AsIs"
	// Route Xray's own upstream DNS queries (tagged "dns_in") directly to Default
	// BEFORE the port-53 -> dns_out rule so classic UDP DNS servers (e.g. 1.1.1.1)
	// never loop back into dns_out.
	dnsBypassRule, _ := json.Marshal(map[string]interface{}{
		"inboundTag":  []string{internalDNSInboundTag},
		"outboundTag": "Default",
	})
	dnsRule, _ := json.Marshal(map[string]interface{}{
		"port":        "53",
		"network":     "udp",
		"outboundTag": "dns_out",
	})
	coreRouterConfig := &coreConf.RouterConfig{
		RuleList:       []json.RawMessage{dnsBypassRule, dnsRule},
		DomainStrategy: &domainStrategy,
	}

	for _, info := range infos {
		if len(info.Common.Routes) == 0 {
			continue
		}
		for _, route := range info.Common.Routes {
			switch route.Action {
			case "dns":
				if route.ActionValue == nil {
					continue
				}
				server := parseNameServerConfig(*route.ActionValue)
				if server == nil {
					continue
				}
				if len(route.Match) != 0 {
					server.Domains = route.Match
					server.SkipFallback = true
				}
				coreDnsConfig.Servers = append(coreDnsConfig.Servers, server)
			case "block":
				rule := map[string]interface{}{
					"inboundTag":  info.Tag,
					"domain":      route.Match,
					"outboundTag": "block",
				}
				rawRule, err := json.Marshal(rule)
				if err != nil {
					continue
				}
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			case "block_ip":
				rule := map[string]interface{}{
					"inboundTag":  info.Tag,
					"ip":          route.Match,
					"outboundTag": "block",
				}
				rawRule, err := json.Marshal(rule)
				if err != nil {
					continue
				}
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			case "block_port":
				rule := map[string]interface{}{
					"inboundTag":  info.Tag,
					"port":        strings.Join(route.Match, ","),
					"outboundTag": "block",
				}
				rawRule, err := json.Marshal(rule)
				if err != nil {
					continue
				}
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			case "protocol":
				rule := map[string]interface{}{
					"inboundTag":  info.Tag,
					"protocol":    route.Match,
					"outboundTag": "block",
				}
				rawRule, err := json.Marshal(rule)
				if err != nil {
					continue
				}
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			case "route":
				if route.ActionValue == nil {
					continue
				}
				outbound := &coreConf.OutboundDetourConfig{}
				err := json.Unmarshal([]byte(*route.ActionValue), outbound)
				if err != nil {
					continue
				}
				// Build the custom outbound (if it doesn't already exist)
				// BEFORE appending the router rule - used to append the rule
				// first and only skip appending the *outbound* on a Build()
				// failure, leaving a router rule pointing at an outboundTag
				// with no registered handler behind it.
				if !hasOutboundWithTag(coreOutboundConfig, outbound.Tag) {
					custom_outbound, err := outbound.Build()
					if err != nil {
						continue
					}
					coreOutboundConfig = append(coreOutboundConfig, custom_outbound)
				}
				rule := map[string]interface{}{
					"inboundTag":  info.Tag,
					"domain":      route.Match,
					"outboundTag": outbound.Tag,
				}
				rawRule, err := json.Marshal(rule)
				if err != nil {
					continue
				}
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			case "route_ip":
				if route.ActionValue == nil {
					continue
				}
				outbound := &coreConf.OutboundDetourConfig{}
				err := json.Unmarshal([]byte(*route.ActionValue), outbound)
				if err != nil {
					continue
				}
				if !hasOutboundWithTag(coreOutboundConfig, outbound.Tag) {
					custom_outbound, err := outbound.Build()
					if err != nil {
						continue
					}
					coreOutboundConfig = append(coreOutboundConfig, custom_outbound)
				}
				rule := map[string]interface{}{
					"inboundTag":  info.Tag,
					"ip":          route.Match,
					"outboundTag": outbound.Tag,
				}
				rawRule, err := json.Marshal(rule)
				if err != nil {
					continue
				}
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			case "default_out":
				if route.ActionValue == nil {
					continue
				}
				outbound := &coreConf.OutboundDetourConfig{}
				err := json.Unmarshal([]byte(*route.ActionValue), outbound)
				if err != nil {
					continue
				}
				if !hasOutboundWithTag(coreOutboundConfig, outbound.Tag) {
					custom_outbound, err := outbound.Build()
					if err != nil {
						continue
					}
					coreOutboundConfig = append(coreOutboundConfig, custom_outbound)
				}
				rule := map[string]interface{}{
					"inboundTag":  info.Tag,
					"network":     "tcp,udp",
					"outboundTag": outbound.Tag,
				}
				rawRule, err := json.Marshal(rule)
				if err != nil {
					continue
				}
				coreRouterConfig.RuleList = append(coreRouterConfig.RuleList, rawRule)
			default:
				continue
			}
		}
	}
	DnsConfig, err := coreDnsConfig.Build()
	if err != nil {
		return nil, nil, nil, err
	}
	RouterConfig, err := coreRouterConfig.Build()
	if err != nil {
		return nil, nil, nil, err
	}
	return DnsConfig, coreOutboundConfig, RouterConfig, nil
}
