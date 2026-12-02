package panel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// Security type
const (
	None    = 0
	Tls     = 1
	Reality = 2
)

// FlexString accepts a JSON string, number, or null and decodes to string.
type FlexString string

func (f *FlexString) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*f = FlexString(s)
		return nil
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&n); err == nil {
		*f = FlexString(n.String())
		return nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		*f = FlexString(strconv.FormatBool(b))
		return nil
	}
	return fmt.Errorf("cannot unmarshal %s into FlexString", string(trimmed))
}

// FlexUint64 accepts a JSON integer, quoted integer, empty string, or null.
type FlexUint64 uint64

func (f *FlexUint64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		u, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid uint64 string %q: %w", s, err)
		}
		*f = FlexUint64(u)
		return nil
	}
	var u uint64
	if err := json.Unmarshal(trimmed, &u); err == nil {
		*f = FlexUint64(u)
		return nil
	}
	var fl float64
	if err := json.Unmarshal(trimmed, &fl); err == nil && fl >= 0 {
		*f = FlexUint64(fl)
		return nil
	}
	return fmt.Errorf("cannot unmarshal %s into FlexUint64", string(trimmed))
}

// FlexSeconds accepts a JSON integer/number (seconds), quoted integer ("30"),
// Go duration string ("30s", "1m", "1m30s"), empty string, or null and decodes
// to non-negative whole seconds.
type FlexSeconds int64

func (f *FlexSeconds) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if n < 0 {
				return fmt.Errorf("negative seconds string %q", s)
			}
			*f = FlexSeconds(n)
			return nil
		}
		d, err := time.ParseDuration(strings.ToLower(s))
		if err != nil {
			return fmt.Errorf("invalid duration/seconds string %q: %w", s, err)
		}
		if d < 0 {
			return fmt.Errorf("negative duration string %q", s)
		}
		*f = FlexSeconds(d / time.Second)
		return nil
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err == nil {
		if n < 0 {
			return fmt.Errorf("negative seconds value %d", n)
		}
		*f = FlexSeconds(n)
		return nil
	}
	var fl float64
	if err := json.Unmarshal(trimmed, &fl); err == nil && fl >= 0 {
		*f = FlexSeconds(fl)
		return nil
	}
	return fmt.Errorf("cannot unmarshal %s into FlexSeconds", string(trimmed))
}

// FlexBool accepts JSON booleans, integers (0/1), strings ("0"/"1"/"true"/"false"/""), or null.
type FlexBool bool

func (f *FlexBool) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = false
		return nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		*f = FlexBool(b)
		return nil
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err == nil {
		*f = FlexBool(n != 0)
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "", "0", "false", "no", "off":
			*f = false
			return nil
		case "1", "true", "yes", "on":
			*f = true
			return nil
		default:
			return fmt.Errorf("invalid boolean string %q", s)
		}
	}
	return fmt.Errorf("cannot unmarshal %s into FlexBool", string(trimmed))
}

// FlexStringSlice accepts a JSON array of strings, a single comma-separated string, or null.
type FlexStringSlice []string

func (f *FlexStringSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		*f = list
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*f = nil
			return nil
		}
		parts := strings.Split(s, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		*f = out
		return nil
	}
	return fmt.Errorf("cannot unmarshal %s into FlexStringSlice", string(trimmed))
}

type LimitFallbackConfig struct {
	AfterBytes            FlexUint64 `json:"after_bytes"`
	AfterBytesCamel       FlexUint64 `json:"afterBytes"`
	BytesPerSec           FlexUint64 `json:"bytes_per_sec"`
	BytesPerSecCamel      FlexUint64 `json:"bytesPerSec"`
	BurstBytesPerSec      FlexUint64 `json:"burst_bytes_per_sec"`
	BurstBytesPerSecCamel FlexUint64 `json:"burstBytesPerSec"`
}

func (l *LimitFallbackConfig) HasAny() bool {
	if l == nil {
		return false
	}
	return l.EffectiveAfterBytes() > 0 || l.EffectiveBytesPerSec() > 0 || l.EffectiveBurstBytesPerSec() > 0
}

func (l *LimitFallbackConfig) EffectiveAfterBytes() uint64 {
	if l == nil {
		return 0
	}
	if l.AfterBytes > 0 {
		return uint64(l.AfterBytes)
	}
	return uint64(l.AfterBytesCamel)
}

func (l *LimitFallbackConfig) EffectiveBytesPerSec() uint64 {
	if l == nil {
		return 0
	}
	if l.BytesPerSec > 0 {
		return uint64(l.BytesPerSec)
	}
	return uint64(l.BytesPerSecCamel)
}

func (l *LimitFallbackConfig) EffectiveBurstBytesPerSec() uint64 {
	if l == nil {
		return 0
	}
	if l.BurstBytesPerSec > 0 {
		return uint64(l.BurstBytesPerSec)
	}
	return uint64(l.BurstBytesPerSecCamel)
}

// QuicParamsConfig parses optional server-side QUIC transport tuning parameters
// for Hysteria2 and XHTTP/3 (both snake_case and camelCase keys accepted).
type QuicParamsConfig struct {
	BbrProfile                  string     `json:"bbr_profile"`
	BbrProfileCamel             string     `json:"bbrProfile"`
	InitStreamReceiveWindow     FlexUint64 `json:"init_stream_receive_window"`
	InitStreamReceiveWindowC    FlexUint64 `json:"initStreamReceiveWindow"`
	MaxStreamReceiveWindow      FlexUint64 `json:"max_stream_receive_window"`
	MaxStreamReceiveWindowC     FlexUint64 `json:"maxStreamReceiveWindow"`
	InitConnReceiveWindow       FlexUint64 `json:"init_conn_receive_window"`
	InitConnReceiveWindowC      FlexUint64 `json:"initConnReceiveWindow"`
	InitConnectionReceiveWindow FlexUint64 `json:"init_connection_receive_window"`
	InitConnectionReceiveWinC   FlexUint64 `json:"initConnectionReceiveWindow"`
	MaxConnReceiveWindow        FlexUint64 `json:"max_conn_receive_window"`
	MaxConnReceiveWindowC       FlexUint64 `json:"maxConnReceiveWindow"`
	MaxConnectionReceiveWindow  FlexUint64 `json:"max_connection_receive_window"`
	MaxConnectionReceiveWinC    FlexUint64 `json:"maxConnectionReceiveWindow"`
	MaxIncomingStreams          FlexUint64  `json:"max_incoming_streams"`
	MaxIncomingStreamsC         FlexUint64  `json:"maxIncomingStreams"`
	MaxIdleTimeout              FlexSeconds `json:"max_idle_timeout"`
	MaxIdleTimeoutC             FlexSeconds `json:"maxIdleTimeout"`
	KeepAlivePeriod             FlexSeconds `json:"keep_alive_period"`
	KeepAlivePeriodC            FlexSeconds `json:"keepAlivePeriod"`
	DisablePathMTUDiscovery     FlexBool    `json:"disable_path_mtu_discovery"`
	DisablePathMTUDiscoveryC    FlexBool   `json:"disablePathMTUDiscovery"`
	DisablePathMtuDiscoveryC    FlexBool   `json:"disablePathMtuDiscovery"`
}

func (q *QuicParamsConfig) HasAny() bool {
	if q == nil {
		return false
	}
	return q.EffectiveBbrProfile() != "" ||
		q.EffectiveInitStreamReceiveWindow() > 0 ||
		q.EffectiveMaxStreamReceiveWindow() > 0 ||
		q.EffectiveInitConnReceiveWindow() > 0 ||
		q.EffectiveMaxConnReceiveWindow() > 0 ||
		q.EffectiveMaxIncomingStreams() > 0 ||
		q.EffectiveMaxIdleTimeout() > 0 ||
		q.EffectiveKeepAlivePeriod() > 0 ||
		q.EffectiveDisablePathMTUDiscovery()
}

func (q *QuicParamsConfig) EffectiveBbrProfile() string {
	if q == nil {
		return ""
	}
	if s := strings.TrimSpace(q.BbrProfile); s != "" {
		return s
	}
	return strings.TrimSpace(q.BbrProfileCamel)
}

func (q *QuicParamsConfig) EffectiveInitStreamReceiveWindow() uint64 {
	if q == nil {
		return 0
	}
	if q.InitStreamReceiveWindow > 0 {
		return uint64(q.InitStreamReceiveWindow)
	}
	return uint64(q.InitStreamReceiveWindowC)
}

func (q *QuicParamsConfig) EffectiveMaxStreamReceiveWindow() uint64 {
	if q == nil {
		return 0
	}
	if q.MaxStreamReceiveWindow > 0 {
		return uint64(q.MaxStreamReceiveWindow)
	}
	return uint64(q.MaxStreamReceiveWindowC)
}

func (q *QuicParamsConfig) EffectiveInitConnReceiveWindow() uint64 {
	if q == nil {
		return 0
	}
	for _, v := range []FlexUint64{
		q.InitConnReceiveWindow,
		q.InitConnReceiveWindowC,
		q.InitConnectionReceiveWindow,
		q.InitConnectionReceiveWinC,
	} {
		if v > 0 {
			return uint64(v)
		}
	}
	return 0
}

func (q *QuicParamsConfig) EffectiveMaxConnReceiveWindow() uint64 {
	if q == nil {
		return 0
	}
	for _, v := range []FlexUint64{
		q.MaxConnReceiveWindow,
		q.MaxConnReceiveWindowC,
		q.MaxConnectionReceiveWindow,
		q.MaxConnectionReceiveWinC,
	} {
		if v > 0 {
			return uint64(v)
		}
	}
	return 0
}

func (q *QuicParamsConfig) EffectiveMaxIncomingStreams() int64 {
	if q == nil {
		return 0
	}
	if q.MaxIncomingStreams > 0 {
		return int64(q.MaxIncomingStreams)
	}
	return int64(q.MaxIncomingStreamsC)
}

func (q *QuicParamsConfig) EffectiveMaxIdleTimeout() int64 {
	if q == nil {
		return 0
	}
	if q.MaxIdleTimeout > 0 {
		return int64(q.MaxIdleTimeout)
	}
	return int64(q.MaxIdleTimeoutC)
}

func (q *QuicParamsConfig) EffectiveKeepAlivePeriod() int64 {
	if q == nil {
		return 0
	}
	if q.KeepAlivePeriod > 0 {
		return int64(q.KeepAlivePeriod)
	}
	return int64(q.KeepAlivePeriodC)
}

func (q *QuicParamsConfig) EffectiveDisablePathMTUDiscovery() bool {
	if q == nil {
		return false
	}
	return bool(q.DisablePathMTUDiscovery) || bool(q.DisablePathMTUDiscoveryC) || bool(q.DisablePathMtuDiscoveryC)
}

type NodeInfo struct {
	Id           int
	Type         string
	Security     int
	PushInterval time.Duration
	PullInterval time.Duration
	Tag          string
	Common       *CommonNode
}

type CommonNode struct {
	Protocol   string      `json:"protocol"`
	ListenIP   string      `json:"listen_ip"`
	ServerPort int         `json:"server_port"`
	Routes     []Route     `json:"routes"`
	BaseConfig *BaseConfig `json:"base_config"`
	// vless vmess trojan
	Tls                  int             `json:"tls"`
	TlsSettings          TlsSettings     `json:"tls_settings"`
	CertInfo             *CertInfo
	Network              string          `json:"network"`
	NetworkSettings      json.RawMessage `json:"network_settings"`
	TrustedXForwardedFor []string        `json:"trusted_x_forwarded_for"`
	Encryption           string          `json:"encryption"`
	EncryptionSettings   EncSettings     `json:"encryption_settings"`
	Flow                 string          `json:"flow"`
	// FinalMaskTcp is the TCP-layer finalmask type ("xmc" is the only value
	// currently wired end-to-end). Empty/absent = no finalmask attached.
	FinalMaskTcp         string      `json:"finalmask_tcp"`
	FinalMaskTcpSettings XmcSettings `json:"finalmask_tcp_settings"`
	// shadowsocks
	Cipher    string `json:"cipher"`
	ServerKey string `json:"server_key"`
	// tuic
	CongestionControl string   `json:"congestion_control"`
	ZeroRTTHandshake  FlexBool `json:"zero_rtt_handshake"`
	// anytls
	PaddingScheme []string `json:"padding_scheme,omitempty"`
	// hysteria / hysteria2 / quic tuning
	UpMbps                  int               `json:"up_mbps"`
	DownMbps                int               `json:"down_mbps"`
	Obfs                    string            `json:"obfs"`
	ObfsPassword            string            `json:"obfs_password"`
	Ignore_Client_Bandwidth FlexBool          `json:"ignore_client_bandwidth"`
	QuicParams              *QuicParamsConfig `json:"quic_params"`
	QuicParamsCamel         *QuicParamsConfig `json:"quicParams"`
	// Top-level QUIC parameter aliases (so panel configs can set them either
	// directly on the node object or nested under quic_params / network_settings).
	BbrProfile              string     `json:"bbr_profile"`
	InitStreamReceiveWindow FlexUint64 `json:"init_stream_receive_window"`
	MaxStreamReceiveWindow  FlexUint64 `json:"max_stream_receive_window"`
	InitConnReceiveWindow   FlexUint64 `json:"init_conn_receive_window"`
	MaxConnReceiveWindow    FlexUint64 `json:"max_conn_receive_window"`
	MaxIncomingStreams      FlexUint64  `json:"max_incoming_streams"`
	MaxIdleTimeout          FlexSeconds `json:"max_idle_timeout"`
	KeepAlivePeriod         FlexSeconds `json:"keep_alive_period"`
	DisablePathMTUDiscovery FlexBool    `json:"disable_path_mtu_discovery"`
}

// EffectiveQuicParams merges QUIC parameters across top-level CommonNode
// fields, nested quic_params/quicParams objects, and network_settings (for
// XHTTP/3). Precedence: top-level > quic_params > quicParams > network_settings.
func (c *CommonNode) EffectiveQuicParams() *QuicParamsConfig {
	if c == nil {
		return nil
	}
	var netDirect *QuicParamsConfig
	var netNested *QuicParamsConfig
	var netNestedCamel *QuicParamsConfig
	if len(c.NetworkSettings) > 0 {
		var wrapper struct {
			QuicParamsConfig
			QuicParams      *QuicParamsConfig `json:"quic_params"`
			QuicParamsCamel *QuicParamsConfig `json:"quicParams"`
		}
		if err := json.Unmarshal(c.NetworkSettings, &wrapper); err == nil {
			if wrapper.QuicParamsConfig.HasAny() {
				netDirect = &wrapper.QuicParamsConfig
			}
			netNested = wrapper.QuicParams
			netNestedCamel = wrapper.QuicParamsCamel
		}
	}
	top := &QuicParamsConfig{
		BbrProfile:              c.BbrProfile,
		InitStreamReceiveWindow: c.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:  c.MaxStreamReceiveWindow,
		InitConnReceiveWindow:   c.InitConnReceiveWindow,
		MaxConnReceiveWindow:    c.MaxConnReceiveWindow,
		MaxIncomingStreams:      c.MaxIncomingStreams,
		MaxIdleTimeout:          c.MaxIdleTimeout,
		KeepAlivePeriod:         c.KeepAlivePeriod,
		DisablePathMTUDiscovery: c.DisablePathMTUDiscovery,
	}
	sources := []*QuicParamsConfig{top, c.QuicParams, c.QuicParamsCamel, netNested, netNestedCamel, netDirect}
	merged := &QuicParamsConfig{}
	for _, src := range sources {
		if src == nil {
			continue
		}
		if merged.BbrProfile == "" {
			merged.BbrProfile = src.EffectiveBbrProfile()
		}
		if merged.InitStreamReceiveWindow == 0 {
			merged.InitStreamReceiveWindow = FlexUint64(src.EffectiveInitStreamReceiveWindow())
		}
		if merged.MaxStreamReceiveWindow == 0 {
			merged.MaxStreamReceiveWindow = FlexUint64(src.EffectiveMaxStreamReceiveWindow())
		}
		if merged.InitConnReceiveWindow == 0 {
			merged.InitConnReceiveWindow = FlexUint64(src.EffectiveInitConnReceiveWindow())
		}
		if merged.MaxConnReceiveWindow == 0 {
			merged.MaxConnReceiveWindow = FlexUint64(src.EffectiveMaxConnReceiveWindow())
		}
		if merged.MaxIncomingStreams == 0 {
			merged.MaxIncomingStreams = FlexUint64(src.EffectiveMaxIncomingStreams())
		}
		if merged.MaxIdleTimeout == 0 {
			merged.MaxIdleTimeout = FlexSeconds(src.EffectiveMaxIdleTimeout())
		}
		if merged.KeepAlivePeriod == 0 {
			merged.KeepAlivePeriod = FlexSeconds(src.EffectiveKeepAlivePeriod())
		}
		if !bool(merged.DisablePathMTUDiscovery) && src.EffectiveDisablePathMTUDiscovery() {
			merged.DisablePathMTUDiscovery = FlexBool(true)
		}
	}
	if !merged.HasAny() {
		return nil
	}
	return merged
}

type Route struct {
	Id          int      `json:"id"`
	Match       []string `json:"match"`
	Action      string   `json:"action"`
	ActionValue *string  `json:"action_value"`
}

var localRoutesCache sync.Map // path -> *localRoutesCacheEntry

type localRoutesCacheEntry struct {
	modTime time.Time
	routes  []Route
}

func loadLocalRoutes(path string) ([]Route, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat file: %w", err)
	}
	if cached, ok := localRoutesCache.Load(path); ok {
		entry := cached.(*localRoutesCacheEntry)
		if entry.modTime.Equal(fi.ModTime()) {
			return entry.routes, nil
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	var routes []Route
	if err := json.Unmarshal(data, &routes); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	localRoutesCache.Store(path, &localRoutesCacheEntry{modTime: fi.ModTime(), routes: routes})
	return routes, nil
}

type BaseConfig struct {
	PushInterval           any `json:"push_interval"`
	PullInterval           any `json:"pull_interval"`
	DeviceOnlineMinTraffic int `json:"device_online_min_traffic"`
	NodeReportMinTraffic   int `json:"node_report_min_traffic"`
}

type TlsSettings struct {
	ServerName       string          `json:"server_name"`
	ServerNames      FlexStringSlice `json:"server_names"`
	Dest             string          `json:"dest"`
	ServerPort       FlexString      `json:"server_port"`
	ShortId          string          `json:"short_id"`
	ShortIds         FlexStringSlice `json:"short_ids"`
	PrivateKey       string          `json:"private_key"`
	Mldsa65Seed      string          `json:"mldsa65Seed"`
	Mldsa65SeedSnake string          `json:"mldsa65_seed"`
	Xver             FlexUint64      `json:"xver"`
	CertMode         string          `json:"cert_mode"`
	CertFile         string          `json:"cert_file"`
	KeyFile          string          `json:"key_file"`
	Provider         string          `json:"provider"`
	DNSEnv           string          `json:"dns_env"`
	RejectUnknownSni FlexBool        `json:"reject_unknown_sni"`
	// ECH (Encrypted Client Hello)
	Ech                string `json:"ech"`
	EchServerName      string `json:"ech_server_name"`
	EchKey             string `json:"ech_key"`
	EchServerKeys      string `json:"ech_server_keys"`
	EchServerKeysCamel string `json:"echServerKeys"`
	EchConfig          string `json:"ech_config"`
	// TLS advanced parameters
	MinVersion              string          `json:"min_version"`
	MinVersionCamel         string          `json:"minVersion"`
	Alpn                    FlexStringSlice `json:"alpn"`
	SessionResumption       *FlexBool       `json:"session_resumption"`
	SessionResumptionCamel  *FlexBool       `json:"sessionResumption"`
	EnableSessionResumption *FlexBool       `json:"enableSessionResumption"`
	// REALITY advanced parameters
	LimitFallbackUpload        *LimitFallbackConfig `json:"limit_fallback_upload"`
	LimitFallbackUploadCamel   *LimitFallbackConfig `json:"limitFallbackUpload"`
	LimitFallbackDownload      *LimitFallbackConfig `json:"limit_fallback_download"`
	LimitFallbackDownloadCamel *LimitFallbackConfig `json:"limitFallbackDownload"`
	MaxTimeDiff                FlexUint64           `json:"max_time_diff"`
	MaxTimeDiffCamel           FlexUint64           `json:"maxTimeDiff"`
	MinClientVer               string               `json:"min_client_ver"`
	MinClientVerCamel          string               `json:"minClientVer"`
	MaxClientVer               string               `json:"max_client_ver"`
	MaxClientVerCamel          string               `json:"maxClientVer"`
}

type CertInfo struct {
	CertMode         string
	CertFile         string
	KeyFile          string
	Email            string
	CertDomain       string
	DNSEnv           map[string]string
	Provider         string
	RejectUnknownSni bool
}

type EncSettings struct {
	Mode          string `json:"mode"`
	Ticket        string `json:"ticket"`
	ServerPadding string `json:"server_padding"`
	PrivateKey    string `json:"private_key"`
}

// XmcSettings mirrors xtls/xray-core/infra/conf.XMC{Hostname, Usernames,
// Password} field-for-field so it can be json.Marshal'd straight into the
// finalmask.tcp[].settings blob Xray-core expects.
type XmcSettings struct {
	Hostname  string   `json:"hostname"`
	Usernames []string `json:"usernames"`
	Password  string   `json:"password"`
}

func (c *Client) checkLocalRoutesChanged() (changed bool, modTime time.Time, hasModTime bool) {
	if c.LocalRoutesPath == "" {
		return false, time.Time{}, false
	}
	fi, err := os.Stat(c.LocalRoutesPath)
	if err != nil {
		return false, time.Time{}, false
	}
	mt := fi.ModTime()
	if c.localRoutesModTimeSet && mt.Equal(c.localRoutesModTime) {
		return false, mt, true
	}
	return true, mt, true
}

func (c *Client) GetNodeInfo(ctx context.Context) (node *NodeInfo, err error) {
	const path = "/api/v2/server/config"
	forceRefresh, localRoutesMod, hasLocalRoutesMod := c.checkLocalRoutesChanged()
	req := c.client.R().SetContext(ctx).ForceContentType("application/json")
	if !forceRefresh {
		req.SetHeader("If-None-Match", c.nodeEtag)
	}
	r, err := req.Get(path)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, fmt.Errorf("received nil response")
	}
	if r.StatusCode() == http.StatusNotModified && !forceRefresh {
		return nil, nil
	}
	if r.StatusCode() != http.StatusOK {
		return nil, fmt.Errorf("get node info error: unexpected status code %d", r.StatusCode())
	}

	hash := sha256.Sum256(r.Body())
	newBodyHash := hex.EncodeToString(hash[:])
	if c.responseBodyHash == newBodyHash && !forceRefresh {
		return nil, nil
	}

	node = &NodeInfo{
		Id: c.NodeId,
	}
	cm := &CommonNode{}
	if err = json.Unmarshal(r.Body(), cm); err != nil {
		return nil, fmt.Errorf("decode node params error: %w", err)
	}
	if c.LocalRoutesPath != "" {
		localRoutes, err := loadLocalRoutes(c.LocalRoutesPath)
		if err != nil {
			logrus.Warnf("load local routes from %s failed (ignored): %s", c.LocalRoutesPath, err)
		} else {
			cm.Routes = append(cm.Routes, localRoutes...)
		}
	}
	switch cm.Protocol {
	case "vmess", "trojan", "hysteria2", "tuic", "anytls", "vless":
		node.Type = cm.Protocol
		node.Security = cm.Tls
	case "shadowsocks":
		node.Type = cm.Protocol
		node.Security = 0
	default:
		return nil, fmt.Errorf("unsupport protocol: %s", cm.Protocol)
	}

	// Commit hash, ETag, and local routes mtime only after status, JSON decode,
	// and protocol validation succeed, so transient panel failures never poison
	// change detection or swallow pending local routes updates.
	c.responseBodyHash = newBodyHash
	c.nodeEtag = r.Header().Get("ETag")
	if hasLocalRoutesMod {
		c.localRoutesModTime = localRoutesMod
		c.localRoutesModTimeSet = true
	}

	node.Tag = fmt.Sprintf("[%s]-%s:%d", c.APIHost, node.Type, node.Id)
	cf := cm.TlsSettings.CertFile
	kf := cm.TlsSettings.KeyFile
	if cf == "" {
		cf = filepath.Join("/etc/v2node/", cm.Protocol+strconv.Itoa(c.NodeId)+".cer")
	}
	if kf == "" {
		kf = filepath.Join("/etc/v2node/", cm.Protocol+strconv.Itoa(c.NodeId)+".key")
	}
	cm.CertInfo = &CertInfo{
		CertMode:         cm.TlsSettings.CertMode,
		CertFile:         cf,
		KeyFile:          kf,
		Email:            "node@v2board.com",
		CertDomain:       cm.TlsSettings.PrimaryServerName(),
		DNSEnv:           make(map[string]string),
		Provider:         cm.TlsSettings.Provider,
		RejectUnknownSni: bool(cm.TlsSettings.RejectUnknownSni),
	}
	if cm.CertInfo.CertMode == "dns" && cm.TlsSettings.DNSEnv != "" {
		envs := strings.Split(cm.TlsSettings.DNSEnv, ",")
		for _, env := range envs {
			kv := strings.SplitN(env, "=", 2)
			if len(kv) == 2 {
				cm.CertInfo.DNSEnv[kv[0]] = kv[1]
			}
		}
	}

	const minPollInterval = 5 * time.Second
	if cm.BaseConfig != nil {
		node.PushInterval = intervalToTime(cm.BaseConfig.PushInterval)
		node.PullInterval = intervalToTime(cm.BaseConfig.PullInterval)
	}
	if node.PushInterval < minPollInterval {
		node.PushInterval = minPollInterval
	}
	if node.PullInterval < minPollInterval {
		node.PullInterval = minPollInterval
	}

	node.Common = cm
	return node, nil
}

func intervalToTime(i any) time.Duration {
	if i == nil {
		return 0
	}
	switch v := i.(type) {
	case int:
		return time.Duration(v) * time.Second
	case int64:
		return time.Duration(v) * time.Second
	case uint64:
		return time.Duration(v) * time.Second
	case float64:
		return time.Duration(v) * time.Second
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return time.Duration(n) * time.Second
		}
		if f, err := v.Float64(); err == nil {
			return time.Duration(f) * time.Second
		}
		return 0
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0
		}
		return time.Duration(n) * time.Second
	default:
		return 0
	}
}

func (t TlsSettings) EffectiveServerNames() []string {
	if len(t.ServerNames) > 0 {
		return []string(t.ServerNames)
	}
	if t.ServerName == "" {
		return nil
	}
	return []string{t.ServerName}
}

func (t TlsSettings) EffectiveShortIds() []string {
	if len(t.ShortIds) > 0 {
		return []string(t.ShortIds)
	}
	if t.ShortId == "" {
		return nil
	}
	return []string{t.ShortId}
}

func (t TlsSettings) PrimaryServerName() string {
	serverNames := t.EffectiveServerNames()
	if len(serverNames) == 0 {
		return ""
	}
	return serverNames[0]
}

func (t TlsSettings) EffectiveMldsa65Seed() string {
	if t.Mldsa65Seed != "" {
		return t.Mldsa65Seed
	}
	return t.Mldsa65SeedSnake
}

func (t TlsSettings) EffectiveMinVersion() string {
	if t.MinVersion != "" {
		return t.MinVersion
	}
	return t.MinVersionCamel
}

// EffectiveEnableSessionResumption defaults to true so TLS 1.3 session tickets
// are issued (required for TUIC 0-RTT, XHTTP/3 ListenEarly, and fast reconnects).
// Operators can still disable tickets explicitly via session_resumption=false/0.
func (t TlsSettings) EffectiveEnableSessionResumption() bool {
	if t.SessionResumption != nil {
		return bool(*t.SessionResumption)
	}
	if t.SessionResumptionCamel != nil {
		return bool(*t.SessionResumptionCamel)
	}
	if t.EnableSessionResumption != nil {
		return bool(*t.EnableSessionResumption)
	}
	return true
}

func (t TlsSettings) EffectiveMinClientVer() string {
	if t.MinClientVer != "" {
		return t.MinClientVer
	}
	return t.MinClientVerCamel
}

func (t TlsSettings) EffectiveMaxClientVer() string {
	if t.MaxClientVer != "" {
		return t.MaxClientVer
	}
	return t.MaxClientVerCamel
}

func (t TlsSettings) EffectiveMaxTimeDiff() uint64 {
	if t.MaxTimeDiff > 0 {
		return uint64(t.MaxTimeDiff)
	}
	return uint64(t.MaxTimeDiffCamel)
}

func (t TlsSettings) EffectiveLimitFallbackUpload() *LimitFallbackConfig {
	if t.LimitFallbackUpload.HasAny() {
		return t.LimitFallbackUpload
	}
	if t.LimitFallbackUploadCamel.HasAny() {
		return t.LimitFallbackUploadCamel
	}
	return nil
}

func (t TlsSettings) EffectiveLimitFallbackDownload() *LimitFallbackConfig {
	if t.LimitFallbackDownload.HasAny() {
		return t.LimitFallbackDownload
	}
	if t.LimitFallbackDownloadCamel.HasAny() {
		return t.LimitFallbackDownloadCamel
	}
	return nil
}

// EffectiveEchServerKeys resolves ECH server keys into the standard base64
// string expected by Xray-core's TLSConfig.ECHServerKeys:
//   base64_std(uint16_be(len(privKey)) || privKey || uint16_be(len(echConfig)) || echConfig)
// Both raw standard/unpadded base64 and PEM-wrapped ("ECH KEYS") inputs are accepted.
func (t TlsSettings) EffectiveEchServerKeys() (string, error) {
	mode := strings.ToLower(strings.TrimSpace(t.Ech))
	if mode == "none" || mode == "off" || mode == "0" || mode == "false" {
		return "", nil
	}
	raw := strings.TrimSpace(t.EchKey)
	if raw == "" {
		raw = strings.TrimSpace(t.EchServerKeys)
	}
	if raw == "" {
		raw = strings.TrimSpace(t.EchServerKeysCamel)
	}
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil || len(block.Bytes) == 0 {
			return "", fmt.Errorf("invalid PEM ECH server keys")
		}
		return base64.StdEncoding.EncodeToString(block.Bytes), nil
	}
	cleaned := strings.Join(strings.Fields(raw), "")
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(cleaned)
		if err != nil {
			return "", fmt.Errorf("invalid base64 ECH server keys: %w", err)
		}
	}
	return base64.StdEncoding.EncodeToString(decoded), nil
}
