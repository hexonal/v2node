package panel

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wyx2685/v2node/conf"
)

func newTestClient(t *testing.T, baseURL string, retries int) *Client {
	t.Helper()
	rc := retries
	c, err := New(&conf.NodeConfig{
		APIHost:    baseURL,
		NodeID:     1,
		Key:        "test-token",
		Timeout:    5,
		RetryCount: &rc,
	})
	if err != nil {
		t.Fatalf("panel.New: %v", err)
	}
	return c
}

func TestGetNodeInfoHTTP502DoesNotPoisonHashOrETag(t *testing.T) {
	const validBody = `{"protocol":"vless","listen_ip":"0.0.0.0","server_port":443,"tls":2,"network":"tcp","tls_settings":{"server_name":"example.com","server_port":"443","private_key":"abc","short_id":"1234"},"base_config":{"push_interval":60,"pull_interval":60}}`
	var call atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := call.Add(1)
		switch n {
		case 1:
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validBody))
		case 2, 3:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<html>502 Bad Gateway</html>"))
		case 4:
			if got := r.Header.Get("If-None-Match"); got != `"v1"` {
				t.Errorf("expected preserved ETag \"v1\", got %q", got)
			}
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validBody))
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, 0)

	info, err := c.GetNodeInfo(context.Background())
	if err != nil || info == nil {
		t.Fatalf("poll 1 failed: info=%v err=%v", info, err)
	}
	if _, err := c.GetNodeInfo(context.Background()); err == nil {
		t.Fatal("poll 2 (502) should return error")
	}
	if _, err := c.GetNodeInfo(context.Background()); err == nil {
		t.Fatal("poll 3 (502) should still return error, not nil/nil")
	}
	info, err = c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("poll 4 recovery unexpected error: %v", err)
	}
	if info != nil {
		t.Fatalf("poll 4 recovery with identical config must return nil (no spurious reload), got %+v", info)
	}
}

func TestGetNodeInfoFlexibleTypesAndECH(t *testing.T) {
	// Minimal synthetic binary ECH key bytes for base64 / PEM normalization checks.
	rawKey := make([]byte, 2+32+2+4)
	binary.BigEndian.PutUint16(rawKey[0:2], 32)
	binary.BigEndian.PutUint16(rawKey[34:36], 4)
	copy(rawKey[36:40], []byte{0xfe, 0x0d, 0x00, 0x00})
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: rawKey}))

	body := `{
		"protocol": "hysteria2",
		"listen_ip": "0.0.0.0",
		"server_port": 8443,
		"tls": 1,
		"ignore_client_bandwidth": 1,
		"zero_rtt_handshake": "1",
		"up_mbps": 100,
		"down_mbps": 200,
		"tls_settings": {
			"server_name": "hy2.example.com",
			"server_port": 443,
			"xver": 2,
			"reject_unknown_sni": true,
			"cert_mode": "file",
			"ech": "custom",
			"ech_server_name": "cover.example.com",
			"ech_key": ` + `"` + base64.StdEncoding.EncodeToString(rawKey) + `"` + `,
			"min_version": "1.3",
			"alpn": "h3, h2",
			"mldsa65_seed": "seed123",
			"max_time_diff": "60000",
			"min_client_ver": "26.1.1",
			"max_client_ver": "27.0.0",
			"limit_fallback_upload": {"after_bytes": "1024", "bytes_per_sec": 2048, "burst_bytes_per_sec": 4096}
		},
		"base_config": {
			"push_interval": null,
			"pull_interval": "invalid"
		}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, 0)
	info, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo failed: %v", err)
	}
	if !bool(info.Common.Ignore_Client_Bandwidth) {
		t.Fatal("expected Ignore_Client_Bandwidth == true")
	}
	if !bool(info.Common.ZeroRTTHandshake) {
		t.Fatal("expected ZeroRTTHandshake == true")
	}
	if info.PushInterval != 5*time.Second || info.PullInterval != 5*time.Second {
		t.Fatalf("expected 5s floor for nil/invalid intervals, got push=%v pull=%v", info.PushInterval, info.PullInterval)
	}
	ts := info.Common.TlsSettings
	if uint64(ts.Xver) != 2 || string(ts.ServerPort) != "443" || !bool(ts.RejectUnknownSni) {
		t.Fatalf("unexpected flexible TlsSettings values: xver=%d port=%q reject=%v", ts.Xver, ts.ServerPort, ts.RejectUnknownSni)
	}
	if len(ts.Alpn) != 2 || ts.Alpn[0] != "h3" || ts.Alpn[1] != "h2" {
		t.Fatalf("unexpected ALPN: %v", ts.Alpn)
	}
	if ts.EffectiveMldsa65Seed() != "seed123" || ts.EffectiveMaxTimeDiff() != 60000 {
		t.Fatalf("unexpected REALITY fields: seed=%q maxTimeDiff=%d", ts.EffectiveMldsa65Seed(), ts.EffectiveMaxTimeDiff())
	}
	if lfu := ts.EffectiveLimitFallbackUpload(); lfu == nil || lfu.EffectiveAfterBytes() != 1024 || lfu.EffectiveBytesPerSec() != 2048 || lfu.EffectiveBurstBytesPerSec() != 4096 {
		t.Fatalf("unexpected LimitFallbackUpload: %+v", lfu)
	}
	echKeys, err := ts.EffectiveEchServerKeys()
	if err != nil || echKeys != base64.StdEncoding.EncodeToString(rawKey) {
		t.Fatalf("unexpected ECH keys: %q err=%v", echKeys, err)
	}

	// Verify PEM-wrapped ECH KEYS normalization as well.
	tsPEM := TlsSettings{Ech: "custom", EchKey: pemKey}
	gotPEM, err := tsPEM.EffectiveEchServerKeys()
	if err != nil || gotPEM != base64.StdEncoding.EncodeToString(rawKey) {
		t.Fatalf("PEM ECH normalization failed: got=%q err=%v", gotPEM, err)
	}
}

func TestGetUserListDistinguishes304FromEmpty200AndErrors(t *testing.T) {
	var call atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch call.Add(1) {
		case 1:
			w.Header().Set("ETag", `"u1"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}`))
		case 2:
			w.WriteHeader(http.StatusNotModified)
		case 3:
			w.Header().Set("ETag", `"u2"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"users":[]}`))
		case 4:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"server error"}`))
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, 0)

	users, notMod, err := c.GetUserList(context.Background())
	if err != nil || notMod || len(users) != 1 {
		t.Fatalf("call 1: users=%v notMod=%v err=%v", users, notMod, err)
	}
	users, notMod, err = c.GetUserList(context.Background())
	if err != nil || !notMod || users != nil {
		t.Fatalf("call 2 (304): users=%v notMod=%v err=%v", users, notMod, err)
	}
	users, notMod, err = c.GetUserList(context.Background())
	if err != nil || notMod || len(users) != 0 {
		t.Fatalf("call 3 (empty 200): users=%v notMod=%v err=%v", users, notMod, err)
	}
	if _, _, err = c.GetUserList(context.Background()); err == nil {
		t.Fatal("call 4 (HTTP 500) must return error")
	}
}

func TestReportTrafficAndOnlineCheckHTTPStatusAndRetry(t *testing.T) {
	var pushCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/server/UniProxy/push":
			// First request returns 502, retry succeeds with 200; third returns 500 permanently.
			n := pushCalls.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			if n == 2 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data":true}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		case "/api/v1/server/UniProxy/alive":
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, 1)

	if err := c.ReportUserTraffic(context.Background(), []UserTraffic{{UID: 1, Upload: 100, Download: 200}}); err != nil {
		t.Fatalf("expected 502 retry to succeed, got err: %v", err)
	}
	if err := c.ReportUserTraffic(context.Background(), []UserTraffic{{UID: 1, Upload: 100, Download: 200}}); err == nil {
		t.Fatal("expected HTTP 500 on ReportUserTraffic to return error for rollback")
	}
	alive := map[int][]string{1: {"1.2.3.4"}}
	if err := c.ReportNodeOnlineUsers(context.Background(), &alive); err == nil {
		t.Fatal("expected HTTP 503 on ReportNodeOnlineUsers to return error")
	}
}

func TestResetUserEtagForcesFullRefetch(t *testing.T) {
	var seenIfNoneMatch []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenIfNoneMatch = append(seenIfNoneMatch, r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == `"u1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"u1"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111"}]}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, 0)
	if _, _, err := c.GetUserList(context.Background()); err != nil {
		t.Fatalf("call 1: %v", err)
	}
	c.ResetUserEtag()
	users, notMod, err := c.GetUserList(context.Background())
	if err != nil || notMod || len(users) != 1 {
		t.Fatalf("expected full refetch after ResetUserEtag, got users=%v notMod=%v err=%v", users, notMod, err)
	}
	if len(seenIfNoneMatch) != 2 || seenIfNoneMatch[1] != "" {
		t.Fatalf("expected empty If-None-Match after ResetUserEtag, got %q", seenIfNoneMatch)
	}
}

func TestLocalRoutesChangedNotConsumedOnHTTP502(t *testing.T) {
	const validBody = `{"protocol":"vless","listen_ip":"0.0.0.0","server_port":443,"tls":2,"network":"tcp","tls_settings":{"server_name":"example.com","server_port":"443","private_key":"abc","short_id":"1234"},"base_config":{"push_interval":60,"pull_interval":60}}`
	routesPath := filepath.Join(t.TempDir(), "routes.json")
	if err := os.WriteFile(routesPath, []byte(`[{"id":1,"match":["a.com"],"action":"block"}]`), 0644); err != nil {
		t.Fatal(err)
	}

	var call atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch call.Add(1) {
		case 1:
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validBody))
		case 2:
			// Simulate transient 502 right after routes.json was edited.
			w.WriteHeader(http.StatusBadGateway)
		case 3:
			// Must NOT send If-None-Match because the local routes change wasn't committed yet.
			if got := r.Header.Get("If-None-Match"); got != "" {
				t.Errorf("poll 3 expected empty If-None-Match on retry after failed local-routes refresh, got %q", got)
			}
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validBody))
		case 4:
			if got := r.Header.Get("If-None-Match"); got != `"v1"` {
				t.Errorf("poll 4 expected ETag \"v1\", got %q", got)
			}
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, 0)
	c.LocalRoutesPath = routesPath

	info, err := c.GetNodeInfo(context.Background())
	if err != nil || info == nil || len(info.Common.Routes) != 1 {
		t.Fatalf("poll 1 failed: info=%v err=%v", info, err)
	}

	// Update routes.json with a strictly later mtime.
	if err := os.WriteFile(routesPath, []byte(`[{"id":1,"match":["a.com"],"action":"block"},{"id":2,"match":["b.com"],"action":"block"}]`), 0644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(routesPath, future, future); err != nil {
		t.Fatal(err)
	}

	// Poll 2 gets 502 -> must fail without consuming the new mtime.
	if _, err := c.GetNodeInfo(context.Background()); err == nil {
		t.Fatal("poll 2 (502) must return error")
	}

	// Poll 3 recovers -> must still detect local routes change and return updated routes.
	info, err = c.GetNodeInfo(context.Background())
	if err != nil || info == nil || len(info.Common.Routes) != 2 {
		t.Fatalf("poll 3 expected updated node with 2 local routes, got info=%+v err=%v", info, err)
	}

	// Poll 4 with unchanged file -> returns 304 (nil, nil).
	info, err = c.GetNodeInfo(context.Background())
	if err != nil || info != nil {
		t.Fatalf("poll 4 expected (nil, nil), got info=%v err=%v", info, err)
	}
}

func TestGetNodeInfoQuicParamsFlexSecondsAndSessionResumption(t *testing.T) {
	// 1. Duration strings ("1m30s", "10S") inside quic_params and session_resumption=0.
	bodyDuration := `{
		"protocol": "hysteria2",
		"listen_ip": "0.0.0.0",
		"server_port": 8443,
		"tls": 1,
		"tls_settings": {"server_name": "hy2.example.com", "session_resumption": 0},
		"quic_params": {
			"bbr_profile": "aggressive",
			"max_idle_timeout": "1m30s",
			"keep_alive_period": "10S",
			"max_incoming_streams": "2048"
		},
		"base_config": {"push_interval": 60, "pull_interval": 60}
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(bodyDuration))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, 0)
	info, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo with duration strings failed: %v", err)
	}
	qp := info.Common.EffectiveQuicParams()
	if qp == nil || qp.EffectiveBbrProfile() != "aggressive" || qp.EffectiveMaxIdleTimeout() != 90 || qp.EffectiveKeepAlivePeriod() != 10 || qp.EffectiveMaxIncomingStreams() != 2048 {
		t.Fatalf("unexpected duration-parsed QuicParams: %+v", qp)
	}
	if info.Common.TlsSettings.EffectiveEnableSessionResumption() {
		t.Fatal("expected EffectiveEnableSessionResumption=false for session_resumption=0")
	}

	// 2. Integer seconds + quoted integer seconds + network_settings duration fallback + omitted session_resumption (default true).
	bodyInt := `{
		"protocol": "vless",
		"listen_ip": "0.0.0.0",
		"server_port": 443,
		"tls": 1,
		"network": "xhttp",
		"max_idle_timeout": 45,
		"keep_alive_period": "15",
		"network_settings": {"quicParams": {"maxIdleTimeout": "1m", "keepAlivePeriod": "20s", "bbrProfile": "standard"}},
		"tls_settings": {"server_name": "xh.example.com"},
		"base_config": {"push_interval": 60, "pull_interval": 60}
	}`
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(bodyInt))
	}))
	defer srv2.Close()

	c2 := newTestClient(t, srv2.URL, 0)
	info2, err := c2.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("GetNodeInfo with integer/quoted seconds failed: %v", err)
	}
	qp2 := info2.Common.EffectiveQuicParams()
	if qp2 == nil || qp2.EffectiveMaxIdleTimeout() != 45 || qp2.EffectiveKeepAlivePeriod() != 15 || qp2.EffectiveBbrProfile() != "standard" {
		t.Fatalf("unexpected merged QuicParams (top-level > network_settings): %+v", qp2)
	}
	if !info2.Common.TlsSettings.EffectiveEnableSessionResumption() {
		t.Fatal("expected EffectiveEnableSessionResumption to default to true when omitted")
	}

	// 3. Unit-level FlexSeconds edge cases: empty/null -> 0, negative/invalid -> error.
	var fs FlexSeconds
	for _, tc := range []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{`null`, 0, false},
		{`""`, 0, false},
		{`0`, 0, false},
		{`"0s"`, 0, false},
		{`30`, 30, false},
		{`"30"`, 30, false},
		{`"30s"`, 30, false},
		{`"1m"`, 60, false},
		{`"1m30s"`, 90, false},
		{`-5`, 0, true},
		{`"-5s"`, 0, true},
		{`"abc"`, 0, true},
	} {
		fs = -1
		err := fs.UnmarshalJSON([]byte(tc.in))
		if tc.wantErr {
			if err == nil {
				t.Errorf("FlexSeconds(%s): expected error, got %d", tc.in, fs)
			}
			continue
		}
		if err != nil || int64(fs) != tc.want {
			t.Errorf("FlexSeconds(%s): got (%d, %v), want (%d, nil)", tc.in, fs, err, tc.want)
		}
	}
}
