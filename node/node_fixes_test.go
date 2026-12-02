package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/task"
	"github.com/wyx2685/v2node/conf"
	vCore "github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
)

func TestFilterOnlineUsersByTraffic(t *testing.T) {
	online := []panel.OnlineUser{
		{UID: 1, IP: "1.1.1.1"}, // 0 bytes (not in reported or live)
		{UID: 2, IP: "2.2.2.2"}, // 10KB reported (< 50KB threshold)
		{UID: 3, IP: "3.3.3.3"}, // 60KB reported (>= 50KB threshold)
		{UID: 4, IP: "4.4.4.4"}, // 55KB live un-drained (>= 50KB threshold, e.g. reportmin=100 > devicemin=50)
	}
	reported := []panel.UserTraffic{
		{UID: 2, Upload: 4000, Download: 6000},
		{UID: 3, Upload: 20000, Download: 40000},
	}
	live := map[int]int64{
		4: 55000,
	}

	got := filterOnlineUsersByTraffic(online, reported, live, 50)
	if len(got) != 2 {
		t.Fatalf("expected 2 qualified users (UID 3 and 4), got %+v", got)
	}
	if got[0].UID != 3 || got[1].UID != 4 {
		t.Fatalf("unexpected qualified UIDs: %+v", got)
	}

	// devicemin == 0 reports all online users.
	all := filterOnlineUsersByTraffic(online, reported, live, 0)
	if len(all) != len(online) {
		t.Fatalf("expected all %d users when devicemin=0, got %d", len(online), len(all))
	}
}

func TestSelfSignedCertPermissionsAndFormat(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "node.cer")
	keyPath := filepath.Join(dir, "node.key")

	if err := generateSelfSslCertificate("test.example.com", certPath, keyPath); err != nil {
		t.Fatalf("generateSelfSslCertificate: %v", err)
	}

	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected key perm 0600, got %04o", perm)
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if _, ok := pair.PrivateKey.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("expected ECDSA private key, got %T", pair.PrivateKey)
	}
	if leaf.SerialNumber.Sign() <= 0 {
		t.Fatal("expected positive random serial number")
	}
	if time.Until(leaf.NotAfter) > 366*24*time.Hour {
		t.Fatalf("expected <= 1 year validity, got %v", time.Until(leaf.NotAfter))
	}
}

func TestTaskCloseCancelsInFlightContextWithoutReload(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	reloadCh := make(chan struct{}, 1)

	tsk := &task.Task{
		Name:     "cancel-test",
		Interval: 20 * time.Millisecond,
		ReloadCh: reloadCh,
		Execute: func(ctx context.Context) error {
			select {
			case <-started:
			default:
				close(started)
			}
			<-ctx.Done()
			close(cancelled)
			return ctx.Err()
		},
	}

	if err := tsk.Start(true); err != nil {
		t.Fatalf("Task.Start: %v", err)
	}
	<-started
	tsk.Close()

	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("in-flight Execute(ctx) was not cancelled by Task.Close()")
	}

	select {
	case <-reloadCh:
		t.Fatal("Task.Close() must not trigger a spurious reload")
	default:
	}
}

func TestNodeInfoMonitorAliveListErrorDoesNotDropUserChangesAndResetsEtagOnApplyError(t *testing.T) {
	limiter.Init()
	var userCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/config":
			w.WriteHeader(http.StatusNotModified)
		case "/api/v1/server/UniProxy/user":
			userCalls.Add(1)
			if r.Header.Get("If-None-Match") == `"u2"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"u2"`)
			w.WriteHeader(http.StatusOK)
			// Modify speed_limit of existing user 1 (requires limiter update only, no core Add/Del).
			_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"11111111-1111-1111-1111-111111111111","speed_limit":50,"device_limit":2}]}`))
		case "/api/v1/server/UniProxy/alivelist":
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()

	rc := 0
	client, err := panel.New(&conf.NodeConfig{APIHost: srv.URL, NodeID: 1, Key: "tok", Timeout: 5, RetryCount: &rc})
	if err != nil {
		t.Fatal(err)
	}
	tag := "test-tag"
	initialUsers := []panel.UserInfo{{Id: 1, Uuid: "11111111-1111-1111-1111-111111111111", SpeedLimit: 10, DeviceLimit: 2}}
	initialAlive := map[int]int{1: 1}
	l := limiter.AddLimiter("vless", tag, initialUsers, initialAlive)
	defer limiter.DeleteLimiter(tag)

	ctrl := &Controller{
		server:    vCore.New(conf.New()),
		apiClient: client,
		tag:       tag,
		limiter:   l,
		userList:  initialUsers,
		info:      &panel.NodeInfo{Id: 1, Type: "vless", Tag: tag, Common: &panel.CommonNode{Protocol: "vless"}},
	}

	// Case 1: /alivelist returns 502 -> must NOT block applying modified user list, and must keep existing AliveList.
	if err := ctrl.nodeInfoMonitor(context.Background()); err != nil {
		t.Fatalf("nodeInfoMonitor: %v", err)
	}
	if len(ctrl.userList) != 1 || ctrl.userList[0].SpeedLimit != 50 {
		t.Fatalf("expected userList speed_limit updated to 50 despite /alivelist 502, got %+v", ctrl.userList)
	}
	if curAlive := l.AliveList.Load(); curAlive == nil || (*curAlive)[1] != 1 {
		t.Fatalf("expected existing AliveList preserved on /alivelist 502, got %v", curAlive)
	}

	// Case 2: If AddUsers fails (unstarted V2Core returns error), userEtag must be reset so next poll fetches 200 again.
	client.ResetUserEtag()
	ctrl.userList = nil // makes user 1 look like an added user -> AddUsers will fail on unstarted V2Core
	if err := ctrl.nodeInfoMonitor(context.Background()); err != nil {
		t.Fatalf("nodeInfoMonitor add-fail: %v", err)
	}
	// Next GetUserList must NOT receive 304 (ETag was reset).
	users, notMod, err := client.GetUserList(context.Background())
	if err != nil || notMod || len(users) != 1 {
		t.Fatalf("expected ETag reset after AddUsers failure, got users=%v notMod=%v err=%v", users, notMod, err)
	}
}
