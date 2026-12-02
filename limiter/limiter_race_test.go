package limiter

import (
	"strconv"
	"sync"
	"testing"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
)

// TestLimiterConcurrentNoRace exercises the exact concurrency pattern that
// used to crash the whole process: the data path (CheckLimit, one goroutine
// per new connection) reading AliveList / OldUserOnline / SpeedLimiter while
// the control path mutates them (UpdateUser deletes, task.go replaces the
// AliveList pointer, GetOnlineDevice replaces the OldUserOnline pointer).
//
// With the old bare `map[int]int` AliveList this raced a delete/read into a
// Go runtime `fatal error: concurrent map read and map write`. With the
// atomic.Pointer + copy-on-write fix it must run clean under `-race`.
// Run: go test ./limiter/ -race -run TestLimiterConcurrentNoRace
func TestLimiterConcurrentNoRace(t *testing.T) {
	Init()
	tag := "tag"
	users := []panel.UserInfo{
		{Id: 1, Uuid: "11111111-1111-1111-1111-111111111111", DeviceLimit: 5},
		{Id: 2, Uuid: "22222222-2222-2222-2222-222222222222", DeviceLimit: 5},
	}
	alive := map[int]int{1: 1, 2: 1}
	l := AddLimiter("vless", tag, users, alive)

	tu1 := format.UserTag(tag, users[0].Uuid)
	tu2 := format.UserTag(tag, users[1].Uuid)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// 8 data-path readers (simulate concurrent new connections).
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := "10.0.0." + strconv.Itoa(i)
			for {
				select {
				case <-stop:
					return
				default:
					l.CheckLimit(tu1, ip, true)
					l.CheckLimit(tu2, ip, true)
				}
			}
		}(i)
	}

	// Control path A: UpdateUser deletes then re-adds user 1 (COW AliveList
	// delete + SpeedLimiter/UserOnlineIP churn).
	wg.Add(1)
	go func() {
		defer wg.Done()
		del := []panel.UserInfo{{Id: 1, Uuid: users[0].Uuid}}
		add := []panel.UserInfo{{Id: 1, Uuid: users[0].Uuid, DeviceLimit: 5}}
		for {
			select {
			case <-stop:
				return
			default:
				l.UpdateUser(tag, nil, del, nil)
				l.UpdateUser(tag, add, nil, nil)
			}
		}
	}()

	// Control path B: task.go-style whole-map replacement of AliveList.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				nm := map[int]int{1: 2, 2: 3}
				l.AliveList.Store(&nm)
			}
		}
	}()

	// Control path C: online-device report replaces OldUserOnline pointer.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = l.GetOnlineDevice()
			}
		}
	}()

	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// TestUserLimitInfoConcurrentNoRace exercises a second, distinct race not
// covered by the test above: UserLimitInfo is shared by pointer through
// UserLimitInfo (the sync.Map), and its SpeedLimit/DeviceLimit fields
// (mutated by UpdateUser's modified-list loop) and DynamicSpeedLimit/
// ExpireTime fields (mutated by both CheckLimit's own expiry branch and by
// UpdateDynamicSpeedLimit) used to be read/written with no synchronization
// at all, while CheckLimit runs concurrently on every new connection.
// Must run clean under `-race` after UserLimitInfo.mu was added.
func TestUserLimitInfoConcurrentNoRace(t *testing.T) {
	Init()
	tag := "tag2"
	users := []panel.UserInfo{
		{Id: 1, Uuid: "33333333-3333-3333-3333-333333333333", SpeedLimit: 100, DeviceLimit: 5},
	}
	alive := map[int]int{1: 1}
	l := AddLimiter("vless", tag, users, alive)
	tu := format.UserTag(tag, users[0].Uuid)

	// Force the expiry branch in CheckLimit to actually execute every call.
	_ = l.UpdateDynamicSpeedLimit(tag, users[0].Uuid, 50, time.Now().Add(-time.Hour))

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := "10.1.0." + strconv.Itoa(i)
			for {
				select {
				case <-stop:
					return
				default:
					l.CheckLimit(tu, ip, true)
				}
			}
		}(i)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		mod := []panel.UserInfo{{Id: 1, Uuid: users[0].Uuid, SpeedLimit: 200, DeviceLimit: 5}}
		for {
			select {
			case <-stop:
				return
			default:
				l.UpdateUser(tag, nil, nil, mod)
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = l.UpdateDynamicSpeedLimit(tag, users[0].Uuid, 50, time.Now().Add(-time.Hour))
			}
		}
	}()

	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestLimiterNATSharedIPNoCollision(t *testing.T) {
	Init()
	tag := "nat-tag"
	users := []panel.UserInfo{
		{Id: 10, Uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", DeviceLimit: 1},
		{Id: 20, Uuid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", DeviceLimit: 1},
	}
	alive := map[int]int{10: 1, 20: 1}
	l := AddLimiter("vless", tag, users, alive)
	tu1 := format.UserTag(tag, users[0].Uuid)
	tu2 := format.UserTag(tag, users[1].Uuid)

	const sharedIP = "203.0.113.10"
	// Seed both users behind the same NAT IP in cycle 1 (aliveIp initially 0).
	emptyAlive := map[int]int{}
	l.AliveList.Store(&emptyAlive)
	if _, reject := l.CheckLimit(tu1, sharedIP, true); reject {
		t.Fatal("user 10 initial connection should be allowed")
	}
	if _, reject := l.CheckLimit(tu2, sharedIP, true); reject {
		t.Fatal("user 20 initial connection behind same NAT IP should be allowed")
	}

	// Snapshot into OldUserOnline and simulate panel reporting alive_ip=1 for both.
	online, err := l.GetOnlineDevice()
	if err != nil || len(*online) != 2 {
		t.Fatalf("expected 2 online entries, got %+v err=%v", online, err)
	}
	l.AliveList.Store(&alive)

	// Both users reconnecting from the same NAT IP must BOTH be recognized in OldUserOnline.
	if _, reject := l.CheckLimit(tu1, sharedIP, true); reject {
		t.Fatal("user 10 behind shared NAT IP was falsely rejected")
	}
	if _, reject := l.CheckLimit(tu2, sharedIP, true); reject {
		t.Fatal("user 20 behind shared NAT IP was falsely rejected")
	}
}

func TestLimiterSingleWindowBurstEnforced(t *testing.T) {
	Init()
	tag := "burst-tag"
	users := []panel.UserInfo{
		{Id: 1, Uuid: "cccccccc-cccc-cccc-cccc-cccccccccccc", DeviceLimit: 1},
	}
	l := AddLimiter("vless", tag, users, map[int]int{})
	tu := format.UserTag(tag, users[0].Uuid)

	if _, reject := l.CheckLimit(tu, "198.51.100.1", true); reject {
		t.Fatal("first IP within DeviceLimit=1 must be allowed")
	}
	if _, reject := l.CheckLimit(tu, "198.51.100.2", true); !reject {
		t.Fatal("second distinct IP in same poll window must be rejected when DeviceLimit=1")
	}
}

func TestLimiterSpeedLimitClearedAndExpiredDynamicLimitPreservesUser(t *testing.T) {
	Init()
	tag := "speed-tag"
	u := panel.UserInfo{Id: 1, Uuid: "dddddddd-dddd-dddd-dddd-dddddddddddd", SpeedLimit: 10}
	l := AddLimiter("vless", tag, []panel.UserInfo{u}, map[int]int{})
	tu := format.UserTag(tag, u.Uuid)

	bucket, reject := l.CheckLimit(tu, "192.0.2.1", true)
	if reject || bucket == nil || bucket.Get() == nil {
		t.Fatalf("expected active bucket for SpeedLimit=10, got bucket=%v reject=%v", bucket, reject)
	}

	// Clearing SpeedLimit to 0 must immediately unthrottle the existing bucket pointer.
	u.SpeedLimit = 0
	l.UpdateUser(tag, nil, nil, []panel.UserInfo{u})
	if bucket.Get() != nil {
		t.Fatal("expected existing DynamicBucket to become nil after SpeedLimit cleared to 0")
	}

	// Expired dynamic speed limit on a user with SpeedLimit=0 must NOT delete UserLimitInfo.
	if err := l.UpdateDynamicSpeedLimit(tag, u.Uuid, 5, time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("UpdateDynamicSpeedLimit: %v", err)
	}
	if _, reject := l.CheckLimit(tu, "192.0.2.1", true); reject {
		t.Fatal("expired dynamic speed limit should not reject user")
	}
	if _, reject := l.CheckLimit(tu, "192.0.2.1", true); reject {
		t.Fatal("subsequent CheckLimit after dynamic expiry must still allow user")
	}
}

func TestLimiterRegistryCOWAndRWMutexFastPath(t *testing.T) {
	Init()
	const tag = "cow-tag"
	u := panel.UserInfo{Id: 7, Uuid: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", SpeedLimit: 10, DeviceLimit: 10}
	l := AddLimiter("vless", tag, []panel.UserInfo{u}, map[int]int{7: 1})
	tu := format.UserTag(tag, u.Uuid)

	// Pre-register IP so subsequent CheckLimit calls stay on the RLock + ExpireTime==0 fast path.
	if _, reject := l.CheckLimit(tu, "198.51.100.7", true); reject {
		t.Fatal("initial CheckLimit must succeed")
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if got, err := GetLimiter(tag); err == nil && got != nil {
						got.CheckLimit(tu, "198.51.100.7", true)
					}
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				tmpTag := "cow-ephemeral-" + strconv.Itoa(i%4)
				AddLimiter("vless", tmpTag, []panel.UserInfo{u}, map[int]int{})
				DeleteLimiter(tmpTag)
			}
		}
	}()

	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()

	DeleteLimiter(tag)
	if _, err := GetLimiter(tag); err == nil {
		t.Fatal("expected error after DeleteLimiter")
	}
}
