package limiter

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/format"
	"github.com/wyx2685/v2node/common/rate"
)

var (
	limitWriteMu sync.Mutex
	limiters     atomic.Pointer[map[string]*Limiter]
)

func Init() {
	limitWriteMu.Lock()
	m := make(map[string]*Limiter)
	limiters.Store(&m)
	limitWriteMu.Unlock()
}

type onlineTracker struct {
	mu            sync.RWMutex
	ips           map[string]int // ip -> uid
	localNewCount int            // brand-new IPs admitted in the current poll window (not in OldUserOnline)
}

type onlineKey struct {
	uid int
	ip  string
}

type Limiter struct {
	Nodetype      string                      // Node type, e.g. "vless", "trojan", "shadowsocks"
	SpeedLimit    int                         // Node speed limit in Mbps
	UserOnlineIP  *sync.Map                   // Key: TagUUID, value: *onlineTracker
	OldUserOnline atomic.Pointer[sync.Map]    // Key: onlineKey{uid, ip}, value: struct{}
	UserLimitInfo *sync.Map                   // Key: TagUUID, value: *UserLimitInfo
	SpeedLimiter  *sync.Map                   // Key: TagUUID, value: *rate.DynamicBucket
	AliveList     atomic.Pointer[map[int]int] // Key: Uid, value: alive_ip
}

type UserLimitInfo struct {
	UID         int
	SpeedLimit  int
	DeviceLimit int
	OverLimit   bool

	// mu guards DynamicSpeedLimit/ExpireTime/SpeedLimit/DeviceLimit.
	mu                sync.RWMutex
	DynamicSpeedLimit int
	ExpireTime        int64
}

func AddLimiter(nodetype string, tag string, users []panel.UserInfo, aliveList map[int]int) *Limiter {
	if aliveList == nil {
		aliveList = make(map[int]int)
	}
	l := &Limiter{
		Nodetype:      nodetype,
		UserOnlineIP:  new(sync.Map),
		UserLimitInfo: new(sync.Map),
		SpeedLimiter:  new(sync.Map),
	}
	l.AliveList.Store(&aliveList)
	l.OldUserOnline.Store(new(sync.Map))
	for i := range users {
		userLimit := &UserLimitInfo{
			UID:         users[i].Id,
			SpeedLimit:  users[i].SpeedLimit,
			DeviceLimit: users[i].DeviceLimit,
			OverLimit:   false,
		}
		l.UserLimitInfo.Store(format.UserTag(tag, users[i].Uuid), userLimit)
	}
	limitWriteMu.Lock()
	old := limiters.Load()
	nm := make(map[string]*Limiter, 1)
	if old != nil {
		nm = make(map[string]*Limiter, len(*old)+1)
		for k, v := range *old {
			nm[k] = v
		}
	}
	nm[tag] = l
	limiters.Store(&nm)
	limitWriteMu.Unlock()
	return l
}

func GetLimiter(tag string) (info *Limiter, err error) {
	m := limiters.Load()
	if m == nil {
		return nil, errors.New("not found")
	}
	info, ok := (*m)[tag]
	if !ok {
		return nil, errors.New("not found")
	}
	return info, nil
}

func DeleteLimiter(tag string) {
	limitWriteMu.Lock()
	if old := limiters.Load(); old != nil {
		if _, exists := (*old)[tag]; exists {
			nm := make(map[string]*Limiter, len(*old)-1)
			for k, v := range *old {
				if k != tag {
					nm[k] = v
				}
			}
			limiters.Store(&nm)
		}
	}
	limitWriteMu.Unlock()
}

func (l *Limiter) UpdateUser(tag string, added []panel.UserInfo, deleted []panel.UserInfo, modified []panel.UserInfo) {
	for i := range deleted {
		tu := format.UserTag(tag, deleted[i].Uuid)
		l.UserLimitInfo.Delete(tu)
		l.UserOnlineIP.Delete(tu)
		if v, ok := l.SpeedLimiter.LoadAndDelete(tu); ok {
			v.(*rate.DynamicBucket).Update(0)
		}
	}
	// AliveList is read lock-free on the data path (CheckLimit); mutate via
	// copy-on-write and swap the pointer atomically.
	if len(deleted) > 0 {
		if old := l.AliveList.Load(); old != nil {
			nm := make(map[int]int, len(*old))
			for k, v := range *old {
				nm[k] = v
			}
			for i := range deleted {
				delete(nm, deleted[i].Id)
			}
			l.AliveList.Store(&nm)
		}
	}
	for i := range modified {
		tu := format.UserTag(tag, modified[i].Uuid)
		if v, ok := l.UserLimitInfo.Load(tu); ok {
			u := v.(*UserLimitInfo)
			u.mu.Lock()
			u.SpeedLimit = modified[i].SpeedLimit
			u.DeviceLimit = modified[i].DeviceLimit
			u.mu.Unlock()
		}
		limit := int64(determineSpeedLimit(l.SpeedLimit, modified[i].SpeedLimit)) * 1000000 / 8
		if limit > 0 {
			if v, ok := l.SpeedLimiter.Load(tu); ok {
				v.(*rate.DynamicBucket).Update(limit)
			} else {
				d := rate.NewDynamicBucket(limit)
				if actual, loaded := l.SpeedLimiter.LoadOrStore(tu, d); loaded {
					actual.(*rate.DynamicBucket).Update(limit)
				}
			}
		} else {
			// Clear the active DynamicBucket to nil before removing it from the map
			// so already-open connections holding this pointer stop throttling immediately.
			if v, ok := l.SpeedLimiter.LoadAndDelete(tu); ok {
				v.(*rate.DynamicBucket).Update(0)
			}
		}
	}
	for i := range added {
		userLimit := &UserLimitInfo{
			UID:         added[i].Id,
			SpeedLimit:  added[i].SpeedLimit,
			DeviceLimit: added[i].DeviceLimit,
			OverLimit:   false,
		}
		l.UserLimitInfo.Store(format.UserTag(tag, added[i].Uuid), userLimit)
	}
}

func (l *Limiter) UpdateDynamicSpeedLimit(tag, uuid string, limit int, expire time.Time) error {
	if v, ok := l.UserLimitInfo.Load(format.UserTag(tag, uuid)); ok {
		info := v.(*UserLimitInfo)
		info.mu.Lock()
		info.DynamicSpeedLimit = limit
		info.ExpireTime = expire.Unix()
		info.mu.Unlock()
	} else {
		return errors.New("not found")
	}
	return nil
}

func (l *Limiter) CheckLimit(taguuid string, ip string, noUDPsource bool) (DynamicBucket *rate.DynamicBucket, Reject bool) {
	ip = strings.TrimPrefix(ip, "::ffff:")

	nodeLimit := l.SpeedLimit
	userLimit := 0
	deviceLimit := 0
	var uid int
	if v, ok := l.UserLimitInfo.Load(taguuid); ok {
		u := v.(*UserLimitInfo)
		u.mu.RLock()
		deviceLimit = u.DeviceLimit
		uid = u.UID
		expireTime := u.ExpireTime
		if expireTime == 0 {
			userLimit = determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit)
			u.mu.RUnlock()
		} else {
			now := time.Now().Unix()
			if expireTime >= now {
				userLimit = determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit)
				u.mu.RUnlock()
			} else {
				u.mu.RUnlock()
				u.mu.Lock()
				deviceLimit = u.DeviceLimit
				uid = u.UID
				if u.ExpireTime != 0 && u.ExpireTime < now {
					// Dynamic speed limit expired: clear dynamic override and restore base
					// SpeedLimit (which may be 0 = unlimited). Never delete UserLimitInfo,
					// or all future connections for this user would be rejected.
					u.DynamicSpeedLimit = 0
					u.ExpireTime = 0
					userLimit = u.SpeedLimit
				} else {
					userLimit = determineSpeedLimit(u.SpeedLimit, u.DynamicSpeedLimit)
				}
				u.mu.Unlock()
			}
		}
	} else {
		return nil, true
	}

	if noUDPsource || l.Nodetype == "hysteria2" || l.Nodetype == "tuic" {
		var tracker *onlineTracker
		if v, ok := l.UserOnlineIP.Load(taguuid); ok {
			tracker = v.(*onlineTracker)
		} else {
			nt := &onlineTracker{ips: make(map[string]int)}
			actual, _ := l.UserOnlineIP.LoadOrStore(taguuid, nt)
			tracker = actual.(*onlineTracker)
		}

		// Fast path: already-admitted IP in this poll window only needs an RLock.
		tracker.mu.RLock()
		_, exists := tracker.ips[ip]
		tracker.mu.RUnlock()
		if !exists {
			aliveIp := 0
			if m := l.AliveList.Load(); m != nil {
				aliveIp = (*m)[uid]
			}
			ou := l.OldUserOnline.Load()
			tracker.mu.Lock()
			if _, exists = tracker.ips[ip]; !exists {
				okey := onlineKey{uid: uid, ip: ip}
				if ou != nil {
					if _, wasOnline := ou.LoadAndDelete(okey); wasOnline {
						tracker.ips[ip] = uid
						tracker.mu.Unlock()
						goto speedCheck
					}
				}
				if deviceLimit > 0 && aliveIp+tracker.localNewCount >= deviceLimit {
					tracker.mu.Unlock()
					return nil, true
				}
				tracker.ips[ip] = uid
				tracker.localNewCount++
			}
			tracker.mu.Unlock()
		}
	}

speedCheck:
	limit := int64(determineSpeedLimit(nodeLimit, userLimit)) * 1000000 / 8
	if limit > 0 {
		if v, ok := l.SpeedLimiter.Load(taguuid); ok {
			return v.(*rate.DynamicBucket), false
		}
		d := rate.NewDynamicBucket(limit)
		actual, _ := l.SpeedLimiter.LoadOrStore(taguuid, d)
		return actual.(*rate.DynamicBucket), false
	}
	return nil, false
}

func (l *Limiter) GetOnlineDevice() (*[]panel.OnlineUser, error) {
	var onlineUser []panel.OnlineUser
	newOnline := new(sync.Map)

	type trackerSnapshot struct {
		tracker *onlineTracker
		ips     []string
	}
	var snapshots []trackerSnapshot

	// Pass 1: snapshot all active IPs into onlineUser and newOnline.
	l.UserOnlineIP.Range(func(_, value interface{}) bool {
		tracker := value.(*onlineTracker)
		tracker.mu.RLock()
		if len(tracker.ips) > 0 {
			ips := make([]string, 0, len(tracker.ips))
			for ip, uid := range tracker.ips {
				newOnline.Store(onlineKey{uid: uid, ip: ip}, struct{}{})
				onlineUser = append(onlineUser, panel.OnlineUser{UID: uid, IP: ip})
				ips = append(ips, ip)
			}
			snapshots = append(snapshots, trackerSnapshot{tracker: tracker, ips: ips})
		}
		tracker.mu.RUnlock()
		return true
	})

	// Publish OldUserOnline BEFORE clearing trackers so concurrent CheckLimit
	// calls never see an IP missing from both UserOnlineIP and OldUserOnline.
	l.OldUserOnline.Store(newOnline)

	// Pass 2: clear only the snapshotted IPs from each tracker, preserving any
	// brand-new IP admitted between Pass 1 and Pass 2.
	for _, snap := range snapshots {
		snap.tracker.mu.Lock()
		for _, ip := range snap.ips {
			delete(snap.tracker.ips, ip)
		}
		if len(snap.tracker.ips) == 0 {
			snap.tracker.localNewCount = 0
		} else if snap.tracker.localNewCount > len(snap.tracker.ips) {
			snap.tracker.localNewCount = len(snap.tracker.ips)
		}
		snap.tracker.mu.Unlock()
	}

	return &onlineUser, nil
}

type UserIpList struct {
	Uid    int      `json:"Uid"`
	IpList []string `json:"Ips"`
}
