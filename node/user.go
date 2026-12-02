package node

import (
	"context"
	"errors"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
)

// flushTraffic drains and pushes any accumulated traffic to the panel (used on
// graceful shutdown and before reload so up to push_interval of bytes is not lost).
func (c *Controller) flushTraffic(ctx context.Context) {
	if c == nil || c.server == nil || c.apiClient == nil || c.tag == "" {
		return
	}
	userTraffic, _ := c.server.GetUserTrafficSlice(c.tag, 0)
	if len(userTraffic) == 0 {
		return
	}
	if err := c.apiClient.ReportUserTraffic(ctx, userTraffic); err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Warn("Flush user traffic failed")
		c.server.RollbackUserTraffic(c.tag, userTraffic)
	} else {
		log.WithField("tag", c.tag).Infof("Flushed %d users traffic", len(userTraffic))
	}
}

func filterOnlineUsersByTraffic(online []panel.OnlineUser, reported []panel.UserTraffic, live map[int]int64, devicemin int) []panel.OnlineUser {
	if devicemin <= 0 {
		return online
	}
	threshold := int64(devicemin) * 1000
	trafficByUID := make(map[int]int64, len(reported))
	for _, t := range reported {
		trafficByUID[t.UID] += t.Upload + t.Download
	}
	for uid, bytes := range live {
		trafficByUID[uid] += bytes
	}
	result := make([]panel.OnlineUser, 0, len(online))
	for _, u := range online {
		if trafficByUID[u.UID] >= threshold {
			result = append(result, u)
		}
	}
	return result
}

func (c *Controller) reportUserTrafficTask(ctx context.Context) (err error) {
	var reportmin = 0
	var devicemin = 0
	if c.info.Common.BaseConfig != nil {
		reportmin = c.info.Common.BaseConfig.NodeReportMinTraffic
		devicemin = c.info.Common.BaseConfig.DeviceOnlineMinTraffic
	}
	userTraffic, _ := c.server.GetUserTrafficSlice(c.tag, reportmin)
	if len(userTraffic) > 0 {
		err = c.apiClient.ReportUserTraffic(ctx, userTraffic)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Warn("Report user traffic failed")
			// GetUserTrafficSlice already zeroed the live counters for this
			// traffic; a failed report would otherwise lose it permanently.
			// Add it back so the next push_interval re-sends it instead.
			c.server.RollbackUserTraffic(c.tag, userTraffic)
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
		} else {
			log.WithField("tag", c.tag).Infof("Report %d users traffic", len(userTraffic))
		}
	}

	if onlineDevice, err := c.limiter.GetOnlineDevice(); err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Info("Get online device failed")
	} else if len(*onlineDevice) > 0 {
		var live map[int]int64
		if devicemin > 0 {
			live = c.server.GetUserLiveTraffic(c.tag)
		}
		result := filterOnlineUsersByTraffic(*onlineDevice, userTraffic, live, devicemin)
		data := make(map[int][]string)
		for _, onlineuser := range result {
			// json structure: { UID1:["ip1","ip2"],UID2:["ip3","ip4"] }
			data[onlineuser.UID] = append(data[onlineuser.UID], onlineuser.IP)
		}
		if len(data) != 0 {
			err := c.apiClient.ReportNodeOnlineUsers(ctx, &data)
			if err != nil {
				log.WithFields(log.Fields{
					"tag": c.tag,
					"err": err,
				}).Warn("Report online users failed")
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return err
				}
			}
		}
		log.WithField("tag", c.tag).Infof("Total %d online users, %d Reported", len(*onlineDevice), len(result))
	}

	return nil
}

func compareUserList(old, new []panel.UserInfo) (deleted, added, modified []panel.UserInfo) {
	oldMap := make(map[string]panel.UserInfo, len(old))
	for _, u := range old {
		oldMap[u.Uuid] = u
	}

	for _, u := range new {
		if o, ok := oldMap[u.Uuid]; !ok {
			added = append(added, u)
		} else {
			if o.SpeedLimit != u.SpeedLimit || o.DeviceLimit != u.DeviceLimit {
				modified = append(modified, u)
			}
			delete(oldMap, u.Uuid)
		}
	}

	for _, o := range oldMap {
		deleted = append(deleted, o)
	}

	return deleted, added, modified
}
