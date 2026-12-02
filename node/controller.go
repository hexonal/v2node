package node

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/common/task"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
)

type Controller struct {
	server                  *core.V2Core
	apiClient               *panel.Client
	tag                     string
	limiter                 *limiter.Limiter
	userList                []panel.UserInfo
	aliveMap                map[int]int
	conf                    *conf.NodeConfig
	info                    *panel.NodeInfo
	nodeInfoMonitorPeriodic *task.Task
	userReportPeriodic      *task.Task
	renewCertPeriodic       *task.Task
}

// NewController return a Node controller with default parameters.
func NewController(api *panel.Client, conf *conf.NodeConfig, info *panel.NodeInfo) *Controller {
	return &Controller{
		apiClient: api,
		info:      info,
		conf:      conf,
	}
}

// Start implements service startup for a single node controller.
func (c *Controller) Start(x *core.V2Core) error {
	c.server = x
	var err error
	node := c.info
	if node == nil {
		c.info, err = c.apiClient.GetNodeInfo(context.Background())
		if err != nil {
			return fmt.Errorf("get node info error: %s", err)
		}
		node = c.info
	}
	c.userList, _, err = c.apiClient.GetUserList(context.Background())
	if err != nil {
		return fmt.Errorf("get user list error: %s", err)
	}
	if len(c.userList) == 0 {
		log.WithField("tag", node.Tag).Warn("No users returned for node, starting with empty user list")
	}
	c.aliveMap, err = c.apiClient.GetUserAlive(context.Background())
	if err != nil {
		log.WithFields(log.Fields{"tag": node.Tag, "err": err}).Warn("get user alive list failed at startup, continuing with an empty list")
		c.aliveMap = make(map[int]int)
	}
	c.tag = node.Tag

	l := limiter.AddLimiter(c.info.Type, c.tag, c.userList, c.aliveMap)
	c.limiter = l
	if node.Security == panel.Tls {
		err = c.requestCert()
		if err != nil {
			limiter.DeleteLimiter(c.tag)
			return fmt.Errorf("request cert error: %s", err)
		}
	}
	err = c.server.AddNode(c.tag, node, c.conf)
	if err != nil {
		limiter.DeleteLimiter(c.tag)
		return fmt.Errorf("add new node error: %s", err)
	}
	if len(c.userList) > 0 {
		added, err := c.server.AddUsers(&core.AddUsersParams{
			Tag:      c.tag,
			Users:    c.userList,
			NodeInfo: node,
		})
		if err != nil {
			_ = c.server.DelNode(c.tag)
			limiter.DeleteLimiter(c.tag)
			return fmt.Errorf("add users error: %s", err)
		}
		log.WithField("tag", c.tag).Infof("Added %d new users", added)
	}
	c.info = node
	c.startTasks(node)
	return nil
}

// Close implements service teardown for a single node controller.
func (c *Controller) Close() error {
	if c.tag != "" {
		limiter.DeleteLimiter(c.tag)
	}
	if c.nodeInfoMonitorPeriodic != nil {
		c.nodeInfoMonitorPeriodic.Close()
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.Close()
	}
	if c.renewCertPeriodic != nil {
		c.renewCertPeriodic.Close()
	}
	if c.server == nil || c.tag == "" {
		return nil
	}
	err := c.server.DelNode(c.tag)
	if err != nil {
		return fmt.Errorf("del node error: %s", err)
	}
	return nil
}
