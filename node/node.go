package node

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"
	panel "github.com/wyx2685/v2node/api/v2board"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
)

type Node struct {
	controllers []*Controller
	NodeInfos   []*panel.NodeInfo
}

func New(nodes []conf.NodeConfig) (*Node, error) {
	n := &Node{
		controllers: make([]*Controller, len(nodes)),
		NodeInfos:   make([]*panel.NodeInfo, len(nodes)),
	}
	for i := range nodes {
		cfg := nodes[i]
		p, err := panel.New(&cfg)
		if err != nil {
			return nil, err
		}
		info, err := p.GetNodeInfo(context.Background())
		if err != nil {
			return nil, err
		}
		n.controllers[i] = NewController(p, &cfg, info)
		n.NodeInfos[i] = info
	}
	return n, nil
}

func (n *Node) Start(nodes []conf.NodeConfig, core *core.V2Core) error {
	for i := range nodes {
		err := n.controllers[i].Start(core)
		if err != nil {
			// Roll back previously started controllers on partial startup failure.
			for j := i - 1; j >= 0; j-- {
				if closeErr := n.controllers[j].Close(); closeErr != nil {
					log.Errorf("rollback close controller %d failed: %v", j, closeErr)
				}
			}
			return fmt.Errorf("start node controller [%s-%d] error: %s",
				nodes[i].APIHost,
				nodes[i].NodeID,
				err)
		}
	}
	return nil
}

// FlushTraffic performs a best-effort push of pending user traffic across all
// controllers (used before graceful shutdown and hot reload).
func (n *Node) FlushTraffic(ctx context.Context) {
	if n == nil {
		return
	}
	for _, c := range n.controllers {
		if c != nil {
			c.flushTraffic(ctx)
		}
	}
}

func (n *Node) Close() error {
	var firstErr error
	for _, c := range n.controllers {
		if c == nil {
			continue
		}
		if err := c.Close(); err != nil {
			log.Errorf("close controller failed: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	n.controllers = nil
	return firstErr
}
