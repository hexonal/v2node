package cmd

import (
	"context"
	"fmt"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/wyx2685/v2node/conf"
	"github.com/wyx2685/v2node/core"
	"github.com/wyx2685/v2node/limiter"
	"github.com/wyx2685/v2node/node"
)

var (
	config string
	watch  bool
)

var serverCommand = cobra.Command{
	Use:   "server",
	Short: "Run v2node server",
	Run:   serverHandle,
	Args:  cobra.NoArgs,
}

func init() {
	serverCommand.PersistentFlags().
		StringVarP(&config, "config", "c",
			"/etc/v2node/config.json", "config file path")
	serverCommand.PersistentFlags().
		BoolVarP(&watch, "watch", "w",
			true, "watch file path change")
	command.AddCommand(&serverCommand)
}

func applyLogConfig(lc conf.LogConfig) {
	switch lc.Level {
	case "debug":
		log.SetLevel(log.DebugLevel)
	case "info":
		log.SetLevel(log.InfoLevel)
	case "warn", "warning":
		log.SetLevel(log.WarnLevel)
	case "error":
		log.SetLevel(log.ErrorLevel)
	}
	if lc.Output != "" {
		f, err := os.OpenFile(lc.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.WithField("err", err).Error("Open log file failed, using stdout instead")
		} else {
			if oldWriter, ok := log.StandardLogger().Out.(*os.File); ok && oldWriter != os.Stdout && oldWriter != os.Stderr {
				_ = oldWriter.Close()
			}
			log.SetOutput(f)
		}
	}
}

func serverHandle(_ *cobra.Command, _ []string) {
	showVersion()
	c := conf.New()
	err := c.LoadFromPath(config)
	log.SetFormatter(&log.TextFormatter{
		DisableTimestamp: true,
		DisableQuote:     true,
		PadLevelText:     false,
	})
	if err != nil {
		log.WithField("err", err).Error("Load config file failed")
		return
	}
	applyLogConfig(c.LogConfig)
	// Enable pprof if configured
	if c.PprofPort != 0 {
		go func() {
			log.Infof("Starting pprof server on :%d", c.PprofPort)
			if err := http.ListenAndServe(fmt.Sprintf("127.0.0.1:%d", c.PprofPort), nil); err != nil {
				log.WithField("err", err).Error("pprof server failed")
			}
		}()
	}
	// init limiter
	limiter.Init()
	// get node info
	nodes, err := node.New(c.NodeConfigs)
	if err != nil {
		log.WithField("err", err).Error("Get node info failed")
		return
	}
	log.Info("Got nodes info from server")
	// core
	var reloadCh = make(chan struct{}, 1)
	v2core := core.New(c)
	v2core.ReloadCh = reloadCh
	err = v2core.Start(nodes.NodeInfos)
	if err != nil {
		log.WithField("err", err).Error("Start core failed")
		return
	}
	defer func() {
		if v2core != nil {
			_ = v2core.Close()
		}
	}()
	// node
	err = nodes.Start(c.NodeConfigs, v2core)
	if err != nil {
		log.WithField("err", err).Error("Run nodes failed")
		return
	}
	log.Info("Nodes started")
	if watch {
		// On file change, validate and signal reload; do not run reload concurrently here
		err = c.Watch(config, func() {
			select {
			case reloadCh <- struct{}{}:
			default: // drop if a reload is already queued
			}
		})
		if err != nil {
			log.WithField("err", err).Error("start watch failed")
			return
		}
	}
	// clear memory
	runtime.GC()

	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-osSignals:
			log.Info("收到退出信号，正在刷新流量并优雅关闭程序...")
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			nodes.FlushTraffic(flushCtx)
			cancel()
			if err := nodes.Close(); err != nil {
				log.WithField("err", err).Warn("关闭节点时发生错误")
			}
			return
		case <-reloadCh:
			log.Info("收到重启信号，正在重新加载配置...")
			tornDown, err := reload(config, &nodes, &v2core)
			if err != nil {
				if !tornDown {
					log.WithField("err", err).Error("重新加载配置失败，保留当前运行实例继续服务")
					continue
				}
				log.WithField("err", err).Panic("重启失败")
			}
			log.Info("重启成功")
		}
	}
}

// reload validates the new config and fetches fresh node info BEFORE tearing
// down the running instance. tornDown reports whether the previous instance
// had already been closed when an error occurred.
func reload(config string, nodes **node.Node, v2core **core.V2Core) (tornDown bool, err error) {
	newConf := conf.New()
	if err := newConf.LoadFromPath(config); err != nil {
		return false, err
	}

	newNodes, err := node.New(newConf.NodeConfigs)
	if err != nil {
		return false, err
	}

	// Preserve old reload channel so new core continues to receive signals
	var oldReloadCh chan struct{}
	if *v2core != nil {
		oldReloadCh = (*v2core).ReloadCh
	}

	// Best-effort flush of pending user traffic before tearing down old nodes.
	if *nodes != nil {
		flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		(*nodes).FlushTraffic(flushCtx)
		cancel()
	}

	tornDown = true
	if *nodes != nil {
		if err := (*nodes).Close(); err != nil {
			log.WithField("err", err).Warn("close old nodes returned error during reload")
		}
	}
	if *v2core != nil {
		if err := (*v2core).Close(); err != nil {
			return tornDown, err
		}
	}

	applyLogConfig(newConf.LogConfig)

	newCore := core.New(newConf)
	newCore.ReloadCh = oldReloadCh
	if err := newCore.Start(newNodes.NodeInfos); err != nil {
		return tornDown, err
	}

	if err := newNodes.Start(newConf.NodeConfigs, newCore); err != nil {
		_ = newCore.Close()
		return tornDown, err
	}

	*nodes = newNodes
	*v2core = newCore

	runtime.GC()
	return tornDown, nil
}
