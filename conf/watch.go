package conf

import (
	"fmt"
	"time"

	"github.com/fsnotify/fsnotify"
	log "github.com/sirupsen/logrus"
)

func (p *Conf) Watch(filePath string, reload func()) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("new watcher error: %s", err)
	}
	if err := watcher.Add(filePath); err != nil {
		_ = watcher.Close()
		return fmt.Errorf("watch file error: %s", err)
	}
	go func() {
		var pre time.Time
		defer watcher.Close()
		for {
			select {
			case e, ok := <-watcher.Events:
				if !ok {
					return
				}
				if e.Has(fsnotify.Chmod) {
					continue
				}
				// Re-attach watch after atomic write-temp-then-rename edits
				// (with brief retry in case the new inode lands milliseconds later).
				if e.Has(fsnotify.Remove) || e.Has(fsnotify.Rename) {
					var addErr error
					for attempt := 0; attempt < 5; attempt++ {
						addErr = watcher.Add(filePath)
						if addErr == nil {
							break
						}
						time.Sleep(100 * time.Millisecond)
					}
					if addErr != nil {
						log.WithField("err", addErr).Warn("re-watch config file error")
					}
				}
				if pre.Add(10 * time.Second).After(time.Now()) {
					continue
				}
				pre = time.Now()
				go func() {
					time.Sleep(5 * time.Second)
					log.Info("config file changed, validating before reload...")
					candidate := New()
					if err := candidate.LoadFromPath(filePath); err != nil {
						log.WithField("err", err).Error("reload config validation failed, keeping current running config")
						return
					}
					reload()
				}()
			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				if err != nil {
					log.WithField("err", err).Error("file watcher error")
				}
			}
		}
	}()
	return nil
}
