package task

import (
	"context"
	"errors"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

type Task struct {
	Name     string
	Interval time.Duration
	Execute  func(context.Context) error
	Access   sync.RWMutex
	Running  bool
	ReloadCh chan struct{}
	Stop     chan struct{}
	cancel   context.CancelFunc
}

func (t *Task) Start(first bool) error {
	t.Access.Lock()
	if t.Running {
		t.Access.Unlock()
		return nil
	}
	t.Running = true
	t.Stop = make(chan struct{})
	baseCtx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	stopCh := t.Stop
	t.Access.Unlock()

	go func() {
		timer := time.NewTimer(t.Interval)
		defer timer.Stop()
		if first {
			if err := t.executeWithTimeout(baseCtx); err != nil {
				log.Errorf("Task %s initial execution error: %v", t.Name, err)
				return
			}
			if baseCtx.Err() != nil {
				return
			}
		}

		for {
			timer.Reset(t.Interval)
			select {
			case <-timer.C:
				// continue
			case <-stopCh:
				return
			}

			if err := t.executeWithTimeout(baseCtx); err != nil {
				log.Errorf("Task %s execution error: %v", t.Name, err)
				return
			}
		}
	}()

	return nil
}

func (t *Task) ExecuteWithTimeout() error {
	return t.executeWithTimeout(context.Background())
}

func (t *Task) executeWithTimeout(baseCtx context.Context) error {
	ctx, cancel := context.WithTimeout(baseCtx, min(5*t.Interval, 5*time.Minute))
	defer cancel()
	done := make(chan error, 1)

	go func() {
		done <- t.Execute(ctx)
	}()

	select {
	case <-ctx.Done():
		// If the parent task context was cancelled by Close(), exit cleanly
		// without treating shutdown as a hang or triggering a spurious reload.
		if baseCtx.Err() != nil {
			return nil
		}
		log.Errorf("Task %s execution timed out, reloading", t.Name)
		if t.ReloadCh != nil {
			select {
			case t.ReloadCh <- struct{}{}:
			default:
			}
		} else {
			log.Panic("Reload failed")
		}
		return nil
	case err := <-done:
		if baseCtx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil
		}
		return err
	}
}

func (t *Task) safeStop() {
	t.Access.Lock()
	if t.Running {
		t.Running = false
		if t.cancel != nil {
			t.cancel()
		}
		close(t.Stop)
	}
	t.Access.Unlock()
}

func (t *Task) Close() {
	t.safeStop()
	log.Warningf("Task %s stopped", t.Name)
}
