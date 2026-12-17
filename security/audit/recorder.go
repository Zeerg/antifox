package audit

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// Stats exposes collection health so dropped and failed events are visible.
type Stats struct {
	Enqueued int64 `json:"enqueued"`
	Written  int64 `json:"written"`
	Failed   int64 `json:"failed"`
	Dropped  int64 `json:"dropped"`
}

// Recorder buffers normal events. Critical events bypass the queue and persist
// synchronously. The database serializes both paths with synchronous callers.
type Recorder struct {
	store Store
	ch    chan queueItem

	enqueued, written, failed, dropped atomic.Int64
	wg                                 sync.WaitGroup

	mu            sync.RWMutex
	closed        bool
	closeOnce     sync.Once
	droppedLogged atomic.Bool
}

type queueItem struct {
	ev   *Event
	done chan struct{}
}

// NewRecorder starts a writer goroutine. Capacity bounds queued normal events.
func NewRecorder(store Store, capacity int) *Recorder {
	if store == nil {
		return nil
	}
	if capacity <= 0 {
		capacity = 1024
	}
	r := &Recorder{store: store, ch: make(chan queueItem, capacity)}
	r.wg.Add(1)
	go r.loop()
	return r
}

func (r *Recorder) loop() {
	defer r.wg.Done()
	for item := range r.ch {
		if item.ev == nil {
			close(item.done)
			continue
		}
		r.write(item.ev)
	}
}

func (r *Recorder) write(ev *Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := r.store.AppendSecurityEvent(ctx, ev); err != nil {
		r.failed.Add(1)
		log.Printf("[audit] failed to persist %s event: %v", ev.Type, err)
		return
	}
	r.written.Add(1)
}

// Emit queues a normal event and drops it with a counter when the queue is full
// or the recorder is closed. Critical events use EmitSync instead.
func (r *Recorder) Emit(ctx context.Context, ev *Event) {
	if r == nil || ev == nil {
		return
	}
	prepared := *ev
	NormalizeContext(ctx, &prepared)
	if prepared.Severity == SeverityCritical {
		_ = r.EmitSync(ctx, &prepared)
		return
	}
	r.enqueued.Add(1)
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		r.dropped.Add(1)
		return
	}
	select {
	case r.ch <- queueItem{ev: &prepared}:
	default:
		r.dropped.Add(1)
		if r.droppedLogged.CompareAndSwap(false, true) {
			log.Printf("[audit] event queue full; dropping non-critical events (each drop is counted)")
		}
	}
}

// EmitSync persists an event on the caller's goroutine.
func (r *Recorder) EmitSync(ctx context.Context, ev *Event) error {
	if r == nil || ev == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		r.dropped.Add(1)
		return errors.New("audit recorder is closed")
	}
	NormalizeContext(ctx, ev)
	if _, err := r.store.AppendSecurityEvent(ctx, ev); err != nil {
		r.failed.Add(1)
		return err
	}
	r.written.Add(1)
	return nil
}

// Flush waits until every event accepted before the barrier has been processed.
func (r *Recorder) Flush(ctx context.Context) error {
	if r == nil {
		return nil
	}
	done := make(chan struct{})
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil
	}
	select {
	case r.ch <- queueItem{done: done}:
		r.mu.RUnlock()
	case <-ctx.Done():
		r.mu.RUnlock()
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops accepting events and drains all accepted events before returning.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		close(r.ch)
		r.mu.Unlock()
		r.wg.Wait()
	})
}

// Stats returns a point-in-time counter snapshot.
func (r *Recorder) Stats() Stats {
	if r == nil {
		return Stats{}
	}
	return Stats{
		Enqueued: r.enqueued.Load(), Written: r.written.Load(),
		Failed: r.failed.Load(), Dropped: r.dropped.Load(),
	}
}
