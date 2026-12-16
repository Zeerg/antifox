package policy

import (
	"sync"
	"time"
)

// Taint tracks tasks that consumed agent-directed untrusted content. The next
// tool calls carry this fact until the TTL expires or a human clears it.
type Taint struct {
	mu     sync.Mutex
	until  map[string]time.Time
	reason map[string]string
	limit  int
	ttl    time.Duration
	now    func() time.Time
}

func NewTaint(ttl time.Duration, limit int) *Taint {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if limit <= 0 {
		limit = 256
	}
	return &Taint{until: map[string]time.Time{}, reason: map[string]string{}, ttl: ttl, limit: limit, now: time.Now}
}

func (t *Taint) Mark(taskID, reason string) {
	if t == nil || taskID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if len(t.until) >= t.limit {
		for k, exp := range t.until {
			if !exp.After(now) {
				delete(t.until, k)
				delete(t.reason, k)
			}
		}
	}
	// Keep memory bounded even when every entry is live. Evict the soonest expiry.
	if len(t.until) >= t.limit {
		if _, exists := t.until[taskID]; !exists {
			oldestKey := ""
			var oldest time.Time
			for k, exp := range t.until {
				if oldestKey == "" || exp.Before(oldest) {
					oldestKey, oldest = k, exp
				}
			}
			delete(t.until, oldestKey)
			delete(t.reason, oldestKey)
		}
	}
	t.until[taskID] = now.Add(t.ttl)
	t.reason[taskID] = reason
}

func (t *Taint) Active(taskID string) (bool, string) {
	if t == nil || taskID == "" {
		return false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.until[taskID]
	if !ok {
		return false, ""
	}
	if !exp.After(t.now()) {
		delete(t.until, taskID)
		delete(t.reason, taskID)
		return false, ""
	}
	return true, t.reason[taskID]
}

func (t *Taint) Clear(taskID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.until, taskID)
	delete(t.reason, taskID)
}
