package security

import (
	"sync"
	"time"
)

// UnlockRateLimiter enforces per-IP and global exponential backoff on vault unlock attempts (H-4).
type UnlockRateLimiter struct {
	mu            sync.Mutex
	window        time.Duration
	maxPerWindow  int
	attemptsByIP  map[string][]time.Time
	globalFailCnt int
	globalLockout time.Time
}

func NewUnlockRateLimiter(maxPerMinute int) *UnlockRateLimiter {
	if maxPerMinute <= 0 {
		maxPerMinute = 5
	}
	return &UnlockRateLimiter{
		window:       time.Minute,
		maxPerWindow: maxPerMinute,
		attemptsByIP: make(map[string][]time.Time),
	}
}

// Allow checks if ip may attempt an unlock right now, returning (allowed, retryAfter).
func (r *UnlockRateLimiter) Allow(ip string) (bool, time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()

	if now.Before(r.globalLockout) {
		return false, time.Until(r.globalLockout)
	}

	cutoff := now.Add(-r.window)
	list := r.attemptsByIP[ip]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= r.maxPerWindow {
		r.attemptsByIP[ip] = kept
		retryAfter := kept[0].Add(r.window).Sub(now)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return false, retryAfter
	}

	kept = append(kept, now)
	r.attemptsByIP[ip] = kept

	// Prevent unbounded map growth
	if len(r.attemptsByIP) > 1024 {
		for k, v := range r.attemptsByIP {
			if len(v) == 0 || v[len(v)-1].Before(cutoff) {
				delete(r.attemptsByIP, k)
			}
		}
	}
	return true, 0
}

// RecordResult adjusts global backoff on consecutive failures and resets on success.
func (r *UnlockRateLimiter) RecordResult(success bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if success {
		r.globalFailCnt = 0
		r.globalLockout = time.Time{}
		return
	}
	r.globalFailCnt++
	if r.globalFailCnt >= 5 {
		shift := r.globalFailCnt - 5
		if shift > 6 {
			shift = 6
		}
		backoff := time.Duration(1<<shift) * time.Second
		r.globalLockout = time.Now().Add(backoff)
	}
}
