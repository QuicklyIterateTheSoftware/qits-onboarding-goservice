package public

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Helper keeps the static qits-node-tunnel in memory: fetched from
// network-access with this service's own bearer at boot and every hour after,
// served to the public as the bytes of the last good fetch. No public
// request ever causes a fetch.
type Helper struct {
	// Fetch reads the helper (clients.NetworkAccess.NodeTunnel).
	Fetch func(ctx context.Context) ([]byte, error)
	// Every is the refresh after a good fetch (default 1 h); Retry the wait
	// after a failed one (default 10 s, doubling up to Every).
	Every, Retry time.Duration
	// BootWait is how long readiness waits for the first fetch (default 30 s).
	BootWait time.Duration
	Log      *slog.Logger

	mu      sync.RWMutex
	bytes   []byte
	fetched time.Time
	started time.Time
}

// Bytes is the helper of the last good fetch, nil before the first.
func (h *Helper) Bytes() []byte {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.bytes
}

// Ready is the readiness check: it holds readiness back until the first
// fetch, for at most BootWait after Run started.
func (h *Helper) Ready(context.Context) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.bytes != nil || (!h.started.IsZero() && time.Since(h.started) > h.bootWait()) {
		return nil
	}
	return errors.New("qits-node-tunnel is not fetched from network-access yet")
}

func (h *Helper) bootWait() time.Duration {
	if h.BootWait > 0 {
		return h.BootWait
	}
	return 30 * time.Second
}

// Run fetches until ctx ends.
func (h *Helper) Run(ctx context.Context) {
	every, retry := h.Every, h.Retry
	if every <= 0 {
		every = time.Hour
	}
	if retry <= 0 {
		retry = 10 * time.Second
	}
	log := h.Log
	if log == nil {
		log = slog.Default()
	}
	h.mu.Lock()
	h.started = time.Now()
	h.mu.Unlock()
	wait := retry
	for {
		next := every
		fctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		b, err := h.Fetch(fctx)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.WarnContext(ctx, "qits-node-tunnel could not be fetched from network-access", "error", err, "retry_in", wait.String())
			next, wait = wait, min(wait*2, every)
		default:
			h.mu.Lock()
			first := h.bytes == nil
			h.bytes, h.fetched = b, time.Now()
			h.mu.Unlock()
			wait = retry
			log.InfoContext(ctx, "qits-node-tunnel fetched from network-access", "bytes", len(b), "first", first)
		}
		t := time.NewTimer(next)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}
