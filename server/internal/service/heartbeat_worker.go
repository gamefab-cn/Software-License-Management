package service

import (
	"context"
	"log"
	"time"

	"github.com/licenguard/server/internal/store"
)

type HeartbeatWorker struct {
	store    store.Store
	cache    store.CacheLocker
	interval time.Duration
}

func NewHeartbeatWorker(s store.Store, c store.CacheLocker, interval time.Duration) *HeartbeatWorker {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &HeartbeatWorker{store: s, cache: c, interval: interval}
}

func (w *HeartbeatWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			w.FlushOnce(context.Background())
			return
		case <-ticker.C:
			w.FlushOnce(ctx)
		}
	}
}

func (w *HeartbeatWorker) FlushOnce(ctx context.Context) {
	items, err := w.cache.PopAllHeartbeats(ctx)
	if err != nil {
		log.Printf("[heartbeat-worker] pop buffer failed: %v", err)
		return
	}
	if len(items) == 0 {
		return
	}
	if err := w.store.BatchUpdateHeartbeat(ctx, items); err != nil {
		log.Printf("[heartbeat-worker] batch update failed (%d items): %v", len(items), err)
	}
}
