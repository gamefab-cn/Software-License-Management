package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	redisHbBufferKey = "lg:hb:buffer"
	redisRevokedKey  = "lg:revoked:hash"
)

type RedisCacheLocker struct {
	client *redis.Client
}

func NewRedisCacheLocker(client *redis.Client) *RedisCacheLocker {
	return &RedisCacheLocker{client: client}
}

func (r *RedisCacheLocker) AcquireLock(ctx context.Context, key string, ttl time.Duration) (func(), bool, error) {
	token := uuid.NewString()
	ok, err := r.client.SetNX(ctx, "lg:lock:"+key, token, ttl).Result()
	if err != nil || !ok {
		return func() {}, ok, err
	}
	unlock := func() {
		script := redis.NewScript(`if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end`)
		_, _ = script.Run(context.Background(), r.client, []string{"lg:lock:" + key}, token).Result()
	}
	return unlock, true, nil
}

func (r *RedisCacheLocker) AllowRate(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	if limit <= 0 {
		return true, nil
	}
	rlKey := "lg:rl:" + key
	cnt, err := r.client.Incr(ctx, rlKey).Result()
	if err != nil {
		return true, err // fail-open if Redis transient error
	}
	if cnt == 1 {
		_ = r.client.Expire(ctx, rlKey, window).Err()
	}
	return cnt <= int64(limit), nil
}

func (r *RedisCacheLocker) PushHeartbeat(ctx context.Context, item HeartbeatBufferItem) error {
	b, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return r.client.HSet(ctx, redisHbBufferKey, item.ActivationID, string(b)).Err()
}

func (r *RedisCacheLocker) PopAllHeartbeats(ctx context.Context) ([]HeartbeatBufferItem, error) {
	// Atomically read and delete via rename to avoid losing concurrent pushes.
	tmpKey := fmt.Sprintf("%s:pop:%s", redisHbBufferKey, uuid.NewString())
	exists, err := r.client.Exists(ctx, redisHbBufferKey).Result()
	if err != nil || exists == 0 {
		return nil, err
	}
	if err := r.client.Rename(ctx, redisHbBufferKey, tmpKey).Err(); err != nil {
		return nil, nil
	}
	vals, err := r.client.HGetAll(ctx, tmpKey).Result()
	_ = r.client.Del(ctx, tmpKey).Err()
	if err != nil {
		return nil, err
	}
	out := make([]HeartbeatBufferItem, 0, len(vals))
	for _, raw := range vals {
		var item HeartbeatBufferItem
		if json.Unmarshal([]byte(raw), &item) == nil {
			out = append(out, item)
		}
	}
	return out, nil
}

func (r *RedisCacheLocker) MarkRevoked(ctx context.Context, licenseID string, seq int64) error {
	return r.client.HSet(ctx, redisRevokedKey, licenseID, strconv.FormatInt(seq, 10)).Err()
}

func (r *RedisCacheLocker) IsRevokedCached(ctx context.Context, licenseID string) (bool, int64, bool) {
	val, err := r.client.HGet(ctx, redisRevokedKey, licenseID).Result()
	if err != nil {
		return false, 0, false
	}
	seq, _ := strconv.ParseInt(val, 10, 64)
	return true, seq, true
}
