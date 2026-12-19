package state

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const sessionTTL = 24 * time.Hour

type Redis struct {
	c *redis.Client
}

func NewRedis(url string) (*Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	opt.DialTimeout = 2 * time.Second
	opt.ReadTimeout = 500 * time.Millisecond
	opt.WriteTimeout = 500 * time.Millisecond
	opt.PoolSize = 64
	return &Redis{c: redis.NewClient(opt)}, nil
}

func historyKey(s string) string  { return "ag:hist:" + s }
func cacheKey(s string) string    { return "ag:judge:" + s }
func rateKey(s string) string     { return "ag:rate:" + s }
func approvalKey(s string) string { return "ag:approval:" + s }

func (r *Redis) History(ctx context.Context, session string, n int) ([]HistoryEntry, error) {
	raw, err := r.c.LRange(ctx, historyKey(session), int64(-n), -1).Result()
	if err != nil {
		return nil, err
	}
	out := make([]HistoryEntry, 0, len(raw))
	for _, s := range raw {
		var e HistoryEntry
		if err := json.Unmarshal([]byte(s), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

func (r *Redis) AppendHistory(ctx context.Context, session string, e HistoryEntry, keep int) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	k := historyKey(session)
	pipe := r.c.Pipeline()
	pipe.RPush(ctx, k, b)
	pipe.LTrim(ctx, k, int64(-keep), -1)
	pipe.Expire(ctx, k, sessionTTL)
	_, err = pipe.Exec(ctx)
	return err
}

func (r *Redis) CacheGet(ctx context.Context, key string) (*CachedVerdict, error) {
	b, err := r.c.Get(ctx, cacheKey(key)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v CachedVerdict
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (r *Redis) CacheSet(ctx context.Context, key string, v CachedVerdict, ttl time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return r.c.Set(ctx, cacheKey(key), b, ttl).Err()
}

// Sliding-window log in a sorted set, evaluated atomically server-side.
var slidingWindow = redis.NewScript(`
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
redis.call('ZADD', KEYS[1], now, ARGV[3])
redis.call('PEXPIRE', KEYS[1], window)
return redis.call('ZCARD', KEYS[1])
`)

func (r *Redis) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	now := time.Now().UnixMilli()
	n, err := slidingWindow.Run(ctx, r.c, []string{rateKey(key)},
		now, window.Milliseconds(), itoa(now)+"-"+uuid.NewString()).Int()
	if err != nil {
		return false, err
	}
	return n <= limit, nil
}

// Atomic idempotent approval grant: creates only if absent; if present with
// identical binding returns existing JSON untouched (never resurrects a used
// approval); if binding differs returns "CONFLICT".
var grantApprovalScript = redis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if cur then
  local obj = cjson.decode(cur)
  if obj['agent_id'] == ARGV[1] and obj['tool_name'] == ARGV[2] and obj['args_sha256'] == ARGV[3] then
    return {'EXISTING', cur}
  end
  return {'CONFLICT', ''}
end
redis.call('SET', KEYS[1], ARGV[4], 'PX', tonumber(ARGV[5]))
return {'CREATED', ARGV[4]}
`)

// Atomic single-use approval consume across gateway replicas.
var consumeApprovalScript = redis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if not cur then
  return {'MISS', ''}
end
local obj = cjson.decode(cur)
if obj['used'] == true then
  return {'MISS', ''}
end
if tonumber(ARGV[4]) > tonumber(obj['expires_unix_ms']) then
  return {'MISS', ''}
end
if obj['agent_id'] ~= ARGV[1] or obj['tool_name'] ~= ARGV[2] or obj['args_sha256'] ~= ARGV[3] then
  return {'MISS', ''}
end
obj['used'] = true
local updated = cjson.encode(obj)
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 60000 then pttl = 60000 end
redis.call('SET', KEYS[1], updated, 'PX', pttl)
return {'OK', updated}
`)

type redisApproval struct {
	ApprovalRecord
	ExpiresUnixMS int64 `json:"expires_unix_ms"`
}

func (r *Redis) GrantApproval(ctx context.Context, a ApprovalRecord) (ApprovalRecord, bool, error) {
	a.Used = false
	ttl := time.Until(a.ExpiresAt) + time.Hour // retain used tombstones for idempotent replays
	if ttl < time.Hour {
		ttl = time.Hour
	}
	payload, err := json.Marshal(redisApproval{ApprovalRecord: a, ExpiresUnixMS: a.ExpiresAt.UnixMilli()})
	if err != nil {
		return ApprovalRecord{}, false, err
	}
	res, err := grantApprovalScript.Run(ctx, r.c, []string{approvalKey(a.ID)},
		a.AgentID, a.ToolName, a.ArgsSHA256, string(payload), ttl.Milliseconds()).StringSlice()
	if err != nil {
		return ApprovalRecord{}, false, err
	}
	if len(res) != 2 {
		return ApprovalRecord{}, false, errors.New("unexpected redis approval script response")
	}
	switch res[0] {
	case "CONFLICT":
		return ApprovalRecord{}, false, ErrApprovalConflict
	case "EXISTING":
		var existing redisApproval
		if err := json.Unmarshal([]byte(res[1]), &existing); err != nil {
			return ApprovalRecord{}, false, err
		}
		return existing.ApprovalRecord, false, nil
	default:
		return a, true, nil
	}
}

func (r *Redis) GetApproval(ctx context.Context, id string) (ApprovalRecord, bool, error) {
	b, err := r.c.Get(ctx, approvalKey(id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return ApprovalRecord{}, false, nil
	}
	if err != nil {
		return ApprovalRecord{}, false, err
	}
	var ra redisApproval
	if err := json.Unmarshal(b, &ra); err != nil {
		return ApprovalRecord{}, false, err
	}
	return ra.ApprovalRecord, true, nil
}

func (r *Redis) ConsumeApproval(ctx context.Context, id, agentID, toolName, argsSHA256 string, now time.Time) (ApprovalRecord, bool, error) {
	if id == "" {
		return ApprovalRecord{}, false, nil
	}
	res, err := consumeApprovalScript.Run(ctx, r.c, []string{approvalKey(id)},
		agentID, toolName, argsSHA256, now.UnixMilli()).StringSlice()
	if err != nil {
		return ApprovalRecord{}, false, err
	}
	if len(res) != 2 || res[0] != "OK" {
		return ApprovalRecord{}, false, nil
	}
	var ra redisApproval
	if err := json.Unmarshal([]byte(res[1]), &ra); err != nil {
		return ApprovalRecord{}, false, err
	}
	return ra.ApprovalRecord, true, nil
}

func (r *Redis) Ping(ctx context.Context) error { return r.c.Ping(ctx).Err() }
func (r *Redis) Close() error                   { return r.c.Close() }
