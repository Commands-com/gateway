package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const redisStoreTimeout = 2 * time.Second

// redisStore is a Redis-backed OAuthStore that allows OAuth state to be shared
// across multiple gateway instances.
type redisStore struct {
	client *redis.Client
	prefix string
}

// newRedisStore creates an OAuthStore backed by Redis.
func newRedisStore(client *redis.Client, domain string) *redisStore {
	// Unbound legacy grants cannot be assigned a trustworthy provider after
	// the fact. Leave them to expire and never consult the previous namespace.
	return &redisStore{client: client, prefix: "oauth:v2:" + domain + ":"}
}

func (s *redisStore) close() {
	// Redis lifecycle is managed externally; nothing to do here.
}

func (s *redisStore) putAuthCode(code string, rec authorizationCodeRecord, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), redisStoreTimeout)
	defer cancel()

	rec.ExpiresAt = time.Now().UTC().Add(ttl).Unix()
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("oauth: marshal auth code: %w", err)
	}
	if err := s.client.Set(ctx, s.prefix+"code:"+code, data, ttl).Err(); err != nil {
		return fmt.Errorf("oauth: store auth code in redis: %w", err)
	}
	return nil
}

func (s *redisStore) getAuthCode(code string) (authorizationCodeRecord, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisStoreTimeout)
	defer cancel()

	key := s.prefix + "code:" + code
	raw, err := s.client.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return authorizationCodeRecord{}, false, nil
		}
		return authorizationCodeRecord{}, false, fmt.Errorf("oauth: get auth code from redis: %w", err)
	}

	var rec authorizationCodeRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return authorizationCodeRecord{}, false, fmt.Errorf("oauth: unmarshal auth code: %w", err)
	}
	if rec.ExpiresAt > 0 && time.Now().UTC().Unix() > rec.ExpiresAt {
		return authorizationCodeRecord{}, false, nil
	}
	return rec, true, nil
}

func (s *redisStore) consumeAuthCode(code string) (authorizationCodeRecord, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisStoreTimeout)
	defer cancel()

	key := s.prefix + "code:" + code

	// Atomically GET and DELETE using a short Lua script to prevent
	// double-redemption across nodes.
	const consumeScript = `
		local val = redis.call('GET', KEYS[1])
		if val then
			redis.call('DEL', KEYS[1])
		end
		return val
	`
	result, err := s.client.Eval(ctx, consumeScript, []string{key}).Result()
	if err != nil {
		if err == redis.Nil {
			return authorizationCodeRecord{}, false, nil
		}
		return authorizationCodeRecord{}, false, fmt.Errorf("oauth: consume auth code from redis: %w", err)
	}
	if result == nil {
		return authorizationCodeRecord{}, false, nil
	}

	raw, ok := result.(string)
	if !ok {
		return authorizationCodeRecord{}, false, fmt.Errorf("oauth: unexpected auth code result type %T", result)
	}

	var rec authorizationCodeRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return authorizationCodeRecord{}, false, fmt.Errorf("oauth: unmarshal auth code: %w", err)
	}

	if rec.ExpiresAt > 0 && time.Now().UTC().Unix() > rec.ExpiresAt {
		return authorizationCodeRecord{}, false, nil
	}
	return rec, true, nil
}

// The family key is the only authority. Its active hash changes on every
// rotation. Token references contain only the family ID and expire on their
// own, so revocation needs one DEL regardless of how many rotations occurred.
func (s *redisStore) putRefreshToken(token string, rec refreshTokenRecord, ttl time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), redisStoreTimeout)
	defer cancel()
	rec.ExpiresAt = time.Now().Add(ttl).Unix()
	rec.ActiveHash = hashRefreshToken(token)
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	const create = `
		redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[3])
		return redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[3])
	`
	return s.client.Eval(ctx, create, []string{s.prefix + "ref:" + rec.ActiveHash, s.prefix + "family:" + rec.FamilyID}, rec.FamilyID, data, ttl.Milliseconds()).Err()
}

func (s *redisStore) getRefreshFamily(token string) (refreshTokenRecord, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisStoreTimeout)
	defer cancel()
	familyID, err := s.client.Get(ctx, s.prefix+"ref:"+hashRefreshToken(token)).Result()
	if err == redis.Nil {
		return refreshTokenRecord{}, false, nil
	}
	if err != nil {
		return refreshTokenRecord{}, false, err
	}
	raw, err := s.client.Get(ctx, s.prefix+"family:"+familyID).Bytes()
	if err == redis.Nil {
		return refreshTokenRecord{}, false, nil
	}
	if err != nil {
		return refreshTokenRecord{}, false, err
	}
	var rec refreshTokenRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return refreshTokenRecord{}, false, err
	}
	if familyID == "" || rec.FamilyID != familyID || rec.ActiveHash == "" {
		return refreshTokenRecord{}, false, fmt.Errorf("invalid OAuth family record")
	}
	return rec, true, nil
}

func (s *redisStore) rotateRefreshToken(oldToken, newToken string, rec refreshTokenRecord, ttl time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisStoreTimeout)
	defer cancel()
	oldHash := hashRefreshToken(oldToken)
	rec.ActiveHash = hashRefreshToken(newToken)
	rec.ExpiresAt = time.Now().Add(ttl).Unix()
	data, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}

	// Check both keys again under the same Redis operation as the update. A
	// transport retry of this exact operation has the same replacement hash.
	// Any other use of a consumed token ends the entire family. Publish the new
	// head last so failure to store a reference cannot invalidate the old head.
	const rotate = `
		if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
		local family = redis.call('GET', KEYS[2])
		if not family then return 0 end
		local active = cjson.decode(family).active_hash
		if active == ARGV[3] then return 1 end
		if active ~= ARGV[2] then
			redis.call('DEL', KEYS[2])
			return 0
		end
		redis.call('SET', KEYS[3], ARGV[1], 'PX', ARGV[5])
		redis.call('PEXPIRE', KEYS[1], ARGV[5])
		redis.call('SET', KEYS[2], ARGV[4], 'PX', ARGV[5])
		return 1
	`
	keys := []string{s.prefix + "ref:" + oldHash, s.prefix + "family:" + rec.FamilyID, s.prefix + "ref:" + rec.ActiveHash}
	result, err := s.client.Eval(ctx, rotate, keys, rec.FamilyID, oldHash, rec.ActiveHash, data, ttl.Milliseconds()).Int()
	return result == 1, err
}

func (s *redisStore) revokeRefreshFamily(familyID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), redisStoreTimeout)
	defer cancel()
	return s.client.Del(ctx, s.prefix+"family:"+familyID).Err()
}
