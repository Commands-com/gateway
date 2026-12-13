package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

const oauthSweepInterval = 5 * time.Minute

type authorizationCodeRecord struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	Scope               string `json:"scope"`
	State               string `json:"state"`
	Subject             string `json:"subject"`
	Email               string `json:"email"`
	DisplayName         string `json:"display_name"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	ExpiresAt           int64  `json:"expires_at"`
}

type refreshTokenRecord struct {
	ActiveHash  string `json:"active_hash"`
	ClientID    string `json:"client_id"`
	Subject     string `json:"subject"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Scope       string `json:"scope"`
	ExpiresAt   int64  `json:"expires_at"`
	FamilyID    string `json:"family_id,omitempty"`
}

// A reference survives rotation so that reuse of an old token revokes the
// family. Only the hash in the family record can authorize an exchange.
type refreshReference struct {
	FamilyID  string
	ExpiresAt int64
}

type memoryStore struct {
	mu         sync.Mutex
	authCodes  map[string]authorizationCodeRecord
	families   map[string]refreshTokenRecord
	references map[string]refreshReference
	done       chan struct{}
}

func newMemoryStore() *memoryStore {
	s := &memoryStore{
		authCodes:  make(map[string]authorizationCodeRecord),
		families:   make(map[string]refreshTokenRecord),
		references: make(map[string]refreshReference),
		done:       make(chan struct{}),
	}
	go s.sweepExpired()
	return s
}

func (s *memoryStore) sweepExpired() {
	ticker := time.NewTicker(oauthSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			nowUnix := now.UTC().Unix()
			s.mu.Lock()
			for code, rec := range s.authCodes {
				if rec.ExpiresAt > 0 && nowUnix > rec.ExpiresAt {
					delete(s.authCodes, code)
				}
			}
			for family, rec := range s.families {
				if rec.ExpiresAt > 0 && nowUnix > rec.ExpiresAt {
					delete(s.families, family)
				}
			}
			for h, ref := range s.references {
				if ref.ExpiresAt > 0 && nowUnix > ref.ExpiresAt {
					delete(s.references, h)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *memoryStore) close() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
}

func (s *memoryStore) putAuthCode(code string, rec authorizationCodeRecord, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec.ExpiresAt = time.Now().UTC().Add(ttl).Unix()
	s.authCodes[code] = rec
	return nil
}

func (s *memoryStore) getAuthCode(code string) (authorizationCodeRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.authCodes[code]
	if !ok {
		return authorizationCodeRecord{}, false, nil
	}
	if rec.ExpiresAt > 0 && time.Now().UTC().Unix() > rec.ExpiresAt {
		delete(s.authCodes, code)
		return authorizationCodeRecord{}, false, nil
	}
	return rec, true, nil
}

func (s *memoryStore) consumeAuthCode(code string) (authorizationCodeRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.authCodes[code]
	if !ok {
		return authorizationCodeRecord{}, false, nil
	}
	delete(s.authCodes, code)
	if rec.ExpiresAt > 0 && time.Now().UTC().Unix() > rec.ExpiresAt {
		return authorizationCodeRecord{}, false, nil
	}
	return rec, true, nil
}

func hashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (s *memoryStore) putRefreshToken(token string, rec refreshTokenRecord, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec.ActiveHash = hashRefreshToken(token)
	rec.ExpiresAt = time.Now().Add(ttl).Unix()
	s.families[rec.FamilyID] = rec
	s.references[rec.ActiveHash] = refreshReference{rec.FamilyID, rec.ExpiresAt}
	return nil
}

func (s *memoryStore) getRefreshFamily(token string) (refreshTokenRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	ref, ok := s.references[hashRefreshToken(token)]
	if !ok || now >= ref.ExpiresAt {
		return refreshTokenRecord{}, false, nil
	}
	rec, ok := s.families[ref.FamilyID]
	if !ok || now >= rec.ExpiresAt {
		return refreshTokenRecord{}, false, nil
	}
	return rec, true, nil
}

func (s *memoryStore) rotateRefreshToken(oldToken, newToken string, rec refreshTokenRecord, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	oldHash := hashRefreshToken(oldToken)
	ref, exists := s.references[oldHash]
	current, ok := s.families[rec.FamilyID]
	if !exists || !ok || ref.FamilyID != rec.FamilyID || now.Unix() >= ref.ExpiresAt || now.Unix() >= current.ExpiresAt {
		return false, nil
	}
	if current.ActiveHash != oldHash {
		delete(s.families, rec.FamilyID)
		return false, nil
	}
	current.ActiveHash = hashRefreshToken(newToken)
	current.ExpiresAt = now.Add(ttl).Unix()
	s.families[rec.FamilyID] = current
	ref.ExpiresAt = current.ExpiresAt
	s.references[oldHash] = ref
	s.references[current.ActiveHash] = ref
	return true, nil
}

func (s *memoryStore) revokeRefreshFamily(familyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.families, familyID)
	return nil
}
