package consoleauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// Session timeouts mirror the frozen x-ui-runtime-policy session_cookie values.
const (
	SessionIdleTimeout     = 1800 * time.Second
	SessionAbsoluteTimeout = 28800 * time.Second
	sessionTokenBytes      = 32
	csrfTokenBytes         = 32
)

// ErrSessionInvalid means the cookie is unknown, expired or revoked.
var ErrSessionInvalid = errors.New("console session is invalid")

// Session is the caller-visible view. Token is only populated when a session is
// created or renewed; it is never logged or serialized into a response body.
type Session struct {
	Token                  string
	CSRF                   string
	PrincipalID            string
	DisplayName            string
	Role                   string
	Permissions            []string
	IdleExpiresAt          time.Time
	AbsoluteExpiresAt      time.Time
	PasswordChangeRequired bool
	Epoch                  int64
	SourceIP               string
}

type sessionRecord struct {
	tokenHash              [32]byte
	csrf                   string
	principalID            string
	displayName            string
	role                   string
	permissions            []string
	idleExpiresAt          time.Time
	absoluteExpiresAt      time.Time
	passwordChangeRequired bool
	epoch                  int64
	sourceIP               string
	createdAt              time.Time
}

// SessionStore is the gateway in-memory browser session store. Only a SHA-256 of
// the session token is retained.
type SessionStore struct {
	Idle     time.Duration
	Absolute time.Duration
	Now      func() time.Time
	mu       sync.Mutex
	records  map[[32]byte]*sessionRecord
	epoch    int64
}

// NewSessionStore returns a store using the frozen idle/absolute timeouts.
func NewSessionStore() *SessionStore {
	return &SessionStore{
		Idle:     SessionIdleTimeout,
		Absolute: SessionAbsoluteTimeout,
		Now:      time.Now,
		records:  make(map[[32]byte]*sessionRecord),
	}
}

func (s *SessionStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *SessionStore) idle() time.Duration {
	if s.Idle > 0 {
		return s.Idle
	}
	return SessionIdleTimeout
}

func (s *SessionStore) absolute() time.Duration {
	if s.Absolute > 0 {
		return s.Absolute
	}
	return SessionAbsoluteTimeout
}

// Create issues a new session token + CSRF token in memory.
func (s *SessionStore) Create(principalID, displayName, role string, permissions []string, mustChange bool, epoch int64, sourceIP string) (Session, error) {
	token, err := randomToken(sessionTokenBytes)
	if err != nil {
		return Session{}, err
	}
	csrf, err := randomToken(csrfTokenBytes)
	if err != nil {
		return Session{}, err
	}
	now := s.now()
	record := &sessionRecord{
		tokenHash:              sha256.Sum256([]byte(token)),
		csrf:                   csrf,
		principalID:            principalID,
		displayName:            displayName,
		role:                   role,
		permissions:            append([]string(nil), permissions...),
		idleExpiresAt:          now.Add(s.idle()),
		absoluteExpiresAt:      now.Add(s.absolute()),
		passwordChangeRequired: mustChange,
		epoch:                  epoch,
		sourceIP:               sourceIP,
		createdAt:              now,
	}
	s.mu.Lock()
	s.records[record.tokenHash] = record
	s.mu.Unlock()
	return sessionFromRecord(record, token), nil
}

// Authenticate validates a token and slides the idle window.
func (s *SessionStore) Authenticate(token string) (Session, error) {
	if token == "" {
		return Session{}, ErrSessionInvalid
	}
	hash := sha256.Sum256([]byte(token))
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.records[hash]
	if !ok {
		return Session{}, ErrSessionInvalid
	}
	if record.epoch != s.epoch || now.After(record.absoluteExpiresAt) || now.After(record.idleExpiresAt) {
		delete(s.records, hash)
		return Session{}, ErrSessionInvalid
	}
	nextIdle := now.Add(s.idle())
	if nextIdle.After(record.absoluteExpiresAt) {
		nextIdle = record.absoluteExpiresAt
	}
	record.idleExpiresAt = nextIdle
	return sessionFromRecord(record, token), nil
}

// Renew extends the idle window and rotates the CSRF token without rotating the
// session token, so the UI can retry a write immediately.
func (s *SessionStore) Renew(token string) (Session, error) {
	session, err := s.Authenticate(token)
	if err != nil {
		return Session{}, err
	}
	csrf, err := randomToken(csrfTokenBytes)
	if err != nil {
		return Session{}, err
	}
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	if record, ok := s.records[hash]; ok {
		record.csrf = csrf
		session.CSRF = csrf
		session.IdleExpiresAt = record.idleExpiresAt
	}
	s.mu.Unlock()
	return session, nil
}

// Revoke drops one session; an unknown token is a no-op.
func (s *SessionStore) Revoke(token string) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	delete(s.records, hash)
	s.mu.Unlock()
}

// SetEpoch bumps the session epoch and revokes every existing session, which is
// required after a password change or an out-of-band auth-reset.
func (s *SessionStore) SetEpoch(epoch int64) {
	s.mu.Lock()
	s.epoch = epoch
	s.records = make(map[[32]byte]*sessionRecord)
	s.mu.Unlock()
}

// Epoch returns the current in-memory session epoch.
func (s *SessionStore) Epoch() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// Cleanup removes expired sessions.
func (s *SessionStore) Cleanup() {
	now := s.now()
	s.mu.Lock()
	for hash, record := range s.records {
		if now.After(record.absoluteExpiresAt) || now.After(record.idleExpiresAt) {
			delete(s.records, hash)
		}
	}
	s.mu.Unlock()
}

func sessionFromRecord(record *sessionRecord, token string) Session {
	return Session{
		Token:                  token,
		CSRF:                   record.csrf,
		PrincipalID:            record.principalID,
		DisplayName:            record.displayName,
		Role:                   record.role,
		Permissions:            append([]string(nil), record.permissions...),
		IdleExpiresAt:          record.idleExpiresAt,
		AbsoluteExpiresAt:      record.absoluteExpiresAt,
		PasswordChangeRequired: record.passwordChangeRequired,
		Epoch:                  record.epoch,
		SourceIP:               record.sourceIP,
	}
}

func randomToken(size int) (string, error) {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// SessionFingerprint returns a short non-reversible identifier for audit records.
func SessionFingerprint(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("console-session-fingerprint:" + token))
	return "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:6])
}
