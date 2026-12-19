package probeid

import (
	"crypto/ed25519"
	"net/http"
	"time"
)

// Signer binds a local key, an approved binding and a durable sequence store.
// It never exposes the private key and never signs with a key whose id does not
// match the binding.
type Signer struct {
	key         KeyPair
	binding     Binding
	seq         SeqStoreAPI
	clock       func() time.Time
	activeKeyID string
}

// NewSigner validates the local key against an approved binding.
func NewSigner(key KeyPair, binding Binding, seq SeqStoreAPI, clock func() time.Time) (*Signer, error) {
	if seq == nil {
		return nil, fail(CodeConfig, "seq")
	}
	if !binding.Approved() {
		return nil, fail(CodeCredentialPending, "binding.status")
	}
	if err := binding.Validate(); err != nil {
		return nil, err
	}
	if key.KeyID() != binding.KeyID {
		return nil, fail(CodeKeyIDMismatch, "key_id")
	}
	if clock == nil {
		clock = time.Now
	}
	return &Signer{key: key, binding: binding, seq: seq, clock: clock, activeKeyID: binding.KeyID}, nil
}

// Sign reserves the next durable sequence and returns the signed headers. If
// the reserve fails, no headers are returned and the request must not be sent.
func (s *Signer) Sign(method, pathAndQuery string, body []byte) (RequestHeaders, error) {
	if s == nil || s.key.KeyID() == "" || s.key.KeyID() != s.activeKeyID {
		return RequestHeaders{}, failDetail(CodeKeyIDMismatch, "key_id", "not_active_key")
	}
	seq, err := s.seq.Reserve()
	if err != nil {
		return RequestHeaders{}, err
	}
	headers, err := SignRequest(s.key.PrivateKey(), s.binding.ProbeID, s.binding.KeyID, method, pathAndQuery, s.clock().UTC(), seq, body)
	if err != nil {
		return RequestHeaders{}, err
	}
	return headers, nil
}

// SignWithSeq signs with an explicitly supplied, already durable sequence. The
// client uses it only for the single 409 next_request_seq retry after
// SeqStore.EnsureAtLeast persisted that sequence.
func (s *Signer) SignWithSeq(seq uint64, method, pathAndQuery string, body []byte) (RequestHeaders, error) {
	if s == nil || s.key.KeyID() == "" || s.key.KeyID() != s.activeKeyID {
		return RequestHeaders{}, failDetail(CodeKeyIDMismatch, "key_id", "not_active_key")
	}
	if seq == 0 {
		return RequestHeaders{}, fail(CodeConfig, "request_seq")
	}
	return SignRequest(s.key.PrivateKey(), s.binding.ProbeID, s.binding.KeyID, method, pathAndQuery, s.clock().UTC(), seq, body)
}

// SignHTTP is Sign plus writing the five headers into h.
func (s *Signer) SignHTTP(h http.Header, method, pathAndQuery string, body []byte) (RequestHeaders, error) {
	headers, err := s.Sign(method, pathAndQuery, body)
	if err != nil {
		return RequestHeaders{}, err
	}
	headers.Set(h)
	return headers, nil
}

// PublicKey returns the signer's public key for a verifier configured from the
// same enrollment.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.key.PublicKey() }
