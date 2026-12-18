// Package contracttest exposes the frozen v1.5 public golden vectors and the
// explicitly public test-only HMAC key. Production packages must not import
// this package.
package contracttest

import (
	_ "embed"
	"encoding/hex"
)

// PublicTestOnlyIntegrityKeyHex is the public test-only 32-byte HMAC key
// 00..1f from the frozen golden vectors. It is never a production credential.
const PublicTestOnlyIntegrityKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

//go:embed testdata/control-interface-v1.5-golden-vectors.json
var goldenVectors []byte

// GoldenVectors returns a copy of the frozen public v1.5 golden vectors.
func GoldenVectors() []byte {
	return append([]byte(nil), goldenVectors...)
}

// PublicTestOnlyIntegrityKey returns the public test-only HMAC key.
func PublicTestOnlyIntegrityKey() []byte {
	b, err := hex.DecodeString(PublicTestOnlyIntegrityKeyHex)
	if err != nil {
		panic(err)
	}
	return b
}
