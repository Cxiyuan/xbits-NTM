package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	platformtrust "github.com/Cxiyuan/xbits-NTM/poc/platform-trust"
)

const testPlatformIP = "172.16.196.77"

// TestMain installs a synthetic platform trust record for the package tests so
// newGateway exercises the real pinned producer without a root-owned file. No
// real platform certificate or private key is committed.
func TestMain(m *testing.M) {
	directory, err := os.MkdirTemp("", "platform-trust-test-")
	if err != nil {
		panic(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: testPlatformIP},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP(testPlatformIP)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	trust, err := platformtrust.New(testPlatformIP, cert, now, "test-operator")
	if err != nil {
		panic(err)
	}
	trustPath := filepath.Join(directory, "trust.json")
	if err := platformtrust.WriteAtomic(trustPath, trust, platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		panic(err)
	}
	settingsPath := filepath.Join(directory, "platform-ip")
	if err := platformtrust.WriteSettingsPlatformIPAtomic(settingsPath, testPlatformIP, platformtrust.WriteOptions{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}); err != nil {
		panic(err)
	}
	platformTrustFile = trustPath
	platformSettingsIPFile = settingsPath
	code := m.Run()
	_ = os.RemoveAll(directory)
	os.Exit(code)
}
