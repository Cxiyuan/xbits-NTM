package platformtrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// ProbeCertificate captures the platform leaf certificate for human
// confirmation. This is the ONLY place in the gateway where certificate
// verification is intentionally disabled, and the connection is isolated from
// every data path:
//
//   - it dials the literal platform IP, never a DNS name;
//   - it performs only a TLS handshake and closes the connection; it never sends
//     a Kafka request, an HTTP request, or a payload;
//   - the captured leaf is not used to authorise data. Kafka, MinIO and the
//     platform API use platformtrust.Verifier from the shared module, which
//     requires the leaf pin, the IP SAN, the chain and the remote IP.
//
// Capturing a certificate requires accepting it before it is confirmed; there
// is no way to fetch an untrusted certificate otherwise. The captured bytes are
// shown to the operator with their fingerprints and are only installed after
// explicit confirmation through the root apply helper.
func ProbeCertificate(ctx context.Context, platformIP string, port int) (*x509.Certificate, error) {
	if net.ParseIP(platformIP) == nil {
		return nil, fmt.Errorf("platform probe target %q is not a literal IP", platformIP)
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("platform probe port must be 1..65535")
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: platformIP,
			// Probe-only, isolated as described above. Data clients never use
			// this configuration.
			InsecureSkipVerify: true,
		},
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	connection, err := dialer.DialContext(probeCtx, "tcp", net.JoinHostPort(platformIP, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = connection.Close() }()
	tlsConnection, ok := connection.(*tls.Conn)
	if !ok {
		return nil, errors.New("platform probe did not produce a TLS connection")
	}
	state := tlsConnection.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("platform probe peer presented no certificate")
	}
	return state.PeerCertificates[0], nil
}
