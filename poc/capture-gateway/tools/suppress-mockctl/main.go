// suppress-mockctl is the r3 S1 simulated platform control-side CLI.
// It generates Ed25519 test keys, builds JCS-canonical signed
// xbits.suppress.v1 commands (rule_tuple/rule_group suppress, release,
// resume_all), sends them over the independent mTLS endpoint
// POST /v1/suppressions, and prints the authoritative xbits.suppress_ack.v1.
// Optional -read-audit reads GET /v1/suppressions/status (audit_health +
// evidence conservation metrics). No private key is committed.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "suppress-mockctl:", err)
		os.Exit(1)
	}
}

const (
	defaultRulesetVersion = "et-open-review-2026-12-14"
	defaultRulesetSHA     = "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e"
	defaultGroupID        = "fp-web-scanners-2026-12"
	defaultGroupSHA       = "dcacd4f520094aac87b82be85edd395af1b5c83dd4589459f2a3b310648aebe9"
	defaultReasonCode     = "R_FALSE_POSITIVE_WEB_SCANNER"
	defaultConclusionRef  = "conclusion:item140:s1-review#fp-001"
)

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)
		return errors.New("missing subcommand")
	}
	switch args[0] {
	case "gen-key":
		return runGenKey(args[1:], stdout)
	case "suppress-rule-tuple":
		return runSend(args[1:], stdout, stderr, "suppress-rule-tuple")
	case "suppress-rule-group":
		return runSend(args[1:], stdout, stderr, "suppress-rule-group")
	case "release":
		return runSend(args[1:], stdout, stderr, "release")
	case "resume-all":
		return runSend(args[1:], stdout, stderr, "resume-all")
	case "status":
		return runStatus(args[1:], stdout)
	case "-h", "--help", "help":
		usage(stdout)
		return nil
	default:
		usage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func usage(out io.Writer) {
	_, _ = fmt.Fprintln(out, `usage:
  suppress-mockctl gen-key -out key.pem -pub pub.pem [-key-id KEY_ID]
  suppress-mockctl suppress-rule-tuple [connection/sign/rule flags] [-read-audit]
  suppress-mockctl suppress-rule-group [connection/sign/rule flags] [-read-audit]
  suppress-mockctl release [connection/sign flags] -suppression-ids ID[,ID...] [-read-audit]
  suppress-mockctl resume-all [connection/sign flags] [-read-audit]
  suppress-mockctl status [connection flags]

connection flags: -url https://127.0.0.1:8443 -ca ca.pem -cert client.pem -client-key client-key.pem [-server-name NAME]
sign flags: -sign-key key.pem -key-id KEY -epoch N -seq N [-request-id UUID] [-ttl-seconds 3600]
            [-issued-at RFC3339Z] [-not-before RFC3339Z] [-expires-at RFC3339Z]
            [-scope-probe-id probe-review-01] [-scope-iface eth0] [-scope-engine recorder]
            [-reason-code R_*] [-conclusion-ref TEXT]
rule_tuple flags: -suppression-id UUID -sid N -rev N [-src-ip 10.0.0.10] [-src-port 54321] [-dst-ip 10.0.0.20] [-dst-port 443] [-protocol tcp]
rule_group flags: -suppression-id UUID [-rule-group-id ...] [-rule-group-sha256 ...] [-tuple flags]`)
}

func runGenKey(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("gen-key", flag.ContinueOnError)
	out := fs.String("out", "", "private key output path (PKCS#8 PEM)")
	pub := fs.String("pub", "", "public key output path (PKIX PEM)")
	keyID := fs.String("key-id", "", "optional key_id label to print")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *out == "" || *pub == "" {
		return errors.New("gen-key requires -out and -pub")
	}
	if err := generateKeyPair(*out, *pub); err != nil {
		return err
	}
	if *keyID != "" {
		_, _ = fmt.Fprintf(stdout, "key_id=%s private=%s public=%s\n", *keyID, *out, *pub)
	} else {
		_, _ = fmt.Fprintf(stdout, "private=%s public=%s\n", *out, *pub)
	}
	return nil
}

func runStatus(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	conn := addConnectionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	client, baseURL, err := connectionClient(*conn)
	if err != nil {
		return err
	}
	body, err := getStatus(client, baseURL)
	if err != nil {
		return err
	}
	return printPretty(stdout, body)
}

func runSend(args []string, stdout, stderr io.Writer, action string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	conn := addConnectionFlags(fs)
	sign := addSignFlags(fs)
	readAudit := fs.Bool("read-audit", false, "after ACK, read GET /v1/suppressions/status audit_health/evidence metrics")
	var rule ruleFlags
	switch action {
	case "suppress-rule-tuple":
		addRuleTupleFlags(fs, &rule, "22222222-2222-4222-8222-222222222222")
	case "suppress-rule-group":
		addRuleGroupFlags(fs, &rule, "33333333-3333-4333-8333-333333333333")
	case "release":
		fs.StringVar(&rule.suppressionIDs, "suppression-ids", "", "comma-separated suppression UUIDs to release")
	case "resume-all":
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	options, err := sign.options()
	if err != nil {
		return err
	}
	if options.epoch < 1 {
		return errors.New("-epoch must be >= 1")
	}
	if options.seq < 1 {
		return errors.New("-seq must be >= 1")
	}
	if options.keyID == "" {
		return errors.New("-key-id is required")
	}
	if options.signKey == "" {
		return errors.New("-sign-key is required")
	}
	priv, err := loadPrivateKey(options.signKey)
	if err != nil {
		return err
	}

	object, err := buildCommandObject(action, options, rule)
	if err != nil {
		return err
	}
	raw, err := signCommandObject(priv, object)
	if err != nil {
		return err
	}
	if _, err := suppress.ParseCommand(raw); err != nil {
		return fmt.Errorf("generated command failed r3 schema validation: %w", err)
	}
	client, baseURL, err := connectionClient(*conn)
	if err != nil {
		return err
	}
	statusCode, responseBody, ack, err := postCommand(client, baseURL, raw)
	if err != nil {
		return err
	}
	if err := printPretty(stdout, responseBody); err != nil {
		return err
	}
	if ack == nil {
		return fmt.Errorf("control plane returned HTTP %d without a valid ACK", statusCode)
	}
	if *readAudit {
		statusBody, statusErr := getStatus(client, baseURL)
		if statusErr != nil {
			return statusErr
		}
		if err := printPretty(stdout, statusBody); err != nil {
			return err
		}
	}
	if statusCode >= 400 || ack.Disposition == "rejected" {
		return fmt.Errorf("control plane rejected command: HTTP %d %s (%s)", statusCode, ack.OutcomeCode, ack.Disposition)
	}
	return nil
}

type connectionFlags struct {
	url        string
	ca         string
	cert       string
	clientKey  string
	serverName string
	timeout    time.Duration
}

func addConnectionFlags(fs *flag.FlagSet) *connectionFlags {
	conn := &connectionFlags{}
	fs.StringVar(&conn.url, "url", "https://127.0.0.1:8443", "suppression mTLS server base URL")
	fs.StringVar(&conn.ca, "ca", "", "client CA/server CA PEM file")
	fs.StringVar(&conn.cert, "cert", "", "client certificate PEM file")
	fs.StringVar(&conn.clientKey, "client-key", "", "client certificate private key PEM file")
	fs.StringVar(&conn.serverName, "server-name", "", "optional TLS server name override")
	fs.DurationVar(&conn.timeout, "timeout", 10*time.Second, "HTTP client timeout")
	return conn
}

type signFlags struct {
	signKey       string
	keyID         string
	epoch         int64
	seq           int64
	requestID     string
	issuedAt      string
	notBefore     string
	expiresAt     string
	ttlSeconds    int
	scopeProbeID  string
	scopeIface    string
	scopeEngine   string
	reasonCode    string
	conclusionRef string
	rulesetVer    string
	rulesetSHA    string
}

type signOptions struct {
	signKey, keyID, requestID, issuedAt, notBefore, expiresAt string
	scopeProbeID, scopeIface, scopeEngine                     string
	reasonCode, conclusionRef, rulesetVersion, rulesetSHA     string
	epoch, seq                                                int64
	ttlSeconds                                                int
}

func addSignFlags(fs *flag.FlagSet) *signFlags {
	values := &signFlags{}
	fs.StringVar(&values.signKey, "sign-key", "", "Ed25519 private key PEM file")
	fs.StringVar(&values.keyID, "key-id", "", "r3 key_id registered on the recorder")
	fs.Int64Var(&values.epoch, "epoch", 1, "control epoch")
	fs.Int64Var(&values.seq, "seq", 0, "monotonic control sequence")
	fs.StringVar(&values.requestID, "request-id", "", "UUID request_id (default random UUIDv4)")
	fs.StringVar(&values.issuedAt, "issued-at", "", "RFC3339 UTC seconds issued_at (default now)")
	fs.StringVar(&values.notBefore, "not-before", "", "RFC3339 UTC seconds not_before (default issued_at)")
	fs.StringVar(&values.expiresAt, "expires-at", "", "RFC3339 UTC seconds expires_at (default not_before + ttl_s)")
	fs.IntVar(&values.ttlSeconds, "ttl-seconds", 3600, "command ttl_s (1..604800)")
	fs.StringVar(&values.scopeProbeID, "scope-probe-id", "probe-review-01", "command scope.probe_id")
	fs.StringVar(&values.scopeIface, "scope-iface", "eth0", "command scope.iface")
	fs.StringVar(&values.scopeEngine, "scope-engine", "recorder", "command scope.engine")
	fs.StringVar(&values.reasonCode, "reason-code", defaultReasonCode, "registered R_* reason code")
	fs.StringVar(&values.conclusionRef, "conclusion-ref", defaultConclusionRef, "analysis_conclusion_ref")
	fs.StringVar(&values.rulesetVer, "ruleset-version", defaultRulesetVersion, "ruleset_version for suppress")
	fs.StringVar(&values.rulesetSHA, "ruleset-sha256", defaultRulesetSHA, "ruleset_sha256 for suppress")
	return values
}

func (f *signFlags) options() (signOptions, error) {
	requestID := f.requestID
	if requestID == "" {
		generated, err := randomUUID()
		if err != nil {
			return signOptions{}, err
		}
		requestID = generated
	}
	now := time.Now().UTC().Truncate(time.Second)
	issued := now
	if f.issuedAt != "" {
		parsed, err := parseUTCSecond(f.issuedAt)
		if err != nil {
			return signOptions{}, fmt.Errorf("invalid -issued-at: %w", err)
		}
		issued = parsed
	}
	notBefore := issued
	if f.notBefore != "" {
		parsed, err := parseUTCSecond(f.notBefore)
		if err != nil {
			return signOptions{}, fmt.Errorf("invalid -not-before: %w", err)
		}
		notBefore = parsed
	}
	expires := notBefore.Add(time.Duration(f.ttlSeconds) * time.Second)
	if f.expiresAt != "" {
		parsed, err := parseUTCSecond(f.expiresAt)
		if err != nil {
			return signOptions{}, fmt.Errorf("invalid -expires-at: %w", err)
		}
		expires = parsed
	}
	return signOptions{
		signKey: f.signKey, keyID: f.keyID, requestID: requestID,
		issuedAt:     issued.Format("2006-01-02T15:04:05Z"),
		notBefore:    notBefore.Format("2006-01-02T15:04:05Z"),
		expiresAt:    expires.Format("2006-01-02T15:04:05Z"),
		scopeProbeID: f.scopeProbeID, scopeIface: f.scopeIface, scopeEngine: f.scopeEngine,
		reasonCode: f.reasonCode, conclusionRef: f.conclusionRef,
		rulesetVersion: f.rulesetVer, rulesetSHA: f.rulesetSHA,
		epoch: f.epoch, seq: f.seq, ttlSeconds: f.ttlSeconds,
	}, nil
}

func parseUTCSecond(value string) (time.Time, error) {
	parsed, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

type ruleFlags struct {
	suppressionID  string
	sid, rev       uint32
	ruleGroupID    string
	ruleGroupSHA   string
	srcIP, dstIP   string
	srcPort        int
	dstPort        int
	protocol       string
	suppressionIDs string
}

func addRuleTupleFlags(fs *flag.FlagSet, rule *ruleFlags, defaultSuppressionID string) {
	fs.StringVar(&rule.suppressionID, "suppression-id", defaultSuppressionID, "suppression UUID")
	sidFlag := (*uint32Flag)(&rule.sid)
	revFlag := (*uint32Flag)(&rule.rev)
	fs.Var(sidFlag, "sid", "Suricata rule sid")
	fs.Var(revFlag, "rev", "Suricata rule rev")
	addTupleFlags(fs, rule)
}

func addRuleGroupFlags(fs *flag.FlagSet, rule *ruleFlags, defaultSuppressionID string) {
	fs.StringVar(&rule.suppressionID, "suppression-id", defaultSuppressionID, "suppression UUID")
	fs.StringVar(&rule.ruleGroupID, "rule-group-id", defaultGroupID, "registered rule_group_id")
	fs.StringVar(&rule.ruleGroupSHA, "rule-group-sha256", defaultGroupSHA, "registered rule_group_sha256")
	addTupleFlags(fs, rule)
}

func addTupleFlags(fs *flag.FlagSet, rule *ruleFlags) {
	fs.StringVar(&rule.srcIP, "src-ip", "10.0.0.10", "directional src_ip")
	fs.IntVar(&rule.srcPort, "src-port", 54321, "directional src_port")
	fs.StringVar(&rule.dstIP, "dst-ip", "10.0.0.20", "directional dst_ip")
	fs.IntVar(&rule.dstPort, "dst-port", 443, "directional dst_port")
	fs.StringVar(&rule.protocol, "protocol", "tcp", "protocol: tcp|udp|icmp|sctp|other")
}

type uint32Flag uint32

func (f *uint32Flag) String() string { return strconv.FormatUint(uint64(*f), 10) }
func (f *uint32Flag) Set(value string) error {
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return err
	}
	*f = uint32Flag(parsed)
	return nil
}

func tupleObject(rule ruleFlags) map[string]any {
	srcPort := any(rule.srcPort)
	dstPort := any(rule.dstPort)
	if rule.protocol == "icmp" {
		if rule.srcPort <= 0 {
			srcPort = nil
		}
		if rule.dstPort <= 0 {
			dstPort = nil
		}
	}
	return map[string]any{
		"src_ip": rule.srcIP, "src_port": srcPort,
		"dst_ip": rule.dstIP, "dst_port": dstPort,
		"protocol": rule.protocol,
	}
}

func buildCommandObject(action string, options signOptions, rule ruleFlags) (map[string]any, error) {
	object := map[string]any{
		"schema": suppress.SchemaV1, "request_id": options.requestID,
		"scope": map[string]any{
			"probe_id": options.scopeProbeID, "iface": options.scopeIface, "engine": options.scopeEngine,
		},
		"issued_at": options.issuedAt, "not_before": options.notBefore, "expires_at": options.expiresAt,
		"ttl_s": options.ttlSeconds, "epoch": options.epoch, "seq": options.seq,
		"reason_code": options.reasonCode, "analysis_conclusion_ref": options.conclusionRef,
		"key_id": options.keyID, "sig_alg": "ed25519",
	}
	switch action {
	case "suppress-rule-tuple":
		if rule.suppressionID == "" {
			return nil, errors.New("-suppression-id is required")
		}
		object["op"] = string(suppress.OpSuppress)
		object["ruleset_version"] = options.rulesetVersion
		object["ruleset_sha256"] = options.rulesetSHA
		object["rules"] = []any{map[string]any{
			"suppression_id": rule.suppressionID, "unit": "rule_tuple",
			"sid": int(rule.sid), "rev": int(rule.rev), "tuple": tupleObject(rule),
		}}
	case "suppress-rule-group":
		if rule.suppressionID == "" {
			return nil, errors.New("-suppression-id is required")
		}
		object["op"] = string(suppress.OpSuppress)
		object["ruleset_version"] = options.rulesetVersion
		object["ruleset_sha256"] = options.rulesetSHA
		object["rules"] = []any{map[string]any{
			"suppression_id": rule.suppressionID, "unit": "rule_group",
			"rule_group_id": rule.ruleGroupID, "rule_group_sha256": rule.ruleGroupSHA,
			"tuple": tupleObject(rule),
		}}
	case "release":
		ids := splitList(rule.suppressionIDs)
		if len(ids) == 0 {
			return nil, errors.New("-suppression-ids is required for release")
		}
		object["op"] = string(suppress.OpRelease)
		values := make([]any, 0, len(ids))
		for _, id := range ids {
			values = append(values, id)
		}
		object["suppression_ids"] = values
	case "resume-all":
		object["op"] = string(suppress.OpResumeAll)
	default:
		return nil, fmt.Errorf("unsupported action %q", action)
	}
	return object, nil
}

func splitList(value string) []string {
	var result []string
	for _, item := range strings.Split(value, ",") {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func signCommandObject(priv ed25519.PrivateKey, object map[string]any) ([]byte, error) {
	withoutSig := make(map[string]any, len(object))
	for key, value := range object {
		if key != "sig" {
			withoutSig[key] = value
		}
	}
	canonical, err := suppress.CanonicalJSON(withoutSig)
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(priv, append([]byte(suppress.SigPrefix), canonical...))
	object["sig"] = base64.StdEncoding.EncodeToString(signature)
	return suppress.CanonicalJSON(object)
}

func generateKeyPair(privatePath, publicPath string) error {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return err
	}
	if err := writePEM(privatePath, "PRIVATE KEY", privateDER); err != nil {
		return err
	}
	return writePEM(publicPath, "PUBLIC KEY", publicDER)
}

func writePEM(path, kind string, der []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600)
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	if block.Type == "ED25519 PRIVATE KEY" {
		if len(block.Bytes) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(block.Bytes), nil
		}
		if len(block.Bytes) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(block.Bytes), nil
		}
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: private key is not Ed25519", path)
	}
	return privateKey, nil
}

func randomUUID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32], nil
}

func connectionClient(flags connectionFlags) (*http.Client, string, error) {
	base := strings.TrimSpace(flags.url)
	if base == "" {
		return nil, "", errors.New("-url is required")
	}
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, "", fmt.Errorf("invalid https -url %q", flags.url)
	}
	if flags.ca == "" || flags.cert == "" || flags.clientKey == "" {
		return nil, "", errors.New("-ca, -cert and -client-key are required for mTLS")
	}
	caPEM, err := os.ReadFile(flags.ca)
	if err != nil {
		return nil, "", err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, "", errors.New("CA file contains no certificates")
	}
	certificate, err := tls.LoadX509KeyPair(flags.cert, flags.clientKey)
	if err != nil {
		return nil, "", err
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: pool,
		Certificates: []tls.Certificate{certificate}, ServerName: flags.serverName,
	}
	timeout := flags.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tlsConfig}}, strings.TrimRight(base, "/"), nil
}

func postCommand(client *http.Client, baseURL string, raw []byte) (int, []byte, *suppress.Ack, error) {
	request, err := http.NewRequest(http.MethodPost, baseURL+"/v1/suppressions", bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return response.StatusCode, nil, nil, err
	}
	var ack suppress.Ack
	if err := json.Unmarshal(body, &ack); err != nil {
		return response.StatusCode, body, nil, nil
	}
	if ack.Schema == "" {
		return response.StatusCode, body, nil, nil
	}
	return response.StatusCode, body, &ack, nil
}

func getStatus(client *http.Client, baseURL string) ([]byte, error) {
	response, err := client.Get(baseURL + "/v1/suppressions/status")
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func printPretty(out io.Writer, raw []byte) error {
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, raw, "", "  "); err != nil {
		_, writeErr := out.Write(append(raw, '\n'))
		return writeErr
	}
	formatted.WriteByte('\n')
	_, err := out.Write(formatted.Bytes())
	return err
}
