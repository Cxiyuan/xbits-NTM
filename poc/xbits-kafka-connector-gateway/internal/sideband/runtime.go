package sideband

import (
	"fmt"
	"sync"
	"time"
)

// CaptureFields is the shape-validated capture metadata copied from an
// accepted sideband attestation into the gateway event capture block.
type CaptureFields struct {
	PcapState     string
	SuppressionID *string
	ReasonCode    *string
}

// PairResult is the terminal pairing outcome for one admitted frame.
type PairResult struct {
	Status  string // paired | timed_out | rejected | mismatched
	Capture *CaptureFields
}

type runtimeFrame struct {
	connectionID string
	correlation  string
	admitted     bool
	engine       string
	stream       string
	admittedAt   time.Time
	status       string
	result       PairResult
	out          chan PairResult
	once         sync.Once
}

// RuntimePairer is the gateway-side pairing engine used at runtime. It mirrors
// the contract states verified by Engine: pending -> paired | timed_out |
// rejected | mismatched, with duplicate/late/orphan/forged/wrong_connection/
// unknown_rejected all dropped, counted and audited. Suppression tuple
// validation against the alert payload belongs to M1; the gateway never parses
// the payload.
type RuntimePairer struct {
	mu            sync.Mutex
	window        time.Duration
	trustedUID    int
	uidConfigured bool
	bindings      map[string]struct{}
	frames        map[string]*runtimeFrame
	counters      map[string]int64
	audits        []AttestAudit
	auditSequence int64
	auditLimit    int
	auditEvicted  int64
	caseID        string
	onAudit       func(AttestAudit)
	suppressions  map[string]ActiveSuppression
}

// runtimeCounterContractName maps internal short counter keys to the frozen r3
// capture_attestation counter_names exposed in control_metric and audit.
var runtimeCounterContractName = map[string]string{
	"accepted":             "accepted",
	"duplicate":            "capture_attest_duplicate_total",
	"orphan":               "capture_attest_orphan_total",
	"forged":               "capture_attest_forged_total",
	"wrong_connection":     "capture_attest_wrong_connection_total",
	"late":                 "late_capture_attest_total",
	"timeout":              "capture_attest_timeout_total",
	"rejected":             "capture_attest_rejected_total",
	"unknown_rejected":     "capture_attest_unknown_rejected_total",
	"suppression_mismatch": "capture_attest_suppression_mismatch_total",
}

const defaultMaxRuntimeAudits = 1024

// NewRuntimePairer creates a runtime pairing engine. window==0 uses the 50ms
// r3 default and must stay within 10..100ms. trustedUID < 0 disables UID check.
func NewRuntimePairer(window time.Duration, trustedUID int, bindings []string) (*RuntimePairer, error) {
	if window == 0 {
		window = DefaultWindow
	}
	if window < MinWindow || window > MaxWindow {
		return nil, ErrInvalidWindow
	}
	pairer := &RuntimePairer{
		window:        window,
		trustedUID:    trustedUID,
		uidConfigured: trustedUID >= 0,
		bindings:      make(map[string]struct{}),
		frames:        make(map[string]*runtimeFrame),
		counters:      make(map[string]int64),
		auditLimit:    defaultMaxRuntimeAudits,
		caseID:        "runtime",
		suppressions:  make(map[string]ActiveSuppression),
	}
	for _, binding := range bindings {
		pairer.bindings[binding] = struct{}{}
	}
	return pairer, nil
}

// SetOnAudit installs a callback invoked for every structured audit event.
func (p *RuntimePairer) SetOnAudit(callback func(AttestAudit)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onAudit = callback
}

// SetActiveSuppressions replaces the active suppression table used to
// validate pcap_suppressed attestations. Unknown or mismatched suppression ids
// are counted as suppression_mismatch instead of being paired.
func (p *RuntimePairer) SetActiveSuppressions(suppressions []ActiveSuppression) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	next := make(map[string]ActiveSuppression, len(suppressions))
	for _, suppression := range suppressions {
		next[suppression.SuppressionID] = suppression
	}
	p.suppressions = next
}

// ActiveSuppressionCount returns the configured active suppression count.
func (p *RuntimePairer) ActiveSuppressionCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.suppressions)
}

// Window returns the configured pairing window.
func (p *RuntimePairer) Window() time.Duration {
	if p == nil {
		return DefaultWindow
	}
	return p.window
}

func pairKey(conn, corr string) string { return conn + "\x00" + corr }

// Register registers one admitted frame state and returns a buffered channel
// that receives exactly one terminal PairResult. A non-admitted frame is
// registered in terminal rejected state so a later attestation is counted as
// unknown_rejected rather than orphan.
func (p *RuntimePairer) Register(conn, corr string, admitted bool, engineName, stream string, now time.Time) <-chan PairResult {
	if now.IsZero() {
		now = time.Now()
	}
	frame := &runtimeFrame{
		connectionID: conn,
		correlation:  corr,
		admitted:     admitted,
		engine:       engineName,
		stream:       stream,
		admittedAt:   now,
		status:       "pending",
		out:          make(chan PairResult, 1),
	}
	if !admitted || engineName != "suricata" || stream != "alert" {
		frame.status = "rejected"
		frame.result = PairResult{Status: "rejected"}
		frame.complete(frame.result)
	}
	p.mu.Lock()
	p.frames[pairKey(conn, corr)] = frame
	p.mu.Unlock()
	return frame.out
}

func (f *runtimeFrame) complete(result PairResult) {
	f.once.Do(func() {
		f.result = result
		f.out <- result
		close(f.out)
	})
}

func (p *RuntimePairer) recordLocked(counter, conn, corr, binding string, peerUID int, now time.Time, detail string) {
	contractName := runtimeCounterContractName[counter]
	if contractName == "" {
		contractName = counter
	}
	p.counters[contractName]++
	p.auditSequence++
	audit := AttestAudit{
		Schema:                "xbits.capture.attest.audit.v1",
		AuditID:               fmt.Sprintf("attest-audit-%s-%06d", p.caseID, p.auditSequence),
		Counter:               contractName,
		OutcomeCode:           counterOutcome[counter],
		TransportConnectionID: conn,
		CorrelationID:         corr,
		PeerUID:               peerUID,
		Binding:               binding,
		AtMS:                  int(now.UnixMilli()),
		Detail:                detail,
		// No locally synthesized receipt: the gateway exposes this structured
		// audit to its control/audit pipeline without faking confirmation.
		AuditReceipt: "",
	}
	if p.auditLimit <= 0 {
		p.auditLimit = defaultMaxRuntimeAudits
	}
	if len(p.audits) >= p.auditLimit {
		copy(p.audits, p.audits[1:])
		p.audits = p.audits[:len(p.audits)-1]
		p.auditEvicted++
	}
	p.audits = append(p.audits, audit)
	if p.onAudit != nil {
		p.onAudit(audit)
	}
}

// Expire marks pending frames whose pairing window has strictly elapsed as
// timed_out and completes them without capture. The r3 boundary is strict
// greater-than: elapsed == window is still pairable.
func (p *RuntimePairer) Expire(now time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, frame := range p.frames {
		if frame.status != "pending" {
			continue
		}
		if now.Sub(frame.admittedAt) > p.window {
			frame.status = "timed_out"
			p.recordLocked("timeout", frame.connectionID, frame.correlation, "", p.trustedUID, now,
				"pairing window expired; alert forwarded without capture and evidence unresolved")
			frame.complete(PairResult{Status: "timed_out"})
		}
	}
}

// ExpireFrame marks one pending frame timed_out, used when its source
// connection context ends before the pairing window elapses. It keeps the
// timeout counter/audit consistent with the background Expire loop without
// expiring unrelated frames.
func (p *RuntimePairer) ExpireFrame(conn, corr string, now time.Time) {
	if p == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	frame, ok := p.frames[pairKey(conn, corr)]
	if !ok || frame.status != "pending" {
		return
	}
	frame.status = "timed_out"
	p.recordLocked("timeout", frame.connectionID, frame.correlation, "", p.trustedUID, now,
		"pairing window cancelled with source connection; alert forwarded without capture and evidence unresolved")
	frame.complete(PairResult{Status: "timed_out"})
}

// Deliver processes one attestation input at time now.
func (p *RuntimePairer) Deliver(step AttestStep, now time.Time) {
	if p == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	att := step.Attest
	conn := att.TransportConnectionID
	corr := att.CorrelationID
	if err := ValidateAttest(att); err != nil {
		p.recordLocked("forged", conn, corr, step.Binding, step.PeerUID, now, "invalid attestation shape")
		return
	}
	if p.uidConfigured && step.PeerUID != p.trustedUID {
		p.recordLocked("forged", conn, corr, step.Binding, step.PeerUID, now, "peer UID or source binding not registered")
		return
	}
	if len(p.bindings) > 0 {
		if _, ok := p.bindings[step.Binding]; !ok {
			p.recordLocked("forged", conn, corr, step.Binding, step.PeerUID, now, "peer UID or source binding not registered")
			return
		}
	}
	frame, ok := p.frames[pairKey(conn, corr)]
	if !ok {
		sameCorrOtherConn := false
		for _, candidate := range p.frames {
			if candidate.correlation == corr && candidate.connectionID != conn {
				sameCorrOtherConn = true
				break
			}
		}
		if sameCorrOtherConn {
			p.recordLocked("wrong_connection", conn, corr, step.Binding, step.PeerUID, now, "attestation arrived on a different transport connection")
		} else {
			p.recordLocked("orphan", conn, corr, step.Binding, step.PeerUID, now, "no matching admitted frame for correlation")
		}
		return
	}
	switch frame.status {
	case "paired":
		p.recordLocked("duplicate", conn, corr, step.Binding, step.PeerUID, now, "frame already paired; dropping without overwrite")
		return
	case "timed_out":
		p.recordLocked("late", conn, corr, step.Binding, step.PeerUID, now, "attestation arrived after timeout")
		return
	case "rejected", "mismatched":
		p.recordLocked("unknown_rejected", conn, corr, step.Binding, step.PeerUID, now,
			fmt.Sprintf("frame status %s; terminal/unpairable frame dropped attestation", frame.status))
		return
	}
	if now.Sub(frame.admittedAt) > p.window {
		frame.status = "timed_out"
		p.recordLocked("timeout", frame.connectionID, frame.correlation, "", p.trustedUID, now, "pairing window expired")
		frame.complete(PairResult{Status: "timed_out"})
		p.recordLocked("late", conn, corr, step.Binding, step.PeerUID, now, "attestation arrived after timeout")
		return
	}
	if !att.Accepted || att.Disposition != "accepted" {
		frame.status = "rejected"
		p.recordLocked("rejected", conn, corr, step.Binding, step.PeerUID, now, "attestation rejected; frame becomes terminal/unpairable")
		frame.complete(PairResult{Status: "rejected"})
		return
	}
	if att.PcapState != nil && *att.PcapState == "pcap_suppressed" {
		var active ActiveSuppression
		known := false
		if att.SuppressionID != nil {
			active, known = p.suppressions[*att.SuppressionID]
		}
		switch {
		case att.SuppressionID == nil || !known:
			frame.status = "mismatched"
			p.recordLocked("suppression_mismatch", conn, corr, step.Binding, step.PeerUID, now,
				"unknown suppression_id not present in active suppression table")
			frame.complete(PairResult{Status: "mismatched"})
			return
		case att.ReasonCode == nil || active.ReasonCode != *att.ReasonCode:
			frame.status = "mismatched"
			p.recordLocked("suppression_mismatch", conn, corr, step.Binding, step.PeerUID, now,
				"suppression_id reason_code mismatch with active suppression table")
			frame.complete(PairResult{Status: "mismatched"})
			return
		}
	}
	frame.status = "paired"
	p.recordLocked("accepted", conn, corr, step.Binding, step.PeerUID, now, "attestation paired")
	var capture *CaptureFields
	if att.PcapState != nil {
		capture = &CaptureFields{PcapState: *att.PcapState, SuppressionID: att.SuppressionID, ReasonCode: att.ReasonCode}
	}
	frame.complete(PairResult{Status: "paired", Capture: capture})
}

// RuntimeSnapshot is a point-in-time view of runtime pairing counters/audits.
type RuntimeSnapshot struct {
	Counters           map[string]int64
	Audits             []AttestAudit
	AuditLimit         int
	AuditEvicted       int64
	Pending            int
	ActiveSuppressions int
}

// Snapshot returns counters, audits and pending frame count.
func (p *RuntimePairer) Snapshot() RuntimeSnapshot {
	if p == nil {
		return RuntimeSnapshot{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	counters := make(map[string]int64, len(p.counters))
	for name, value := range p.counters {
		if value != 0 {
			counters[name] = value
		}
	}
	pending := 0
	for _, frame := range p.frames {
		if frame.status == "pending" {
			pending++
		}
	}
	return RuntimeSnapshot{
		Counters:           counters,
		Audits:             append([]AttestAudit(nil), p.audits...),
		AuditLimit:         p.auditLimit,
		AuditEvicted:       p.auditEvicted,
		Pending:            pending,
		ActiveSuppressions: len(p.suppressions),
	}
}

// Cleanup delivers late attestations for aged-out frames and removes terminal
// frames outside the retention window so correlation state stays bounded.
func (p *RuntimePairer) Cleanup(now time.Time, retain time.Duration) {
	if p == nil {
		return
	}
	if retain <= 0 {
		retain = time.Minute
	}
	p.Expire(now)
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, frame := range p.frames {
		if frame.status != "pending" && now.Sub(frame.admittedAt) > retain {
			delete(p.frames, key)
		}
	}
}
