package suppress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// ControlRuntimeOptions configures the non-transport suppression safety loop:
// TTL expiry, capture-all override polling and the optional durable audit mirror.
// It deliberately has no listener, TLS material or inbound request handler; the
// inbound mTLS transport moves to the identity PR.
type ControlRuntimeOptions struct {
	Table              *Table
	AuditSink          AuditSink
	Now                func() time.Time
	MonoNow            func() int64
	AuditQueueCapacity int

	LocalOverrideFile      string
	LocalOverrideHeartbeat time.Duration
	OverridePollInterval   time.Duration
	ExpireInterval         time.Duration
}

// ControlRuntime keeps the non-transport S1 safety behavior alive.
type ControlRuntime struct {
	opts   ControlRuntimeOptions
	table  *Table
	nowFn  func() time.Time
	monoFn func() int64

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	overrideActive bool
	overrideMu     sync.Mutex

	auditMu        sync.Mutex
	auditCursor    int
	auditPublished uint64
	auditFailed    uint64
	auditLastError string
}

func NewControlRuntime(opts ControlRuntimeOptions) (*ControlRuntime, error) {
	if opts.Table == nil {
		return nil, errors.New("control runtime requires a Table")
	}
	if opts.AuditSink == nil {
		opts.AuditSink = NewDiscardAuditSink()
	}
	if opts.ExpireInterval <= 0 {
		opts.ExpireInterval = 100 * time.Millisecond
	}
	if opts.OverridePollInterval <= 0 {
		opts.OverridePollInterval = 200 * time.Millisecond
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	opts.Table.SetClock(nowFn, opts.MonoNow)
	monoBase := time.Now()
	monoFn := opts.MonoNow
	if monoFn == nil {
		monoFn = func() int64 { return int64(time.Since(monoBase)) }
	}
	return &ControlRuntime{opts: opts, table: opts.Table, nowFn: nowFn, monoFn: monoFn}, nil
}

func (r *ControlRuntime) Start(ctx context.Context) error {
	if r.ctx != nil {
		return fmt.Errorf("control runtime already started")
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	r.ctx = runtimeCtx
	r.cancel = cancel
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		r.background(runtimeCtx)
	}()
	r.syncOnce()
	return nil
}

func (r *ControlRuntime) Stop() {
	if r.cancel != nil {
		r.cancel()
	}
	if r.done != nil {
		<-r.done
	}
}

func (r *ControlRuntime) background(ctx context.Context) {
	expireTicker := time.NewTicker(r.opts.ExpireInterval)
	defer expireTicker.Stop()
	overrideTicker := time.NewTicker(r.opts.OverridePollInterval)
	defer overrideTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-expireTicker.C:
			r.table.ExpireDue(r.monoFn(), r.nowFn())
			r.flushAudit()
		case <-overrideTicker.C:
			r.checkLocalOverride()
			r.flushAudit()
		}
	}
}

func (r *ControlRuntime) syncOnce() {
	r.table.ExpireDue(r.monoFn(), r.nowFn())
	r.checkLocalOverride()
	r.flushAudit()
}

// SyncOnce runs one deterministic expiry + override + audit pass.
func (r *ControlRuntime) SyncOnce() { r.syncOnce() }

func (r *ControlRuntime) checkLocalOverride() {
	active := false
	if r.opts.LocalOverrideFile != "" {
		active = protectedOverrideActive(r.opts.LocalOverrideFile, r.nowFn(), r.opts.LocalOverrideHeartbeat)
	}
	r.overrideMu.Lock()
	changed := active != r.overrideActive
	r.overrideActive = active
	r.overrideMu.Unlock()
	if changed {
		if err := r.table.SetCaptureAllOverrideAt(active, r.nowFn(), "local_override_file"); err != nil {
			slog.Error("capture-all override audit unavailable; table fail-open cleared", "error", err)
		}
	}
}

func protectedOverrideActive(path string, now time.Time, heartbeat time.Duration) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false
	}
	if info.Mode().Perm()&0o022 != 0 {
		return false
	}
	if !overrideOwnerAllowed(path) {
		return false
	}
	if heartbeat > 0 && now.Sub(info.ModTime()) > heartbeat {
		return false
	}
	return true
}

func (r *ControlRuntime) flushAudit() {
	r.auditMu.Lock()
	defer r.auditMu.Unlock()
	events, _ := r.table.AuditEventsSince(r.auditCursor)
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for _, event := range events {
		if err := r.opts.AuditSink.Publish(ctx, event); err != nil {
			r.auditFailed++
			r.auditLastError = err.Error()
			r.table.RecordAuditUplinkFailure(err.Error(), r.nowFn())
			return
		}
		r.auditCursor++
		r.auditPublished++
	}
}
