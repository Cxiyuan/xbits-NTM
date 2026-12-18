package store

import "sync"

// Operation names a filesystem operation that participates in crash
// consistency. Fault injection can stop before or after any of these
// operations, including directory fsyncs.
type Operation string

const (
	OpMkdir    Operation = "mkdir"
	OpOpen     Operation = "open"
	OpWrite    Operation = "write"
	OpFsync    Operation = "fsync"
	OpRename   Operation = "rename"
	OpFsyncDir Operation = "fsync_dir"
	OpRemove   Operation = "remove"
	OpChmod    Operation = "chmod"
	OpChown    Operation = "chown"
	OpFlock    Operation = "flock"
	OpClose    Operation = "close"
)

// Phase identifies the boundary of an operation.
type Phase string

const (
	Before Phase = "before"
	After  Phase = "after"
)

// FaultPoint describes a single injectable crash/failure boundary.
type FaultPoint struct {
	Step  int
	Op    Operation
	Phase Phase
	Path  string
}

// FaultInjector decides whether an operation boundary fails. Returning
// ErrPowerCut models a crash that leaves already completed operations durable
// on disk while preventing later operations from running.
type FaultInjector interface {
	Check(FaultPoint) error
}

// FaultFunc adapts a function to FaultInjector.
type FaultFunc func(FaultPoint) error

func (f FaultFunc) Check(point FaultPoint) error {
	if f == nil {
		return nil
	}
	return f(point)
}

// faultClock assigns monotonically increasing step numbers to every operation
// boundary. Calls are serialized so concurrent storage operations still have a
// total order in the fault ledger.
type faultClock struct {
	mu    sync.Mutex
	step  int
	fault FaultInjector
}

func (c *faultClock) checkpoint(op Operation, phase Phase, path string) error {
	c.mu.Lock()
	c.step++
	point := FaultPoint{Step: c.step, Op: op, Phase: phase, Path: path}
	fault := c.fault
	c.mu.Unlock()
	if fault == nil {
		return nil
	}
	return fault.Check(point)
}
