// Package fanout owns the gateway's runtime fanout-ID registry. Configuration
// owns the IDs; the registry is the single allocator that freezes an ID for a
// feed and detects conflicts without renumbering or falling back.
package fanout

import (
	"fmt"
	"sync"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

type ConflictError struct {
	FanoutID int
	Owner    string
	Existing string
}

func (e *ConflictError) Error() string {
	if e.Existing == e.Owner {
		return fmt.Sprintf("fanout_id %d is already owned by %s", e.FanoutID, e.Existing)
	}
	return fmt.Sprintf(
		"fanout_id %d requested by %s is already owned by %s",
		e.FanoutID,
		e.Owner,
		e.Existing,
	)
}

type Registry struct {
	mu     sync.Mutex
	owners map[int]string
	byFeed map[string]int
}

func New(managed []config.ManagedSocket) *Registry {
	registry := &Registry{
		owners: make(map[int]string, len(managed)),
		byFeed: make(map[string]int, len(managed)),
	}
	for _, socket := range managed {
		if socket.FanoutID < 1 || socket.FanoutID > 65535 || socket.FeedID == "" {
			continue
		}
		if _, exists := registry.owners[socket.FanoutID]; !exists {
			registry.owners[socket.FanoutID] = socket.FeedID
		}
	}
	return registry
}

// Acquire freezes one configured ID for one feed. It never changes the ID.
func (r *Registry) Acquire(feedID string, fanoutID int) error {
	if fanoutID < 1 || fanoutID > 65535 {
		return fmt.Errorf("fanout_id %d is outside 1..65535", fanoutID)
	}
	if feedID == "" {
		return fmt.Errorf("feed id is required to acquire fanout_id %d", fanoutID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if owner, exists := r.owners[fanoutID]; exists {
		return &ConflictError{FanoutID: fanoutID, Owner: feedID, Existing: owner}
	}
	if existingID, exists := r.byFeed[feedID]; exists {
		return &ConflictError{
			FanoutID: fanoutID,
			Owner:    feedID,
			Existing: fmt.Sprintf("%s (already frozen at fanout_id %d)", feedID, existingID),
		}
	}
	r.owners[fanoutID] = feedID
	r.byFeed[feedID] = fanoutID
	return nil
}

func (r *Registry) Release(feedID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fanoutID, exists := r.byFeed[feedID]
	if !exists {
		return
	}
	delete(r.byFeed, feedID)
	if owner, ok := r.owners[fanoutID]; ok && owner == feedID {
		delete(r.owners, fanoutID)
	}
}

func (r *Registry) Owner(fanoutID int) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	owner, exists := r.owners[fanoutID]
	return owner, exists
}

func (r *Registry) Frozen(feedID string) (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fanoutID, exists := r.byFeed[feedID]
	return fanoutID, exists
}

func (r *Registry) Snapshot() map[int]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	snapshot := make(map[int]string, len(r.owners))
	for fanoutID, owner := range r.owners {
		snapshot[fanoutID] = owner
	}
	return snapshot
}
