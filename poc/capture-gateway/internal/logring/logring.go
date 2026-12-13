// Package logring keeps a bounded, in-memory ring of diagnostic events so the
// management API can page them without log files or unbounded growth.
package logring

import (
	"strings"
	"sync"
	"time"
)

type Entry struct {
	Seq         uint64     `json:"seq"`
	Timestamp   time.Time  `json:"timestamp"`
	Component   string     `json:"component"`
	Severity    string     `json:"severity"`
	Code        string     `json:"code"`
	Message     string     `json:"message"`
	RequestID   string     `json:"request_id"`
	FeedID      *string    `json:"feed_id"`
	RecordingID *string    `json:"recording_id"`
}

type Ring struct {
	mu       sync.Mutex
	capacity int
	nextSeq  uint64
	items    []Entry
}

func New(capacity int) *Ring {
	if capacity < 1 {
		capacity = 1
	}
	return &Ring{capacity: capacity, nextSeq: 1, items: make([]Entry, 0, capacity)}
}

// Add appends an event and returns it with its assigned sequence number.
func (r *Ring) Add(severity, component, code, message, requestID string, feedID, recordingID *string) Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := Entry{
		Seq:         r.nextSeq,
		Timestamp:   time.Now().UTC(),
		Component:   component,
		Severity:    strings.ToUpper(severity),
		Code:        code,
		Message:     message,
		RequestID:   requestID,
		FeedID:      feedID,
		RecordingID: recordingID,
	}
	r.nextSeq++
	r.items = append(r.items, entry)
	if len(r.items) > r.capacity {
		r.items = append(r.items[:0], r.items[len(r.items)-r.capacity:]...)
	}
	return entry
}

// Query returns entries with seq > sinceSeq, filtered by severity/component,
// capped at limit. The second result is the cursor for the next page; it is
// nil when the page is empty, matching the contract's next_since_seq.
func (r *Ring) Query(sinceSeq uint64, severity, component string, limit int) ([]Entry, *uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limit < 1 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	severity = strings.ToUpper(strings.TrimSpace(severity))
	component = strings.TrimSpace(component)
	items := make([]Entry, 0, limit)
	for _, entry := range r.items {
		if entry.Seq <= sinceSeq {
			continue
		}
		if severity != "" && entry.Severity != severity {
			continue
		}
		if component != "" && entry.Component != component {
			continue
		}
		items = append(items, entry)
		if len(items) == limit {
			break
		}
	}
	if len(items) == 0 {
		return items, nil
	}
	next := items[len(items)-1].Seq
	return items, &next
}

func (r *Ring) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}
