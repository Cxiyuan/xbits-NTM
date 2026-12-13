package fanout

import (
	"errors"
	"strings"
	"testing"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
)

func TestAcquireFreezesAndRejectsDuplicateWithOwner(t *testing.T) {
	registry := New(nil)
	if err := registry.Acquire("suricata", 199); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	err := registry.Acquire("zeek", 199)
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("conflict type = %T, want *ConflictError", err)
	}
	if conflict.FanoutID != 199 || conflict.Existing != "suricata" || conflict.Owner != "zeek" {
		t.Fatalf("conflict = %+v", conflict)
	}
	if !strings.Contains(err.Error(), "199") || !strings.Contains(err.Error(), "suricata") {
		t.Fatalf("conflict message does not name id and owner: %v", err)
	}
	if _, ok := registry.Frozen("zeek"); ok {
		t.Fatal("failed acquire froze an ID")
	}
}

func TestManagedSocketOwnershipFailsAcquire(t *testing.T) {
	registry := New([]config.ManagedSocket{{FeedID: "external-engine", FanoutID: 123}})
	err := registry.Acquire("zeek", 123)
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("conflict type = %T, want *ConflictError", err)
	}
	if conflict.Existing != "external-engine" {
		t.Fatalf("owner = %q, want external-engine", conflict.Existing)
	}
}

func TestReleaseFreesOnlyOwnedID(t *testing.T) {
	registry := New([]config.ManagedSocket{{FeedID: "external-engine", FanoutID: 123}})
	if err := registry.Acquire("suricata", 199); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	registry.Release("suricata")
	if _, ok := registry.Frozen("suricata"); ok {
		t.Fatal("released feed is still frozen")
	}
	registry.Release("external-engine")
	if owner, ok := registry.Owner(123); !ok || owner != "external-engine" {
		t.Fatalf("managed owner was removed: %q/%v", owner, ok)
	}
}
