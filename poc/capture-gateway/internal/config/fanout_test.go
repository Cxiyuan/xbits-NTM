package config

import (
	"reflect"
	"testing"
)

func TestDefaultFeedsHaveDistinctFanoutIDs(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config is invalid: %v", err)
	}
	resolutions := ResolveFanout(cfg.Feeds, cfg.SelectedFanoutIDs(), nil)
	if len(resolutions) != 4 {
		t.Fatalf("got %d resolutions, want 4", len(resolutions))
	}
	seen := make(map[int]string)
	engineFeeds := 0
	for _, resolution := range resolutions {
		if resolution.Status != FanoutFrozen {
			t.Fatalf("feed %s status = %s, want frozen", resolution.FeedID, resolution.Status)
		}
		if resolution.FrozenFanoutID == nil {
			t.Fatalf("feed %s has no frozen fanout id", resolution.FeedID)
		}
		if owner, exists := seen[*resolution.FrozenFanoutID]; exists {
			t.Fatalf("fanout id %d shared by %s and %s", *resolution.FrozenFanoutID, owner, resolution.FeedID)
		}
		seen[*resolution.FrozenFanoutID] = resolution.FeedID
		if resolution.Engine != EngineRecorder {
			engineFeeds++
		}
	}
	for feedID, want := range map[string]int{"suricata": 99, "zeek": 23, "ndpi": 24, "recorder": 25} {
		if seen[want] != feedID {
			t.Fatalf("real profile fanout id %d = %q, want %s", want, seen[want], feedID)
		}
	}
	mockIDs := cfg.FanoutProfiles[ProfileMock]
	for feedID, want := range map[string]int{"suricata": 199, "zeek": 123, "ndpi": 124, "recorder": 125} {
		if mockIDs[feedID] != want {
			t.Fatalf("mock profile %s = %d, want %d", feedID, mockIDs[feedID], want)
		}
	}
	if engineFeeds != 3 {
		t.Fatalf("got %d independent engine mock consumers, want 3", engineFeeds)
	}
}

func TestResolveFanoutFailsDuplicatesWithoutRenumbering(t *testing.T) {
	feeds := []FeedConfig{
		{ID: "suricata", Engine: EngineSuricata},
		{ID: "zeek", Engine: EngineZeek},
		{ID: "ndpi", Engine: EngineNDPI},
	}
	resolutions := ResolveFanout(feeds, map[string]int{"suricata": 99, "zeek": 99, "ndpi": 24}, nil)
	if resolutions[0].Status != FanoutDuplicate || resolutions[1].Status != FanoutDuplicate {
		t.Fatalf("duplicate statuses = %s/%s, want duplicate/duplicate", resolutions[0].Status, resolutions[1].Status)
	}
	for _, resolution := range resolutions[:2] {
		if resolution.FrozenFanoutID != nil {
			t.Fatalf("duplicate feed %s received frozen id %d", resolution.FeedID, *resolution.FrozenFanoutID)
		}
		if resolution.ConfiguredFanoutID == nil || *resolution.ConfiguredFanoutID != 99 {
			t.Fatalf("duplicate feed %s changed configured id", resolution.FeedID)
		}
		wantConflicts := []string{"suricata", "zeek"}
		if !reflect.DeepEqual(resolution.Error.Conflicts, wantConflicts) {
			t.Fatalf("conflicts = %#v, want %#v", resolution.Error.Conflicts, wantConflicts)
		}
	}
	if resolutions[2].Status != FanoutFrozen || resolutions[2].FrozenFanoutID == nil || *resolutions[2].FrozenFanoutID != 24 {
		t.Fatalf("unaffected feed was not frozen: %+v", resolutions[2])
	}
}

func TestResolveFanoutMissingAndInvalidIDsFailAffectedFeed(t *testing.T) {
	feeds := []FeedConfig{
		{ID: "suricata", Engine: EngineSuricata},
		{ID: "zeek", Engine: EngineZeek},
		{ID: "ndpi", Engine: EngineNDPI},
	}
	resolutions := ResolveFanout(feeds, map[string]int{"zeek": 0, "ndpi": 24}, nil)
	if resolutions[0].Status != FanoutMissing || resolutions[0].FrozenFanoutID != nil {
		t.Fatalf("missing id resolution = %+v", resolutions[0])
	}
	if resolutions[1].Status != FanoutInvalid || resolutions[1].FrozenFanoutID != nil {
		t.Fatalf("invalid id resolution = %+v", resolutions[1])
	}
	if resolutions[2].Status != FanoutFrozen {
		t.Fatalf("valid feed status = %s, want frozen", resolutions[2].Status)
	}
}

func TestResolveFanoutRejectsManagedSocketID(t *testing.T) {
	feeds := []FeedConfig{{ID: "ndpi", Engine: EngineNDPI}}
	managed := []ManagedSocket{{FeedID: "pre-existing-suricata", FanoutID: 24}}
	resolutions := ResolveFanout(feeds, map[string]int{"ndpi": 24}, managed)
	if resolutions[0].Status != FanoutInUse {
		t.Fatalf("status = %s, want in_use", resolutions[0].Status)
	}
	if resolutions[0].FrozenFanoutID != nil {
		t.Fatal("in-use feed received a frozen id")
	}
	if !reflect.DeepEqual(resolutions[0].Error.Conflicts, []string{"pre-existing-suricata"}) {
		t.Fatalf("conflicts = %#v", resolutions[0].Error.Conflicts)
	}
}

func TestAppliedConfigPersistsFrozenIDs(t *testing.T) {
	cfg := Default()
	resolutions := ResolveFanout(cfg.Feeds, cfg.SelectedFanoutIDs(), nil)
	applied := BuildApplied(cfg, resolutions, cfgAppliedTime())
	if applied.ConfigRevision != cfg.Revision {
		t.Fatalf("config revision = %d, want %d", applied.ConfigRevision, cfg.Revision)
	}
	if applied.FanoutProfile != ProfileReal {
		t.Fatalf("applied fanout profile = %q, want real", applied.FanoutProfile)
	}
	if applied.EffectiveProfile != Deployment16P {
		t.Fatalf("applied effective profile = %q, want 16p", applied.EffectiveProfile)
	}
	for _, feed := range applied.Feeds {
		if feed.FanoutStatus != FanoutFrozen || feed.FanoutID == nil {
			t.Fatalf("applied feed %s did not freeze fanout id: %+v", feed.FeedID, feed)
		}
	}
}

func TestLegacy8PProfileIsNotSelectable(t *testing.T) {
	cfg := Default()
	if cfg.Deployment.RequestedProfile != Deployment16P {
		t.Fatalf("default requested profile = %q, want 16p", cfg.Deployment.RequestedProfile)
	}
	cfg.Deployment.RequestedProfile = Deployment8P
	if err := cfg.Validate(); err == nil {
		t.Fatal("legacy 8p profile was accepted as selectable")
	}
}

func TestDeploymentProfileSelectionIs16POnly(t *testing.T) {
	cfg := Default()
	profile, source := cfg.EffectiveDeploymentProfile()
	if profile != Deployment16P || source != "explicit-config" {
		t.Fatalf("default profile = %q/%q, want 16p/explicit-config", profile, source)
	}
	cfg.Deployment.RequestedProfile = DeploymentAuto
	profile, source = cfg.EffectiveDeploymentProfile()
	if profile != DeploymentDisabled || source != "unsupported-requested-profile" {
		t.Fatalf("unsupported profile = %q/%q, want disabled/unsupported-requested-profile", profile, source)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("auto requested profile was accepted")
	}
	cfg.Deployment.RequestedProfile = Deployment16P
	cfg.Deployment.EffectiveProfile = Deployment8P
	profile, source = cfg.EffectiveDeploymentProfile()
	if profile != DeploymentDisabled || source != "unsupported-effective-profile" {
		t.Fatalf("legacy effective profile = %q/%q, want disabled/unsupported-effective-profile", profile, source)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("legacy 8p effective profile was accepted")
	}
}
