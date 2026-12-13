// Package gateway wires the P0 capture contracts into a control-plane service.
// It deliberately does not implement a packet engine or an engine connector.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/metrics"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/source"
)

const SchemaVersion = 1

type State string

const (
	StateInitializing State = "INITIALIZING"
	StateDisabled     State = "DISABLED"
	StateRunning      State = "RUNNING"
	StateDegraded     State = "DEGRADED"
	StateFailed       State = "FAILED"
	StateStopping     State = "STOPPING"
	StateStopped      State = "STOPPED"
)

type Options struct {
	Config          config.Config
	SourceMode      string
	Profile         string
	MockPPS         int
	MockFrameSize   int
	StateDir        string
	Version         string
	Commit          string
	ManagedSockets  []config.ManagedSocket
}

type Gateway struct {
	mu sync.RWMutex

	cfg          config.Config
	applied      config.AppliedConfig
	sourceMode   string
	source       source.Source
	feeds        map[string]*feed.Feed
	feedOrder    []string
	resolutions  map[string]config.FanoutResolution
	startedAt    time.Time
	started      bool
	state        State
	lastError    string
	version      string
	commit       string

	metrics metrics.Store

	filtersMu     sync.RWMutex
	filters       map[string]FilterStatus
	filterRevision int64

	cancel context.CancelFunc
}

type CaptureStatus struct {
	Source           string     `json:"source"`
	State            State      `json:"state"`
	Interface        string     `json:"interface,omitempty"`
	RingMiB          int        `json:"ring_mib"`
	FanoutProfile    string     `json:"fanout_profile"`
	RequestedProfile string     `json:"requested_profile"`
	EffectiveProfile string     `json:"effective_profile"`
	StartedAt        *time.Time `json:"started_at"`
	LastError        string     `json:"last_error,omitempty"`
}

type FeedStatus struct {
	feed.Snapshot
	Engine             string              `json:"engine"`
	Interface          string              `json:"interface,omitempty"`
	ConfiguredFanoutID *int                `json:"configured_fanout_id"`
	FanoutID           *int                `json:"fanout_id"`
	FanoutStatus       config.FanoutStatus `json:"fanout_status"`
	Failure            *config.FanoutError `json:"failure,omitempty"`
}

type FilterStatus struct {
	ID        string    `json:"id"`
	Revision  int64     `json:"revision"`
	Version   string    `json:"version"`
	Hash      string    `json:"hash"`
	Interface string    `json:"interface,omitempty"`
	Rules     int       `json:"rules"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Status struct {
	SchemaVersion    int                   `json:"schema_version"`
	Version          string                `json:"version"`
	Commit           string                `json:"commit"`
	StartedAt        time.Time             `json:"started_at"`
	State            State                 `json:"state"`
	Ready            bool                  `json:"ready"`
	ConfigRevision   int64                 `json:"config_revision"`
	AppliedConfig    config.AppliedConfig  `json:"applied_config"`
	Capture          CaptureStatus         `json:"capture"`
	Feeds            []FeedStatus          `json:"feeds"`
	Filters          []FilterStatus        `json:"filters"`
	Recordings       []RecordingStatus     `json:"recordings"`
}

type RecordingStatus struct {
	ID        string     `json:"id"`
	State     string     `json:"state"`
	Revision  int64      `json:"revision"`
	UpdatedAt *time.Time `json:"updated_at"`
	Error     string     `json:"error,omitempty"`
}

type SourceCapability struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
	PacketFormat string `json:"packet_format,omitempty"`
}

type Capabilities struct {
	SchemaVersion int                `json:"schema_version"`
	Sources       []SourceCapability `json:"sources"`
	Fanout        FanoutCapability   `json:"fanout"`
	Filter        FilterCapability   `json:"filter"`
	Recording     RecordingCapability `json:"recording"`
	Metrics       MetricsCapability  `json:"metrics"`
	Kafka         KafkaCapability    `json:"kafka"`
}

type FanoutCapability struct {
	Mechanism       string `json:"mechanism"`
	PerEngineSocket bool   `json:"per_engine_socket"`
	CrossEngineFanout bool `json:"cross_engine_fanout"`
}

type FilterCapability struct {
	Version           string   `json:"version"`
	RawBPFExternalAPI bool     `json:"raw_bpf_external_api"`
	Protocols         []string `json:"protocols"`
	Directions        []string `json:"directions"`
}

type RecordingCapability struct {
	Format      string `json:"format"`
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
}

type MetricsCapability struct {
	UnknownRepresentation string `json:"unknown_representation"`
}

type KafkaCapability struct {
	CaptureMetricsOnly bool `json:"capture_metrics_only"`
	RawPackets          bool `json:"raw_packets"`
	BusinessEvents      bool `json:"business_events"`
}

type MetricsView struct {
	metrics.Snapshot
	Feeds []FeedMetrics `json:"feeds"`
}

type FeedMetrics struct {
	FeedID        string     `json:"feed_id"`
	QueueDepth    int        `json:"queue_depth"`
	QueueCapacity int        `json:"queue_capacity"`
	Drops         uint64     `json:"drops"`
	LastPacketAt  *time.Time `json:"last_packet_at"`
	RestartCount  uint64     `json:"restart_count"`
	GapCount      uint64     `json:"gap_count"`
}

func New(options Options) (*Gateway, error) {
	cfg := options.Config
	if profile := strings.TrimSpace(options.Profile); profile != "" {
		cfg.Capture.Profile = profile
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	mode := strings.TrimSpace(options.SourceMode)
	if mode == "" {
		mode = cfg.Capture.Backend
	}
	mockPPS := options.MockPPS
	if mockPPS == 0 {
		mockPPS = cfg.Capture.MockPPS
	}
	mockFrameSize := options.MockFrameSize
	if mockFrameSize == 0 {
		mockFrameSize = cfg.Capture.MockFrameSize
	}
	src, err := sourceForMode(mode, mockPPS, mockFrameSize)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	resolutions := config.ResolveFanout(cfg.Feeds, cfg.SelectedFanoutIDs(), options.ManagedSockets)
	applied := config.BuildApplied(cfg, resolutions, now)
	if err := config.WriteApplied(options.StateDir, applied); err != nil {
		return nil, err
	}

	gateway := &Gateway{
		cfg:          cfg,
		applied:      applied,
		sourceMode:   mode,
		source:       src,
		feeds:        make(map[string]*feed.Feed, len(resolutions)),
		feedOrder:    make([]string, 0, len(resolutions)),
		resolutions:  make(map[string]config.FanoutResolution, len(resolutions)),
		startedAt:    now,
		state:        StateInitializing,
		version:      options.Version,
		commit:       options.Commit,
		filters:      make(map[string]FilterStatus),
	}
	for _, resolution := range resolutions {
		item, err := feed.New(resolution.FeedID, queueCapacityFor(cfg, resolution.FeedID))
		if err != nil {
			return nil, err
		}
		gateway.feeds[resolution.FeedID] = item
		gateway.feedOrder = append(gateway.feedOrder, resolution.FeedID)
		gateway.resolutions[resolution.FeedID] = resolution
	}
	sort.Strings(gateway.feedOrder)
	return gateway, nil
}

func sourceForMode(mode string, mockPPS, mockFrameSize int) (source.Source, error) {
	switch mode {
	case config.SourceDisabled:
		return nil, nil
	case config.SourceMock:
		return source.MockSource{PPS: mockPPS, FrameSize: mockFrameSize}, nil
	case config.SourceAFPacket:
		return source.AFPacketSource{}, nil
	case config.SourcePCAP:
		return source.PCAPReplaySource{}, nil
	default:
		return nil, fmt.Errorf("unsupported source mode %q", mode)
	}
}

func queueCapacityFor(cfg config.Config, feedID string) int {
	for _, item := range cfg.Feeds {
		if item.ID == feedID {
			return item.QueueCapacity
		}
	}
	return 1
}

func (g *Gateway) Start(ctx context.Context) error {
	g.mu.Lock()
	if g.started {
		g.mu.Unlock()
		return errors.New("gateway already started")
	}
	g.started = true
	runContext, cancel := context.WithCancel(ctx)
	g.cancel = cancel
	g.state = initialState(g.sourceMode)
	g.mu.Unlock()

	if g.sourceMode == config.SourceDisabled {
		g.setState(StateDisabled, nil)
		return nil
	}

	failures := 0
	started := 0
	for _, feedID := range g.feedOrder {
		item := g.feeds[feedID]
		resolution := g.resolutions[feedID]
		if resolution.Error != nil {
			item.Fail(resolution.Error)
			failures++
			continue
		}
		if g.sourceMode == config.SourceMock && resolution.Engine == config.EngineRecorder {
			continue
		}

		if err := item.Start(); err != nil {
			item.Fail(err)
			failures++
			continue
		}
		request := source.OpenRequest{
			FeedID:     resolution.FeedID,
			Engine:     resolution.Engine,
			Interface:  interfaceFor(g.cfg, resolution.FeedID),
			FanoutID:   *resolution.FrozenFanoutID,
			ReplayPath: g.cfg.Capture.ReplayPath,
		}
		stream, err := g.source.OpenFeed(runContext, request)
		if err != nil {
			item.Fail(err)
			failures++
			continue
		}
		if err := item.Ready(); err != nil {
			_ = stream.Close()
			item.Fail(err)
			failures++
			continue
		}
		started++
		go g.runStream(runContext, item, stream)
		if g.sourceMode == config.SourceMock {
			go g.runMockConsumer(runContext, item)
		}
	}

	if failures > 0 {
		g.setState(StateDegraded, fmt.Errorf("%d feed(s) failed preparation", failures))
		if started == 0 {
			g.setState(StateFailed, fmt.Errorf("all feed preparations failed"))
		}
		return nil
	}
	g.setState(StateRunning, nil)
	return nil
}

func initialState(mode string) State {
	if mode == config.SourceDisabled {
		return StateDisabled
	}
	return StateRunning
}

func (g *Gateway) runStream(ctx context.Context, item *feed.Feed, stream source.Stream) {
	defer func() { _ = stream.Close() }()
	for {
		frame, err := stream.Next(ctx)
		if err != nil {
			if ctx.Err() != nil {
				item.Stop()
				return
			}
			item.Fail(fmt.Errorf("source stream: %w", err))
			return
		}
		g.recordCapture(func(capture *metrics.Capture) {
			capture.NSent.Add(1)
			capture.NReceived.Add(1)
		})
		if err := item.Offer(frame); err != nil {
			if errors.Is(err, feed.ErrQueueFull) {
				g.recordCapture(func(capture *metrics.Capture) {
					capture.FeedQueueDrops.Add(1)
				})
			}
		}
	}
}

func (g *Gateway) runMockConsumer(ctx context.Context, item *feed.Feed) {
	var expected uint64
	haveExpected := false
	for {
		frame, err := item.Next(ctx)
		if err != nil {
			return
		}
		if haveExpected && frame.Sequence != expected {
			item.RecordGap()
		}
		expected = frame.Sequence + 1
		haveExpected = true
		g.recordCapture(func(capture *metrics.Capture) {
			capture.NIngested.Add(1)
		})
	}
}

func (g *Gateway) recordCapture(update func(*metrics.Capture)) {
	g.metrics.Update(update)
}

func (g *Gateway) setState(state State, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state = state
	if err != nil {
		g.lastError = err.Error()
	}
}

func (g *Gateway) Stop() {
	g.mu.Lock()
	cancel := g.cancel
	g.state = StateStopping
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, item := range g.feeds {
		item.Stop()
	}
	g.setState(StateStopped, nil)
}

func (g *Gateway) Ready() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.started {
		return false
	}
	switch g.state {
	case StateDisabled, StateRunning, StateDegraded:
		return true
	default:
		return false
	}
}

func (g *Gateway) Status() Status {
	g.mu.RLock()
	effectiveProfile, _ := g.cfg.EffectiveDeploymentProfile()
	status := Status{
		SchemaVersion:  SchemaVersion,
		Version:        g.version,
		Commit:         g.commit,
		StartedAt:      g.startedAt,
		State:          g.state,
		Ready:          g.readyLocked(),
		ConfigRevision: g.cfg.Revision,
		AppliedConfig:  g.applied,
		Capture: CaptureStatus{
			Source:           g.sourceMode,
			State:            g.state,
			Interface:        g.cfg.Capture.Interface,
			RingMiB:          g.cfg.Limits.RingMiB,
			FanoutProfile:    g.cfg.Capture.Profile,
			RequestedProfile: g.cfg.Deployment.RequestedProfile,
			EffectiveProfile: effectiveProfile,
			LastError:        g.lastError,
		},
		Feeds:      make([]FeedStatus, 0, len(g.feedOrder)),
		Filters:    make([]FilterStatus, 0),
		Recordings: []RecordingStatus{},
	}
	if g.started {
		started := g.startedAt
		status.Capture.StartedAt = &started
	}
	for _, feedID := range g.feedOrder {
		resolution := g.resolutions[feedID]
		status.Feeds = append(status.Feeds, FeedStatus{
			Snapshot:           g.feeds[feedID].Snapshot(),
			Engine:             resolution.Engine,
			Interface:          interfaceFor(g.cfg, feedID),
			ConfiguredFanoutID: cloneInt(resolution.ConfiguredFanoutID),
			FanoutID:           cloneInt(resolution.FrozenFanoutID),
			FanoutStatus:       resolution.Status,
			Failure:            resolution.Error,
		})
	}
	g.mu.RUnlock()

	g.filtersMu.RLock()
	for _, item := range g.filters {
		status.Filters = append(status.Filters, item)
	}
	g.filtersMu.RUnlock()
	sort.Slice(status.Filters, func(i, j int) bool { return status.Filters[i].ID < status.Filters[j].ID })
	return status
}

func (g *Gateway) Capabilities() Capabilities {
	return Capabilities{
		SchemaVersion: SchemaVersion,
		Sources: []SourceCapability{
			{Name: config.SourceDisabled, Kind: "control_plane", Available: true},
			{Name: config.SourceMock, Kind: "synthetic", Available: true, PacketFormat: "64-byte deterministic frames"},
			{Name: config.SourceAFPacket, Kind: "live", Available: false, Reason: "TPACKET_V3 backend is P1 scope", PacketFormat: "PACKET_FANOUT/TPACKET_V3"},
			{Name: config.SourcePCAP, Kind: "replay", Available: false, Reason: "PCAP/PCAPNG replay is P1 scope", PacketFormat: "PCAP/PCAPNG"},
		},
		Fanout: FanoutCapability{
			Mechanism:         "Linux PACKET_FANOUT",
			PerEngineSocket:   true,
			CrossEngineFanout: false,
		},
		Filter: FilterCapability{
			Version:           filter.Version,
			RawBPFExternalAPI: false,
			Protocols:         []string{"icmp", "tcp", "udp", "icmpv6"},
			Directions:        []string{string(filter.DirectionForward), string(filter.DirectionBidirectional)},
		},
		Recording: RecordingCapability{
			Format:    "pcapng",
			Available: false,
			Reason:    "temporary recording writer is P1 scope",
		},
		Metrics: MetricsCapability{UnknownRepresentation: "null or UNKNOWN"},
		Kafka: KafkaCapability{
			CaptureMetricsOnly: true,
			RawPackets:          false,
			BusinessEvents:      false,
		},
	}
}

func (g *Gateway) Metrics() MetricsView {
	capture := g.metrics.Capture()

	g.filtersMu.RLock()
	var revision *int64
	if g.filterRevision > 0 {
		value := g.filterRevision
		revision = &value
	}
	g.filtersMu.RUnlock()

	g.mu.RLock()
	continuity := "UNKNOWN"
	if g.sourceMode == config.SourceMock {
		continuity = "CONTINUOUS"
		for _, item := range g.feeds {
			if item.Snapshot().GapCount > 0 {
				continuity = "GAPS_DETECTED"
				break
			}
		}
	}
	feeds := make([]FeedMetrics, 0, len(g.feedOrder))
	for _, feedID := range g.feedOrder {
		snapshot := g.feeds[feedID].Snapshot()
		feeds = append(feeds, FeedMetrics{
			FeedID:        feedID,
			QueueDepth:    snapshot.QueueDepth,
			QueueCapacity: snapshot.QueueCapacity,
			Drops:         snapshot.Drops,
			LastPacketAt:  cloneTime(snapshot.LastPacketAt),
			RestartCount:  snapshot.RestartCount,
			GapCount:      snapshot.GapCount,
		})
	}
	g.mu.RUnlock()

	return MetricsView{
		Snapshot: metrics.Snapshot{
			SchemaVersion: SchemaVersion,
			GeneratedAt:   time.Now().UTC().Format(time.RFC3339Nano),
			Capture:       capture,
			ComponentDrops: metrics.ComponentDrops{
				Ring:     capture.RingDrops,
				Feed:     capture.FeedQueueDrops,
				Recorder: capture.RecorderDrops,
				Filter:   metrics.Unknown(),
			},
			RuleRevision:      revision,
			CaptureContinuity: continuity,
		},
		Feeds: feeds,
	}
}

func (g *Gateway) readyLocked() bool {
	if !g.started {
		return false
	}
	switch g.state {
	case StateDisabled, StateRunning, StateDegraded:
		return true
	default:
		return false
	}
}

func (g *Gateway) ApplyFilter(_ context.Context, id string, spec filter.Spec) (FilterStatus, error) {
	if strings.TrimSpace(id) == "" {
		return FilterStatus{}, errors.New("filter id is required")
	}
	compiled, err := filter.Compile(spec)
	if err != nil {
		return FilterStatus{}, err
	}
	g.filtersMu.Lock()
	defer g.filtersMu.Unlock()
	if _, exists := g.filters[id]; !exists && len(g.filters) >= g.cfg.Limits.MaxFilters {
		return FilterStatus{}, errors.New("filter limit reached")
	}
	g.filterRevision++
	status := FilterStatus{
		ID:        id,
		Revision:  g.filterRevision,
		Version:   compiled.Version,
		Hash:      compiled.Hash,
		Interface: compiled.Interface,
		Rules:     compiled.Rules,
		UpdatedAt: time.Now().UTC(),
	}
	g.filters[id] = status
	return status, nil
}

func (g *Gateway) ListFilters() []FilterStatus {
	g.filtersMu.RLock()
	defer g.filtersMu.RUnlock()
	items := make([]FilterStatus, 0, len(g.filters))
	for _, item := range g.filters {
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items
}

func interfaceFor(cfg config.Config, feedID string) string {
	for _, item := range cfg.Feeds {
		if item.ID == feedID && item.Interface != "" {
			return item.Interface
		}
	}
	return cfg.Capture.Interface
}

func cloneInt(value *int) *int {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}
