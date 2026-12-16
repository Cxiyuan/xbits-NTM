// Package gateway wires the P0 capture contracts into a control-plane service.
// It deliberately does not implement a packet engine or an engine connector.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/config"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consumer"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/fanout"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/feed"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/filter"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/logring"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/metrics"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/reconciliation"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/recording"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/settings"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/source"
	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/suppress"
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
	DefaultConsumer consumer.Options
	ConsumerOptions map[string]consumer.Options
	// SuppressionTable is the shared S1 runtime table used by the recorder
	// evidence path. Nil when S1 suppression is disabled.
	SuppressionTable *suppress.Table
	// NormalizationConfigPath and NormalizationReceiptPath bind the nDPI
	// normalization settings to the snapshot and strict exporter receipt.
	NormalizationConfigPath  string
	NormalizationReceiptPath string
	NormalizationDerivedBase settings.NormalizationDerived
}

type Gateway struct {
	mu sync.RWMutex

	cfg         config.Config
	applied     config.AppliedConfig
	sourceMode  string
	source      source.Source
	feeds       map[string]*feed.Feed
	feedOrder   []string
	resolutions map[string]config.FanoutResolution
	startedAt   time.Time
	stateDir    string
	started     bool
	state       State
	lastError   string
	version     string
	commit      string

	metrics         metrics.Store
	consumers       map[string]*consumer.MockConsumer
	consumerOptions map[string]consumer.Options
	registry        *fanout.Registry
	wg              sync.WaitGroup

	statsMu       sync.Mutex
	statsStreams  map[string]source.StatsStream
	statsLast     map[string]source.StreamStats
	runState      string
	offeredSource string
	counterReset  bool
	runMarker     string
	snapshotSeq   uint64

	filtersMu      sync.RWMutex
	filters        map[string]FilterStatus
	filterSpecs    map[string]filter.Spec
	filterRevision int64

	compiledMu       sync.RWMutex
	compiledFilters  []compiledFilter
	compiledByID     map[string]*filter.Compiled
	compiledHash     string
	compiledRevision int64
	compiledAt       time.Time
	filterSetVersion uint64

	logs                     *logring.Ring
	recorder                 *recording.Recorder
	evidence                 *recording.EvidenceRecorder
	recordTapFeed            string
	suppressionTable         *suppress.Table
	settingsPolicyMu         sync.RWMutex
	settingsPolicy           settingsPolicy
	normalizationConfigPath  string
	normalizationReceiptPath string
	normalizationDerivedBase settings.NormalizationDerived

	evidenceMu     sync.Mutex
	recentFrames   map[string][]recording.EvidenceFrame
	evidenceEvents [][]byte

	cancel context.CancelFunc
}

// compiledFilter binds one applied filter revision to its compiled matcher.
// The capture path swaps the whole slice atomically so a PUT never races a
// running feed.

type compiledFilter struct {
	id       string
	compiled *filter.Compiled
}

func (g *Gateway) loadCompiledFilters() []compiledFilter {
	g.compiledMu.RLock()
	defer g.compiledMu.RUnlock()
	if len(g.compiledFilters) == 0 {
		return nil
	}
	copied := make([]compiledFilter, len(g.compiledFilters))
	copy(copied, g.compiledFilters)
	return copied
}

// storeCompiledFilters swaps the matcher set used by the capture path and
// records the revision/hash that is now genuinely in effect. applied_* fields
// are read back from here, so they can never be a copy of desired_*.
func (g *Gateway) storeCompiledFilters(items []compiledFilter, revision int64, hash string, appliedAt time.Time) {
	g.compiledMu.Lock()
	g.compiledFilters = items
	g.compiledRevision = revision
	g.compiledHash = hash
	g.compiledAt = appliedAt
	g.filterSetVersion++
	g.compiledMu.Unlock()
}

func (g *Gateway) appliedFilterState() (int64, string, time.Time) {
	g.compiledMu.RLock()
	defer g.compiledMu.RUnlock()
	return g.compiledRevision, g.compiledHash, g.compiledAt
}

// frameAllowed applies the data-plane filter. With no filters configured every
// frame is forwarded so existing deployments keep their behaviour; as soon as
// one filter exists, a frame must match at least one of them.
func (g *Gateway) frameAllowed(iface string, data []byte) bool {
	items := g.loadCompiledFilters()
	if len(items) == 0 {
		return true
	}
	tuple := filter.Decode(data)
	tuple.Interface = iface
	for _, item := range items {
		if item.compiled != nil && item.compiled.Match(tuple) {
			return true
		}
	}
	return false
}

// LogEventRecords a diagnostic event into the bounded ring and the process log.
func (g *Gateway) LogEvent(severity, component, code, message, requestID string, feedID, recordingID *string) {
	if g.logs != nil {
		g.logs.Add(severity, component, code, message, requestID, feedID, recordingID)
	}
	switch strings.ToUpper(severity) {
	case "ERROR", "CRITICAL":
		slog.Error(message, "component", component, "code", code, "request_id", requestID)
	case "WARN":
		slog.Warn(message, "component", component, "code", code, "request_id", requestID)
	default:
		slog.Info(message, "component", component, "code", code, "request_id", requestID)
	}
}

type CaptureStatus struct {
	Source           string     `json:"source"`
	State            State      `json:"state"`
	OfferedSource    string     `json:"offered_source"`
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
	ID              string     `json:"id"`
	Revision        int64      `json:"revision"`
	DesiredRevision int64      `json:"desired_revision"`
	AppliedRevision int64      `json:"applied_revision"`
	Version         string     `json:"version"`
	Hash            string     `json:"hash"`
	DesiredHash     string     `json:"desired_hash"`
	AppliedHash     string     `json:"applied_hash"`
	ApplyState      string     `json:"apply_state"`
	Interface       string     `json:"interface,omitempty"`
	Rules           int        `json:"rules"`
	UpdatedAt       time.Time  `json:"updated_at"`
	AppliedAt       *time.Time `json:"applied_at"`
	LastError       string     `json:"last_error,omitempty"`
}

type Status struct {
	SchemaVersion  int                  `json:"schema_version"`
	Version        string               `json:"version"`
	Commit         string               `json:"commit"`
	StartedAt      time.Time            `json:"started_at"`
	State          State                `json:"state"`
	Ready          bool                 `json:"ready"`
	ConfigRevision int64                `json:"config_revision"`
	AppliedConfig  config.AppliedConfig `json:"applied_config"`
	Capture        CaptureStatus        `json:"capture"`
	Feeds          []FeedStatus         `json:"feeds"`
	Filters        []FilterStatus       `json:"filters"`
	Recordings     []RecordingStatus    `json:"recordings"`
}

type RecordingStatus struct {
	ID        string               `json:"id"`
	State     string               `json:"state"`
	Revision  int64                `json:"revision"`
	UpdatedAt *time.Time           `json:"updated_at"`
	Manifest  *recording.Manifest  `json:"manifest,omitempty"`
	Artifact  *LocalArtifactStatus `json:"artifact,omitempty"`
	Error     string               `json:"error,omitempty"`
}

// LocalArtifactStatus is the contract view of the local recording artifact.
// The filesystem path is deliberately never serialized: callers retrieve the
// artifact through the single-use download ticket endpoint.
type LocalArtifactStatus struct {
	Available   bool    `json:"available"`
	SizeBytes   *uint64 `json:"size_bytes"`
	SHA256      *string `json:"sha256"`
	RemoteState string  `json:"remote_state"`
}

type SourceCapability struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Available    bool   `json:"available"`
	Reason       string `json:"reason,omitempty"`
	PacketFormat string `json:"packet_format,omitempty"`
}

type Capabilities struct {
	SchemaVersion int                 `json:"schema_version"`
	Sources       []SourceCapability  `json:"sources"`
	Fanout        FanoutCapability    `json:"fanout"`
	Filter        FilterCapability    `json:"filter"`
	Recording     RecordingCapability `json:"recording"`
	Metrics       MetricsCapability   `json:"metrics"`
	Kafka         KafkaCapability     `json:"kafka"`
}

type FanoutCapability struct {
	Mechanism         string `json:"mechanism"`
	PerEngineSocket   bool   `json:"per_engine_socket"`
	CrossEngineFanout bool   `json:"cross_engine_fanout"`
}

type FilterCapability struct {
	Version           string   `json:"version"`
	RawBPFExternalAPI bool     `json:"raw_bpf_external_api"`
	Protocols         []string `json:"protocols"`
	Directions        []string `json:"directions"`
}

type RecordingCapability struct {
	Format    string `json:"format"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

type MetricsCapability struct {
	UnknownRepresentation string `json:"unknown_representation"`
}

type KafkaCapability struct {
	CaptureMetricsOnly bool `json:"capture_metrics_only"`
	RawPackets         bool `json:"raw_packets"`
	BusinessEvents     bool `json:"business_events"`
}

type MetricsView struct {
	metrics.Snapshot
	Feeds []FeedMetrics `json:"feeds"`
}

type FeedMetrics struct {
	FeedID         string                      `json:"feed_id"`
	Role           string                      `json:"role"`
	State          string                      `json:"state"`
	QueueDepth     int                         `json:"queue_depth"`
	QueueCapacity  int                         `json:"queue_capacity"`
	FeedQueueDrops uint64                      `json:"feed_queue_drops"`
	NReceived      uint64                      `json:"n_received"`
	NIngested      uint64                      `json:"n_ingested"`
	RingDrops      uint64                      `json:"ring_drops"`
	CounterResets  uint64                      `json:"counter_resets"`
	CounterEpoch   uint64                      `json:"counter_epoch"`
	LastPacketAt   *time.Time                  `json:"last_packet_at"`
	RestartCount   uint64                      `json:"restart_count"`
	GapCount       uint64                      `json:"gap_count"`
	MissingSeq     uint64                      `json:"missing_seq"`
	MissingFrames  uint64                      `json:"missing_frames"`
	Reconciliation *metrics.FeedReconciliation `json:"reconciliation"`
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
	if mode == config.SourceAFPacket && strings.TrimSpace(cfg.Capture.Interface) == "" {
		for _, item := range cfg.Feeds {
			if item.Engine != config.EngineRecorder && strings.TrimSpace(item.Interface) == "" {
				return nil, errors.New("af_packet source requires capture.interface or a per-feed interface")
			}
		}
	}
	if mode == config.SourcePCAP && strings.TrimSpace(cfg.Capture.ReplayPath) == "" {
		return nil, errors.New("pcap source requires capture.replay_path")
	}
	src, err := sourceForMode(mode, cfg, mockPPS, mockFrameSize)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	resolutions := config.ResolveFanout(cfg.Feeds, cfg.SelectedFanoutIDs(), options.ManagedSockets)
	registry := fanout.New(options.ManagedSockets)
	for index := range resolutions {
		resolution := &resolutions[index]
		if resolution.Status != config.FanoutFrozen || resolution.FrozenFanoutID == nil {
			continue
		}
		if err := registry.Acquire(resolution.FeedID, *resolution.FrozenFanoutID); err != nil {
			var conflict *fanout.ConflictError
			owners := []string{"unknown"}
			if errors.As(err, &conflict) {
				owners = []string{conflict.Existing}
			}
			resolution.Status = config.FanoutInUse
			resolution.FrozenFanoutID = nil
			resolution.Error = &config.FanoutError{
				Code:      "fanout_id_in_use",
				Message:   err.Error(),
				Conflicts: owners,
			}
		}
	}
	applied := config.BuildApplied(cfg, resolutions, now)
	if err := config.WriteApplied(options.StateDir, applied); err != nil {
		return nil, err
	}

	consumerOptions := make(map[string]consumer.Options, len(resolutions))
	defaultConsumer := options.DefaultConsumer
	if defaultConsumer.PPS == 0 {
		defaultConsumer.PPS = cfg.Capture.ConsumerPPS
	}
	if !defaultConsumer.Stopped {
		defaultConsumer.Stopped = cfg.Capture.ConsumerStopped
	}
	for _, resolution := range resolutions {
		option, exists := options.ConsumerOptions[resolution.FeedID]
		if !exists {
			option = defaultConsumer
		}
		consumerOptions[resolution.FeedID] = option
	}

	gateway := &Gateway{
		cfg:                      cfg,
		applied:                  applied,
		sourceMode:               mode,
		source:                   src,
		feeds:                    make(map[string]*feed.Feed, len(resolutions)),
		feedOrder:                make([]string, 0, len(resolutions)),
		resolutions:              make(map[string]config.FanoutResolution, len(resolutions)),
		startedAt:                now,
		stateDir:                 options.StateDir,
		state:                    StateInitializing,
		version:                  options.Version,
		commit:                   options.Commit,
		filters:                  make(map[string]FilterStatus),
		filterSpecs:              make(map[string]filter.Spec),
		logs:                     logring.New(512),
		consumers:                make(map[string]*consumer.MockConsumer, len(resolutions)),
		consumerOptions:          consumerOptions,
		registry:                 registry,
		statsStreams:             make(map[string]source.StatsStream),
		statsLast:                make(map[string]source.StreamStats),
		runState:                 runStateForMode(mode),
		offeredSource:            offeredSourceForMode(mode),
		runMarker:                fmt.Sprintf("run-%d", now.UnixNano()),
		suppressionTable:         options.SuppressionTable,
		settingsPolicy:           initialSettingsPolicy(cfg),
		normalizationConfigPath:  options.NormalizationConfigPath,
		normalizationReceiptPath: options.NormalizationReceiptPath,
		normalizationDerivedBase: options.NormalizationDerivedBase,
	}
	if strings.TrimSpace(cfg.Recording.Directory) != "" {
		recorder, err := recording.NewRecorder(
			cfg.Recording.Directory,
			cfg.Recording.MaxConcurrent,
			cfg.Limits.MaxRecordings,
			uint32(cfg.Recording.DefaultSnaplen),
			uint64(cfg.Recording.MaxArtifactBytes),
		)
		if err != nil {
			return nil, err
		}
		if err := recorder.SetTTLPolicy(
			uint64(gateway.settingsPolicy.recording.DefaultTTLSeconds),
			uint64(gateway.settingsPolicy.recording.MaxTTLSeconds),
		); err != nil {
			return nil, err
		}
		gateway.recorder = recorder
	}
	if options.SuppressionTable != nil {
		evidenceDir := filepath.Join(cfg.Recording.Directory, "evidence")
		if strings.TrimSpace(cfg.Recording.Directory) == "" {
			evidenceDir = "evidence"
		}
		evidence, err := recording.NewEvidenceRecorder(
			evidenceDir, options.SuppressionTable,
			suppress.Scope{Engine: "recorder", ProbeID: cfg.Suppression.ProbeID, Iface: cfg.Suppression.Iface},
			options.SuppressionTable.StatusSnapshot().CurrentEpoch,
			uint32(cfg.Recording.DefaultSnaplen), uint64(cfg.Recording.MaxArtifactBytes),
		)
		if err != nil {
			return nil, err
		}
		gateway.evidence = evidence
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
	// Recording taps exactly one feed per capture interface; every feed receives
	// the same post-filter stream, so tapping all of them would write 3x copies.
	for _, feedID := range gateway.feedOrder {
		if gateway.resolutions[feedID].Engine != config.EngineRecorder {
			gateway.recordTapFeed = feedID
			break
		}
	}
	return gateway, nil
}

func runStateForMode(mode string) string {
	if mode == config.SourceMock {
		return "partial"
	}
	return "complete"
}

func offeredSourceForMode(mode string) string {
	switch mode {
	case config.SourcePCAP:
		return "pcap_file"
	case config.SourceMock:
		return "mock"
	default:
		return "unavailable"
	}
}

func sourceForMode(mode string, cfg config.Config, mockPPS, mockFrameSize int) (source.Source, error) {
	switch mode {
	case config.SourceDisabled:
		return nil, nil
	case config.SourceMock:
		return source.MockSource{PPS: mockPPS, FrameSize: mockFrameSize}, nil
	case config.SourceAFPacket:
		return source.AFPacketSource{RingMiB: cfg.Limits.RingMiB, RetireTimeout: 10 * time.Millisecond}, nil
	case config.SourcePCAP:
		return source.PCAPSource{PPS: cfg.Capture.ReplayPPS, Path: cfg.Capture.ReplayPath}, nil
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
		g.LogEvent("INFO", "capture", "DISABLED", "capture gateway started with capture disabled", "", nil, nil)
		return nil
	}
	if g.recorder != nil {
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-runContext.Done():
					return
				case <-ticker.C:
					g.recorder.Expire()
				}
			}
		}()
	}
	slog.Info("stream stats sampling",
		"interval_seconds", streamStatsInterval.Seconds(),
		"ring_drops_precision", "PACKET_STATISTICS tp_drops accumulated every interval and once at Stop",
	)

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
		if resolution.Engine == config.EngineRecorder {
			// Temporary recording is P2 scope. The recorder keeps its distinct
			// frozen fanout ID but does not open a socket in P1.
			continue
		}
		if err := item.Start(); err != nil {
			item.Fail(err)
			failures++
			continue
		}
		consumerOptions := g.consumerOptions[feedID]
		consumerOptions.OnFrame = func() { g.metrics.IncIngested(1) }
		mockConsumer, err := consumer.New(item, consumerOptions)
		if err != nil {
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
		g.consumers[feedID] = mockConsumer
		started++
		g.wg.Add(2)
		if provider, ok := stream.(source.StatsStream); ok {
			g.statsMu.Lock()
			g.statsStreams[feedID] = provider
			g.statsLast[feedID] = source.StreamStats{}
			g.statsMu.Unlock()
			g.wg.Add(1)
			go func(feedID string, provider source.StatsStream) {
				defer g.wg.Done()
				g.pollStreamStats(runContext, feedID, provider)
			}(feedID, provider)
		}
		go func(item *feed.Feed, stream source.Stream) {
			defer g.wg.Done()
			g.runStream(runContext, item, stream)
		}(item, stream)
		go func(mockConsumer *consumer.MockConsumer) {
			defer g.wg.Done()
			mockConsumer.Run(runContext)
		}(mockConsumer)
	}

	g.metrics.Update(func(capture *metrics.Capture) {
		if !capture.FeedQueueDrops.IsKnown() {
			capture.FeedQueueDrops = metrics.Known(0)
		}
	})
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
	_, hasStats := stream.(source.StatsStream)
	for {
		frame, err := stream.Next(ctx)
		if err != nil {
			if ctx.Err() != nil {
				item.Stop()
				return
			}
			if errors.Is(err, io.EOF) {
				item.Stop()
				return
			}
			item.Fail(fmt.Errorf("source stream: %w", err))
			return
		}
		iface := interfaceFor(g.cfg, item.ID())
		if !g.frameAllowed(iface, frame.Data) {
			// Data-plane filter: the frame never reaches the feed, but the feed
			// still advances its expected sequence so a filtered frame is not
			// later reported as a capture gap.
			item.NoteFiltered(frame.Sequence)
			g.recordCapture(func(capture *metrics.Capture) {
				capture.FilteredOut.Add(1)
			})
			continue
		}
		// Counted only after the data-plane filter, so a per-feed n_received of
		// zero is the machine-checkable proof that a match-nothing filter
		// forwarded nothing.
		item.RecordReceived()
		if item.ID() == g.recordTapFeed {
			if g.recorder != nil {
				// Tap a single feed: all engine feeds share the same post-filter
				// stream, so tapping each of them would triple every packet.
				g.recorder.WriteFrame(iface, frame.Timestamp, frame.Data)
			}
			// Keep a bounded per-tuple recent frame ring for the production
			// Suricata alert -> evidence capture path.
			g.recordRecentEvidenceFrame(iface, filter.Decode(frame.Data), recording.EvidenceFrame{
				Timestamp: frame.Timestamp, Data: append([]byte(nil), frame.Data...),
			})
		}
		// n_sent comes from source-side offered counters only.  If a source
		// cannot expose offered frames, n_sent stays null/UNKNOWN; it is never
		// synthesized from n_received.
		if !hasStats {
			g.recordCapture(func(capture *metrics.Capture) {
				capture.NReceived.Add(1)
			})
		}
		if err := item.Offer(frame); err != nil {
			if errors.Is(err, feed.ErrQueueFull) {
				// A full queue drops the frame, which is lost data. Count it once
				// through NoteDropped (missing + gap, expectation advances) and
				// never through NoteDelivered: exactly one of the three paths
				// (delivered / filtered / dropped) owns each sequence.
				item.NoteDropped(frame.Sequence)
				g.recordCapture(func(capture *metrics.Capture) {
					capture.FeedQueueDrops.Add(1)
				})
			}
			continue
		}
		// Sequence continuity advances only after the frame was accepted by the
		// feed queue. A frame dropped by a full queue therefore stays visible as a
		// gap instead of being reported as continuous.
		item.NoteDelivered(frame.Sequence)
		if len(g.loadCompiledFilters()) > 0 {
			// Exact corpus accounting: only frames that matched an active filter
			// are counted, so environment traffic can never inflate the number.
			item.NoteMatchedDelivery()
		}
	}
}

const streamStatsInterval = time.Second

func (g *Gateway) pollStreamStats(ctx context.Context, feedID string, provider source.StatsStream) {
	ticker := time.NewTicker(streamStatsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			g.recordStreamStats(feedID, provider.Stats())
			return
		case <-ticker.C:
			g.recordStreamStats(feedID, provider.Stats())
		}
	}
}

func (g *Gateway) refreshStreamStats() {
	g.statsMu.Lock()
	streams := make(map[string]source.StatsStream, len(g.statsStreams))
	for feedID, provider := range g.statsStreams {
		streams[feedID] = provider
	}
	g.statsMu.Unlock()
	for feedID, provider := range streams {
		g.recordStreamStats(feedID, provider.Stats())
	}
}

func (g *Gateway) recordStreamStats(feedID string, stats source.StreamStats) {
	if !stats.Known {
		return
	}
	g.statsMu.Lock()
	last := g.statsLast[feedID]
	reset := false
	if last.Known {
		if stats.OfferedKnown && last.OfferedKnown && stats.Offered < last.Offered {
			reset = true
		}
		if stats.DeliveredKnown && last.DeliveredKnown && stats.Delivered < last.Delivered {
			reset = true
		}
		if stats.Drops < last.Drops {
			reset = true
		}
	}
	if reset {
		if item := g.feeds[feedID]; item != nil {
			item.RecordCounterReset()
		}
		g.mu.Lock()
		g.counterReset = true
		g.mu.Unlock()
		g.statsLast[feedID] = stats
		g.statsMu.Unlock()
		return
	}
	g.statsLast[feedID] = stats
	if stats.SourceTotalKnown {
		g.recordCapture(func(capture *metrics.Capture) {
			if capture.SourceTotalFrames == nil || stats.SourceTotalFrames > *capture.SourceTotalFrames {
				value := stats.SourceTotalFrames
				capture.SourceTotalFrames = &value
			}
		})
	}
	if stats.OfferedSource != "" {
		g.recordCapture(func(capture *metrics.Capture) {
			capture.OfferedSource = stats.OfferedSource
		})
	}
	// n_received is the sum of per-feed copies delivered to the gateway.
	// n_sent is a capture-level offered count, so it is not summed across
	// feed copies; use the largest observed offered count (pcap/mock feeds see
	// the same source population).
	var offeredMaximum uint64
	offeredKnown := false
	for _, item := range g.statsLast {
		if item.OfferedKnown && (!offeredKnown || item.Offered > offeredMaximum) {
			offeredKnown = true
			offeredMaximum = item.Offered
		}
	}
	if !last.Known {
		if stats.DeliveredKnown {
			g.recordCapture(func(capture *metrics.Capture) {
				if !capture.NReceived.IsKnown() {
					capture.NReceived = metrics.Known(0)
				}
				capture.NReceived.Add(stats.Delivered)
			})
		}
		g.recordCapture(func(capture *metrics.Capture) {
			if !capture.RingDrops.IsKnown() {
				capture.RingDrops = metrics.Known(0)
			}
			capture.RingDrops.Add(stats.Drops)
		})
		if item := g.feeds[feedID]; item != nil {
			item.RecordRingDrops(stats.Drops)
		}
	} else {
		if stats.DeliveredKnown && last.DeliveredKnown && stats.Delivered >= last.Delivered {
			if delta := stats.Delivered - last.Delivered; delta > 0 {
				g.recordCapture(func(capture *metrics.Capture) {
					capture.NReceived.Add(delta)
				})
			}
		}
		if stats.Drops >= last.Drops {
			if delta := stats.Drops - last.Drops; delta > 0 {
				g.recordCapture(func(capture *metrics.Capture) {
					capture.RingDrops.Add(delta)
				})
				if item := g.feeds[feedID]; item != nil {
					item.RecordRingDrops(delta)
				}
			}
		}
	}
	g.recordCapture(func(capture *metrics.Capture) {
		if offeredKnown {
			capture.NSent = metrics.Known(offeredMaximum)
		} else {
			capture.NSent = metrics.Unknown()
		}
	})
	g.statsMu.Unlock()
}

func (g *Gateway) SetConsumerOptions(feedID string, options consumer.Options) error {
	g.mu.RLock()
	item := g.consumers[feedID]
	g.mu.RUnlock()
	if item == nil {
		return fmt.Errorf("mock consumer %s is not running", feedID)
	}
	return item.SetOptions(options)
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

func (g *Gateway) Reload(ctx context.Context, next config.Config) error {
	// r3 §4.4: ruleset/config reload success or failure always fails open the
	// suppression table (clear entries/applied + ruleset_reload_fail_open).
	if g.suppressionTable != nil {
		g.suppressionTable.ApplyRulesetReload()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return fmt.Errorf("invalid reload config: %w", err)
	}
	g.mu.Lock()
	current := g.cfg
	g.mu.Unlock()
	if next.Revision <= current.Revision {
		return fmt.Errorf("reload revision %d must be greater than current %d", next.Revision, current.Revision)
	}
	comparable := next
	comparable.Revision = current.Revision
	comparable.Limits.MaxFilters = current.Limits.MaxFilters
	comparable.Limits.MaxRecordings = current.Limits.MaxRecordings
	if !reflect.DeepEqual(current, comparable) {
		return errors.New("reload cannot change capture, feeds, fanout, deployment, management, or recording settings; restart required")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	hash := config.HashConfig(next)
	g.cfg = next
	g.applied.ConfigRevision = next.Revision
	g.applied.DesiredRevision = next.Revision
	g.applied.AppliedRevision = next.Revision
	g.applied.DesiredHash = hash
	g.applied.AppliedHash = hash
	g.applied.RevisionState = "APPLIED"
	g.applied.AppliedAt = time.Now().UTC()
	return config.WriteApplied(g.stateDir, g.applied)
}

func (g *Gateway) DesiredConfig() config.DesiredConfig {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return config.DesiredConfig{
		SchemaVersion:   config.SchemaVersion,
		DesiredRevision: g.applied.DesiredRevision,
		AppliedRevision: g.applied.AppliedRevision,
		DesiredHash:     g.applied.DesiredHash,
		AppliedHash:     g.applied.AppliedHash,
		RevisionState:   g.applied.RevisionState,
		UpdatedAt:       g.applied.AppliedAt,
		Config:          g.cfg,
	}
}

func (g *Gateway) Stop() {
	g.mu.Lock()
	cancel := g.cancel
	g.state = StateStopping
	g.mu.Unlock()
	g.LogEvent("INFO", "capture", "STOPPING", "capture gateway stopping", "", nil, nil)
	if cancel != nil {
		cancel()
	}
	g.wg.Wait()
	g.refreshStreamStats()
	for _, item := range g.feeds {
		item.Stop()
	}
	if g.recorder != nil {
		for _, item := range g.recorder.List() {
			if item.State != recording.StateActive && item.State != recording.StateArming {
				continue
			}
			recordingID := item.ID
			if _, err := g.recorder.Stop(item.ID); err != nil {
				g.LogEvent("ERROR", "recording", "RECORDING_STOP_FAILED", err.Error(), "", nil, &recordingID)
				continue
			}
			g.LogEvent("INFO", "recording", "RECORDING_STOPPED", "recording finalized during shutdown", "", nil, &recordingID)
		}
	}
	if g.registry != nil {
		for feedID := range g.feeds {
			g.registry.Release(feedID)
		}
	}
	g.setState(StateStopped, nil)
	g.LogEvent("INFO", "capture", "STOPPED", "capture gateway stopped", "", nil, nil)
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
			OfferedSource:    g.offeredSource,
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
	if g.recorder != nil {
		for _, item := range g.recorder.List() {
			status.Recordings = append(status.Recordings, recordingStatusFrom(item))
		}
	}
	return status
}

func recordingStatusFrom(item recording.Snapshot) RecordingStatus {
	updated := item.UpdatedAt
	status := RecordingStatus{
		ID:        item.ID,
		State:     string(item.State),
		Revision:  item.Revision,
		UpdatedAt: &updated,
		Error:     item.Error,
	}
	if item.Manifest != nil {
		manifest := *item.Manifest
		status.Manifest = &manifest
	}
	if item.Path != "" {
		artifact := &LocalArtifactStatus{
			Available:   item.Manifest != nil && item.Manifest.Complete,
			RemoteState: "NOT_CONFIGURED",
		}
		if item.Manifest != nil {
			size := item.Manifest.Bytes
			artifact.SizeBytes = &size
			if checksum := item.Manifest.Checksum.Value; checksum != "" {
				artifact.SHA256 = &checksum
			}
		}
		status.Artifact = artifact
	}
	return status
}

func (g *Gateway) Capabilities() Capabilities {
	return Capabilities{
		SchemaVersion: SchemaVersion,
		Sources: []SourceCapability{
			{Name: config.SourceDisabled, Kind: "control_plane", Available: true},
			{Name: config.SourceMock, Kind: "synthetic", Available: true, PacketFormat: "64-byte deterministic frames"},
			{Name: config.SourceAFPacket, Kind: "live", Available: true, PacketFormat: "PACKET_FANOUT/TPACKET_V3"},
			{Name: config.SourcePCAP, Kind: "replay", Available: true, PacketFormat: "PCAP (Ethernet link type)"},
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
			RawPackets:         false,
			BusinessEvents:     false,
		},
	}
}

func sourceObservationScope(stat source.StreamStats, start, end time.Time, interval time.Duration) reconciliation.Scope {
	if !stat.ObservationKnown {
		return reconciliation.Scope{Interface: "unknown", FilterHash: "unknown", Direction: "unknown", WindowStart: start, WindowEnd: end, SamplingInterval: interval}
	}
	iface := stat.Interface
	if iface == "" {
		iface = "unknown"
	}
	filterHash := stat.FilterHash
	if filterHash == "" {
		filterHash = "unknown"
	}
	direction := stat.Direction
	if direction == "" {
		direction = "unknown"
	}
	return reconciliation.Scope{Interface: iface, FilterHash: filterHash, Direction: direction, WindowStart: start, WindowEnd: end, SamplingInterval: interval}
}

func (g *Gateway) appliedFilterHash() string {
	g.filtersMu.RLock()
	defer g.filtersMu.RUnlock()
	if len(g.filters) == 0 {
		return "none"
	}
	var chosen FilterStatus
	for _, status := range g.filters {
		if status.Revision >= chosen.Revision {
			chosen = status
		}
	}
	if chosen.Hash == "" {
		return "unknown"
	}
	return chosen.Hash
}

func gatewayObservationScope(applied config.AppliedConfig, feedID, sourceMode, filterHash string, start, end time.Time, interval time.Duration) reconciliation.Scope {
	iface := ""
	for _, feed := range applied.Feeds {
		if feed.FeedID == feedID {
			iface = feed.Interface
			break
		}
	}
	if iface == "" {
		switch sourceMode {
		case config.SourcePCAP:
			iface = "pcap"
		case config.SourceMock:
			iface = "mock"
		default:
			iface = "unknown"
		}
	}
	return reconciliation.Scope{Interface: iface, FilterHash: filterHash, Direction: "forward", WindowStart: start, WindowEnd: end, SamplingInterval: interval}
}

func intervalFromMS(intervalMS *uint64) time.Duration {
	if intervalMS == nil {
		return 0
	}
	return time.Duration(*intervalMS) * time.Millisecond
}

func samplingFields(stat source.StreamStats, snapshot feed.Snapshot, offered uint64, elapsed time.Duration) (*time.Time, *time.Time, *uint64, *float64) {
	if stat.SampledAt.IsZero() || snapshot.LastIngestedAt == nil || elapsed <= 0 {
		return nil, nil, nil, nil
	}
	sent := stat.SampledAt
	ingested := *snapshot.LastIngestedAt
	delta := sent.Sub(ingested)
	if delta < 0 {
		delta = -delta
	}
	interval := uint64(delta / time.Millisecond)
	rate := float64(offered) / elapsed.Seconds()
	return &sent, &ingested, &interval, &rate
}

func scopeView(scope reconciliation.Scope) metrics.ScopeView {
	start := scope.WindowStart
	end := scope.WindowEnd
	intervalMS := uint64(scope.SamplingInterval / time.Millisecond)
	return metrics.ScopeView{
		Interface:        scope.Interface,
		FilterHash:       scope.FilterHash,
		Direction:        scope.Direction,
		WindowStart:      &start,
		WindowEnd:        &end,
		SamplingInterval: &intervalMS,
	}
}

func differingScopeFields(source, gateway reconciliation.Scope) []string {
	fields := make([]string, 0, 6)
	if source.Interface != gateway.Interface {
		fields = append(fields, "interface")
	}
	if source.FilterHash != gateway.FilterHash {
		fields = append(fields, "filter_hash")
	}
	if source.Direction != gateway.Direction {
		fields = append(fields, "direction")
	}
	if !source.WindowStart.Equal(gateway.WindowStart) {
		fields = append(fields, "window_start")
	}
	if !source.WindowEnd.Equal(gateway.WindowEnd) {
		fields = append(fields, "window_end")
	}
	if source.SamplingInterval != gateway.SamplingInterval {
		fields = append(fields, "sampling_interval")
	}
	return fields
}

func reconcileFeed(offered uint64, runState string, snapshot feed.Snapshot, sentAt, ingestedAt *time.Time, intervalMS *uint64, tickRate *float64, sourceScope, gatewayScope reconciliation.Scope) metrics.FeedReconciliation {
	sourceView := scopeView(sourceScope)
	gatewayView := scopeView(gatewayScope)
	differing := differingScopeFields(sourceScope, gatewayScope)
	result := metrics.FeedReconciliation{
		State:             "unknown",
		CounterReset:      snapshot.CounterResets > 0,
		SentSampledAt:     sentAt,
		IngestedSampledAt: ingestedAt,
		SampleIntervalMS:  intervalMS,
		TickSendRateFPS:   tickRate,
		Interface:         sourceScope.Interface,
		FilterHash:        sourceScope.FilterHash,
		Direction:         sourceScope.Direction,
		Scope: &metrics.ScopeComparison{
			Source:          sourceView,
			Gateway:         gatewayView,
			Diverged:        len(differing) > 0,
			DifferingFields: differing,
		},
	}
	if sentAt == nil || ingestedAt == nil || intervalMS == nil || tickRate == nil {
		return result
	}
	windowStart := sourceScope.WindowStart
	windowEnd := sourceScope.WindowEnd
	result.WindowStart = &windowStart
	result.WindowEnd = &windowEnd
	result.SamplingInterval = intervalMS
	if snapshot.CounterResets > 0 || snapshot.RestartCount > 0 || runState != "complete" {
		return result
	}
	delivered := snapshot.NIngested + snapshot.RingDrops + snapshot.Drops
	compared, err := reconciliation.Compare(&offered, &delivered, nil, tickRate, sourceScope, gatewayScope)
	if err != nil {
		result.ScopeError = "invalid_scope"
		return result
	}
	switch compared.Status {
	case reconciliation.StatusReconciled:
		result.State = "ok"
	case reconciliation.StatusMismatch:
		result.State = "mismatch"
	default:
		result.State = "unknown"
	}
	if compared.Delta != nil {
		value := int64(*compared.Delta)
		result.Unexplained = &value
	} else if compared.Surplus != nil {
		value := -int64(*compared.Surplus)
		result.Unexplained = &value
	}
	return result
}

func captureInteger(counter metrics.Counter) uint64 {
	if !counter.IsKnown() {
		return 0
	}
	return counter.Value()
}

func (g *Gateway) Metrics() MetricsView {
	g.refreshStreamStats()
	capture := g.metrics.Capture()
	g.mu.RLock()
	desiredRevision := g.cfg.Revision
	appliedRevision := g.applied.ConfigRevision
	runState := g.runState
	runMarker := g.runMarker
	windowStartedAt := g.startedAt

	var missing, duplicate, filteredSkip uint64
	haveFeeds := false
	for _, item := range g.feeds {
		if item == nil {
			continue
		}
		haveFeeds = true
		snapshot := item.Snapshot()
		missing += snapshot.MissingSeq
		duplicate += snapshot.DupSeq
		filteredSkip += snapshot.FilteredSkip
	}
	g.mu.RUnlock()
	if haveFeeds {
		capture.MissingSeq = metrics.Known(missing)
		capture.DupSeq = metrics.Known(duplicate)
		capture.FilteredSkip = metrics.Known(filteredSkip)
		// missing_frames is derived, never an independent counter: sequence holes
		// plus the frames dropped by feed queues and kernel rings.
		capture.MissingFrames = metrics.Known(missing + captureInteger(capture.FeedQueueDrops) + captureInteger(capture.RingDrops))
	}

	g.filtersMu.RLock()
	var revision *int64
	if g.filterRevision > 0 {
		value := g.filterRevision
		revision = &value
	}
	g.filtersMu.RUnlock()

	g.mu.RLock()
	continuity := "UNKNOWN"
	switch g.sourceMode {
	case config.SourceMock, config.SourcePCAP, config.SourceAFPacket:
		continuity = "CONTINUOUS"
		if capture.RingDrops.IsKnown() && capture.RingDrops.Value() > 0 {
			continuity = "GAPS_DETECTED"
		}
		// Frames dropped because a feed queue was full are lost data: a capture
		// with such drops must never be described as continuous.
		if capture.FeedQueueDrops.IsKnown() && capture.FeedQueueDrops.Value() > 0 {
			continuity = "GAPS_DETECTED"
		}
		for _, item := range g.feeds {
			snapshot := item.Snapshot()
			if snapshot.GapCount > 0 || snapshot.Drops > 0 {
				continuity = "GAPS_DETECTED"
				break
			}
		}
	}
	feeds := make([]FeedMetrics, 0, len(g.feedOrder))
	windowEnd := time.Now().UTC()
	statsCopy := make(map[string]source.StreamStats)
	g.statsMu.Lock()
	for feedID, item := range g.statsLast {
		statsCopy[feedID] = item
	}
	g.statsMu.Unlock()
	var captureReconciliation *metrics.CaptureReconciliation
	var offeredForFeeds *uint64
	if capture.NSent.IsKnown() {
		offered := capture.NSent.Value()
		offeredForFeeds = &offered
		var unexplained int64
		state := "ok"
		captureFeedCount := 0
		for _, feedID := range g.feedOrder {
			snapshot := g.feeds[feedID].Snapshot()
			if snapshot.FeedID == config.EngineRecorder {
				continue
			}
			captureFeedCount++
			stat := statsCopy[feedID]
			sentAt, ingestedAt, intervalMS, tickRate := samplingFields(stat, snapshot, offered, time.Since(g.startedAt))
			sourceScope := sourceObservationScope(stat, g.startedAt, windowEnd, intervalFromMS(intervalMS))
			gatewayScope := gatewayObservationScope(g.applied, feedID, g.sourceMode, g.appliedFilterHash(), g.startedAt, windowEnd, intervalFromMS(intervalMS))
			rec := reconcileFeed(offered, runState, snapshot, sentAt, ingestedAt, intervalMS, tickRate, sourceScope, gatewayScope)
			switch rec.State {
			case "mismatch":
				state = "mismatch"
			case "unknown":
				if state == "ok" {
					state = "unknown"
				}
			}
			if rec.Unexplained != nil {
				unexplained += *rec.Unexplained
			}
		}
		if captureFeedCount == 0 {
			state = "unknown"
		}
		switch state {
		case "mismatch":
			value := unexplained
			captureReconciliation = &metrics.CaptureReconciliation{State: "mismatch", Unexplained: &value, RunState: runState, CounterReset: g.counterReset}
		case "unknown":
			captureReconciliation = &metrics.CaptureReconciliation{State: "unknown", RunState: runState, CounterReset: g.counterReset}
		default:
			value := int64(0)
			captureReconciliation = &metrics.CaptureReconciliation{State: "ok", Unexplained: &value, RunState: runState, CounterReset: g.counterReset}
		}
	}
	for _, feedID := range g.feedOrder {
		snapshot := g.feeds[feedID].Snapshot()
		var feedRec *metrics.FeedReconciliation
		if snapshot.FeedID != config.EngineRecorder {
			if offeredForFeeds == nil {
				feedRec = &metrics.FeedReconciliation{State: "unknown", CounterReset: snapshot.CounterResets > 0}
			} else {
				stat := statsCopy[feedID]
				sentAt, ingestedAt, intervalMS, tickRate := samplingFields(stat, snapshot, *offeredForFeeds, time.Since(g.startedAt))
				sourceScope := sourceObservationScope(stat, g.startedAt, windowEnd, intervalFromMS(intervalMS))
				gatewayScope := gatewayObservationScope(g.applied, feedID, g.sourceMode, g.appliedFilterHash(), g.startedAt, windowEnd, intervalFromMS(intervalMS))
				rec := reconcileFeed(*offeredForFeeds, runState, snapshot, sentAt, ingestedAt, intervalMS, tickRate, sourceScope, gatewayScope)
				feedRec = &rec
			}
		}
		role := "capture"
		if feedID == config.EngineRecorder {
			role = "recorder"
		}
		feeds = append(feeds, FeedMetrics{
			FeedID:         feedID,
			Role:           role,
			State:          string(snapshot.State),
			QueueDepth:     snapshot.QueueDepth,
			QueueCapacity:  snapshot.QueueCapacity,
			FeedQueueDrops: snapshot.Drops,
			NReceived:      snapshot.NReceived,
			NIngested:      snapshot.NIngested,
			RingDrops:      snapshot.RingDrops,
			CounterResets:  snapshot.CounterResets,
			CounterEpoch:   snapshot.Epoch,
			LastPacketAt:   cloneTime(snapshot.LastPacketAt),
			RestartCount:   snapshot.RestartCount,
			GapCount:       snapshot.GapCount,
			Reconciliation: feedRec,
			MissingSeq:     snapshot.MissingSeq,
			MissingFrames:  snapshot.MissingFrames,
		})
	}
	if captureReconciliation != nil {
		capture.Reconciliation = captureReconciliation
	}
	g.mu.RUnlock()

	capture.RunMarker = runMarker
	capture.CounterEpoch = 1
	capture.WindowStartedAt = windowStartedAt
	g.mu.Lock()
	g.snapshotSeq++
	snapshotSeq := g.snapshotSeq
	g.mu.Unlock()

	now := time.Now().UTC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	memoryCurrent := float64(memory.Alloc)
	resources := []metrics.ResourceSample{{
		Kind:      "memory_bytes",
		Component: "gateway",
		Current:   &memoryCurrent,
		Limit:     nil,
		Ratio:     nil,
		State:     "UNKNOWN",
		SampledAt: &now,
		Source:    "go-runtime.MemStats.Alloc",
	}}

	return MetricsView{
		Snapshot: metrics.Snapshot{
			SchemaVersion:   SchemaVersion,
			GeneratedAt:     now.Format(time.RFC3339Nano),
			HostMonotonicNS: time.Since(g.startedAt).Nanoseconds(),
			SnapshotSeq:     snapshotSeq,
			SampleKind:      "snapshot",
			Capture:         capture,
			ComponentDrops: metrics.ComponentDrops{
				Ring:     capture.RingDrops,
				Feed:     capture.FeedQueueDrops,
				Recorder: capture.RecorderDrops,
				Filter:   metrics.Unknown(),
			},
			RuleRevision:          revision,
			ConfigRevision:        appliedRevision,
			DesiredConfigRevision: desiredRevision,
			AppliedConfigRevision: appliedRevision,
			CaptureContinuity:     continuity,
			Resources:             resources,
			Clock: metrics.ClockStatus{
				State:     "UNKNOWN",
				SampledAt: now,
			},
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
	now := time.Now().UTC()
	status := FilterStatus{
		ID:              id,
		Revision:        g.filterRevision,
		DesiredRevision: g.filterRevision,
		Version:         compiled.Version,
		Hash:            compiled.Hash,
		DesiredHash:     compiled.Hash,
		Interface:       compiled.Interface,
		Rules:           compiled.Rules,
		UpdatedAt:       now,
	}
	g.filters[id] = status
	g.filterSpecs[id] = spec
	compiledItems := make([]compiledFilter, 0, len(g.compiledByID)+1)
	if g.compiledByID == nil {
		g.compiledByID = make(map[string]*filter.Compiled, len(g.filters))
	}
	g.compiledByID[id] = compiled
	for filterID, item := range g.compiledByID {
		compiledItems = append(compiledItems, compiledFilter{id: filterID, compiled: item})
	}
	sort.Slice(compiledItems, func(i, j int) bool { return compiledItems[i].id < compiledItems[j].id })
	// This implementation applies filters synchronously: the swap below is the
	// moment the capture path starts using the new rules, so APPLIED is honest
	// and desired_* equals applied_* by construction.
	g.storeCompiledFilters(compiledItems, g.filterRevision, compiled.Hash, now)
	appliedHash := compiled.Hash
	appliedAt := now
	status.AppliedRevision = g.filterRevision
	status.AppliedHash = appliedHash
	status.ApplyState = "APPLIED"
	status.AppliedAt = &appliedAt
	g.filters[id] = status

	appliedFilters := make([]config.AppliedFilter, 0, len(g.filters))
	for _, item := range g.filters {
		appliedFilters = append(appliedFilters, config.AppliedFilter{
			ID:        item.ID,
			Revision:  item.Revision,
			Version:   item.Version,
			Hash:      item.Hash,
			Interface: item.Interface,
			Rules:     item.Rules,
			UpdatedAt: item.UpdatedAt,
		})
	}
	sort.Slice(appliedFilters, func(i, j int) bool { return appliedFilters[i].ID < appliedFilters[j].ID })
	g.mu.Lock()
	g.applied.Filters = appliedFilters
	applied := g.applied
	stateDir := g.stateDir
	g.mu.Unlock()
	if err := config.WriteApplied(stateDir, applied); err != nil {
		slog.Error("persist applied filters", "error", err)
	}
	g.LogEvent("INFO", "filter", "FILTER_APPLIED", fmt.Sprintf("filter %s applied (revision %d, rules %d) to the capture path", id, status.Revision, status.Rules), "", nil, nil)
	return status, nil
}

// GetFilterDetail returns the applied filter plus the structured spec it was
// created from. The spec is kept out of FilterStatus so PUT and GET keep their
// own contract shapes.
func (g *Gateway) GetFilterDetail(id string) (FilterStatus, filter.Spec, bool) {
	status, exists := g.GetFilter(id)
	if !exists {
		return FilterStatus{}, filter.Spec{}, false
	}
	g.filtersMu.RLock()
	spec, haveSpec := g.filterSpecs[id]
	g.filtersMu.RUnlock()
	if !haveSpec {
		return FilterStatus{}, filter.Spec{}, false
	}
	return status, spec, true
}

// GetFilter returns one applied filter by ID.
func (g *Gateway) GetFilter(id string) (FilterStatus, bool) {
	g.filtersMu.RLock()
	item, exists := g.filters[id]
	g.filtersMu.RUnlock()
	if !exists {
		return FilterStatus{}, false
	}
	// applied_* is read from the matcher set the capture path is using right
	// now; if the id is not in that set the filter is still only desired.
	revision, hash, appliedAt := g.appliedFilterState()
	g.compiledMu.RLock()
	compiled, inDataPath := g.compiledByID[id]
	g.compiledMu.RUnlock()
	if inDataPath && compiled != nil {
		item.AppliedRevision = revision
		item.AppliedHash = compiled.Hash
		item.ApplyState = "APPLIED"
		if !appliedAt.IsZero() {
			at := appliedAt
			item.AppliedAt = &at
		}
		return item, true
	}
	item.ApplyState = "PENDING"
	item.AppliedHash = hash
	return item, true
}

// OfferEvidence routes one alert-triggered evidence offer through the shared
// suppression table before any pcap is written. Alerts always remain forwarded;
// suppressed offers return pcap_suppressed + suppression_id and create no pcap.
func (g *Gateway) OfferEvidence(offer suppress.Offer, frames []recording.EvidenceFrame) (recording.EvidenceResult, error) {
	if g.evidence == nil {
		return recording.EvidenceResult{}, errors.New("suppression evidence path is not enabled")
	}
	return g.evidence.OfferEvidence(offer, frames)
}

// EvidenceMetrics exposes evidence/alert conservation counts for status.
func (g *Gateway) EvidenceMetrics() map[string]any {
	if g.evidence == nil {
		return map[string]any{"enabled": false}
	}
	return g.evidence.Metrics()
}

// ListRecordings returns every recording task, including finished ones.
func (g *Gateway) ListRecordings() []RecordingStatus {
	if g.recorder == nil {
		return []RecordingStatus{}
	}
	items := g.recorder.List()
	statuses := make([]RecordingStatus, 0, len(items))
	for _, item := range items {
		statuses = append(statuses, recordingStatusFrom(item))
	}
	return statuses
}

// StartRecording opens a triggered temporary recording. The recording is a
// data-plane tap after the configured filters, so it writes exactly the frames
// the feeds receive.
func (g *Gateway) StartRecording(_ context.Context, id string, spec *filter.Spec, limits recording.Limits) (RecordingStatus, error) {
	if g.recorder == nil {
		return RecordingStatus{}, errors.New("recording is not configured")
	}
	if strings.TrimSpace(id) == "" {
		return RecordingStatus{}, errors.New("recording id is required")
	}
	var compiled *filter.Compiled
	if spec != nil {
		if len(spec.Rules) == 0 {
			return RecordingStatus{}, errors.New("recording filter must contain at least one rule")
		}
		var err error
		compiled, err = filter.Compile(*spec)
		if err != nil {
			return RecordingStatus{}, err
		}
	}
	snapshot, err := g.recorder.Start(id, limits, compiled)
	if err != nil {
		return RecordingStatus{}, err
	}
	g.LogEvent("INFO", "recording", "RECORDING_STARTED", fmt.Sprintf("recording %s started on %s", id, snapshot.Path), "", nil, &id)
	return recordingStatusFrom(snapshot), nil
}

// StopRecording finalizes one recording and returns its manifest.
func (g *Gateway) StopRecording(id string) (RecordingStatus, error) {
	if g.recorder == nil {
		return RecordingStatus{}, recording.ErrRecordingNotFound
	}
	snapshot, err := g.recorder.Stop(id)
	if err != nil {
		if errors.Is(err, recording.ErrRecordingNotFound) {
			return RecordingStatus{}, err
		}
		g.LogEvent("ERROR", "recording", "RECORDING_STOP_FAILED", err.Error(), "", nil, &id)
		return recordingStatusFrom(snapshot), err
	}
	g.LogEvent("INFO", "recording", "RECORDING_STOPPED", fmt.Sprintf("recording %s finalized", id), "", nil, &id)
	return recordingStatusFrom(snapshot), nil
}

// RecordingArtifact returns the on-disk pcapng for a recording together with
// its manifest checksum, so the download endpoint never recomputes the hash.
func (g *Gateway) RecordingArtifact(id string) (string, string, bool) {
	if g.recorder == nil {
		return "", "", false
	}
	snapshot, exists := g.recorder.Get(id)
	if !exists || snapshot.Manifest == nil || snapshot.Path == "" {
		return "", "", false
	}
	return snapshot.Path, snapshot.Manifest.Checksum.Value, true
}

// Logs pages the bounded diagnostic ring.
func (g *Gateway) Logs(sinceSeq uint64, severity, component string, limit int) ([]logring.Entry, *uint64) {
	if g.logs == nil {
		return []logring.Entry{}, nil
	}
	return g.logs.Query(sinceSeq, severity, component, limit)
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
