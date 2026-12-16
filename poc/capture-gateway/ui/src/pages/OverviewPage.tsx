import type { ReactNode } from 'react';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { ResourceTable, isResourceSampleStale } from '../components/ResourceTable';
import { StateBadge } from '../components/StateBadge';
import { RecordingStateBadge } from '../components/RecordingStateBadge';
import { UnknownValue } from '../components/UnknownValue';
import {
  useAppliedConfig,
  useCaptureStatus,
  useClock,
  useDesiredConfig,
  useFeeds,
  useMetrics,
  useOverview,
  useRecordings,
} from '../api/queries';
import type {
  FeedStatus,
  RecordingStatus,
  ResourceSample,
} from '../api/types';
import { UNKNOWN_LABEL, formatOperationError, formatTimestamp } from '../format';
import { isEffectiveProfileLower, isLegacyProfile } from '../profile';
import { isActiveRecordingState } from '../recording';


const ACTIVE_RECORDING_COLUMNS: DataTableColumn<RecordingStatus>[] = [
  { key: 'id', title: '录制 ID', dataIndex: 'id', width: 220 },
  {
    key: 'state',
    title: '状态',
    width: 130,
    render: (_value, recording) => <RecordingStateBadge state={recording.state} />,
  },
  { key: 'revision', title: 'Revision', dataIndex: 'revision', width: 100 },
  {
    key: 'updated_at',
    title: '更新时间',
    width: 200,
    render: (_value, recording) => formatTimestamp(recording.updated_at),
  },
];

interface SourceErrorRow {
  readonly key: string;
  readonly source: string;
  readonly code: string;
  readonly message: string;
  readonly retryable: boolean | null;
  readonly occurred_at: string | null;
}

const SOURCE_ERROR_COLUMNS: DataTableColumn<SourceErrorRow>[] = [
  { key: 'source', title: '数据源', dataIndex: 'source', width: 220 },
  { key: 'code', title: '错误码', dataIndex: 'code', width: 200 },
  { key: 'message', title: '消息', dataIndex: 'message', width: 360 },
  {
    key: 'retryable',
    title: '可重试',
    width: 100,
    render: (_value, row) =>
      row.retryable === null ? UNKNOWN_LABEL : row.retryable ? '是' : '否',
  },
  {
    key: 'occurred_at',
    title: '发生时间',
    width: 200,
    render: (_value, row) => formatTimestamp(row.occurred_at),
  },
];

function latestSampledAt(samples: ReadonlyArray<ResourceSample>): string | null {
  let latestMs = Number.NEGATIVE_INFINITY;
  let latest: string | null = null;
  for (const sample of samples) {
    if (typeof sample.sampled_at !== 'string') {
      continue;
    }
    const parsed = Date.parse(sample.sampled_at);
    if (!Number.isNaN(parsed) && parsed > latestMs) {
      latestMs = parsed;
      latest = sample.sampled_at;
    }
  }
  return latest;
}

function textOrUnknown(value: string | null | undefined): string {
  return value === null || value === undefined || value === '' ? UNKNOWN_LABEL : value;
}

function shortCommit(commit: string | null | undefined): string {
  return commit === null || commit === undefined || commit === ''
    ? UNKNOWN_LABEL
    : commit.slice(0, 7);
}

function CaptureSourceValue({ source }: { readonly source: string | null | undefined }) {
  if (source === 'disabled') {
    return (
      <>
        <span className="state-badge state-badge--critical">已禁用</span>
        <span className="text-muted">（disabled）</span>
      </>
    );
  }
  if (source === 'mock') {
    return (
      <>
        <span className="state-badge state-badge--normal">模拟源</span>
        <span className="text-muted">（mock）</span>
      </>
    );
  }
  return <>{textOrUnknown(source)}</>;
}

function ProfileValue({ profile }: { readonly profile: string | null | undefined }) {
  return (
    <>
      {textOrUnknown(profile)}
      {isLegacyProfile(profile) ? (
        <span className="text-critical"> 非当前支持（legacy 8p）</span>
      ) : null}
    </>
  );
}

function profileComparison(
  requested: string | null | undefined,
  effective: string | null | undefined,
): ReactNode {
  if (
    requested === null ||
    requested === undefined ||
    effective === null ||
    effective === undefined
  ) {
    return UNKNOWN_LABEL;
  }
  if (requested === effective) {
    return '一致';
  }
  return (
    <>
      <span className="text-critical">不一致</span>
      {isEffectiveProfileLower(requested, effective)
        ? `：effective ${effective} 低于 requested ${requested}`
        : `：requested ${requested} / effective ${effective}`}
    </>
  );
}

function DropCount({
  label,
  value,
}: {
  readonly label: string;
  readonly value: number | null | undefined;
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        <UnknownValue value={value} />
        {value === null || value === undefined || value === 0 ? null : (
          <span className="text-critical"> 非零丢包</span>
        )}
      </dd>
    </div>
  );
}

function feedCount(
  items: ReadonlyArray<FeedStatus> | undefined,
  state: string,
): number | undefined {
  if (items === undefined) {
    return undefined;
  }
  return items.filter((item) => item.state === state).length;
}

function updatedAtValue(recording: RecordingStatus): number {
  if (recording.updated_at === null || recording.updated_at === undefined) {
    return Number.NEGATIVE_INFINITY;
  }
  const parsed = Date.parse(recording.updated_at);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

export function OverviewPage() {
  const captureSnapshot = useCaptureStatus();
  const metrics = useMetrics();
  const clock = useClock();
  const feeds = useFeeds();
  const recordings = useRecordings();
  const applied = useAppliedConfig();
  const desired = useDesiredConfig();
  const overview = useOverview();

  const service = captureSnapshot.data?.service;
  const capture = captureSnapshot.data?.capture;
  const clockStatus = clock.data?.clock;
  const metricsCapture = metrics.data?.capture;

  const desiredRevision =
    desired.data?.desired_revision ?? metrics.data?.desired_config_revision;
  const appliedRevision =
    applied.data?.applied_revision ?? metrics.data?.applied_config_revision;
  const revisionsDiffer =
    desiredRevision !== undefined &&
    appliedRevision !== undefined &&
    desiredRevision !== appliedRevision;

  const feedItems = Array.isArray(feeds.data?.items) ? feeds.data.items : undefined;
  const activeRecordings = Array.isArray(recordings.data?.items)
    ? recordings.data.items.filter((item) => isActiveRecordingState(item.state))
    : undefined;
  const sortedActiveRecordings = [...(activeRecordings ?? [])].sort(
    (left, right) => updatedAtValue(right) - updatedAtValue(left),
  );
  const mostRecentRecording = sortedActiveRecordings[0];

  const overviewSourceErrors = Array.isArray(overview.data?.source_errors)
    ? overview.data.source_errors
    : [];
  const overviewQueryError =
    overview.error === null
      ? []
      : [
          {
            source: '/v1/ui/overview',
            code: overview.error.code,
            message: overview.error.message,
          },
        ];
  const derivedSourceErrorRows: SourceErrorRow[] = [
    ...overviewSourceErrors.map((error, index) => ({
      key: `overview:${index}:${error.code}`,
      source: '/v1/ui/overview',
      code: error.code,
      message: error.message,
      retryable: typeof error.retryable === 'boolean' ? error.retryable : null,
      occurred_at:
        typeof error.occurred_at === 'string' ? error.occurred_at : null,
    })),
    ...[
      ...overviewQueryError,
      ...(
        [
          { source: '/v1/capture', error: captureSnapshot.error },
          { source: '/v1/metrics', error: metrics.error },
          { source: '/v1/metrics (clock)', error: clock.error },
          { source: '/v1/feeds', error: feeds.error },
          { source: '/v1/recordings', error: recordings.error },
          { source: '/v1/config/applied', error: applied.error },
          { source: '/v1/config/desired', error: desired.error },
        ] as const
      ).flatMap(({ source, error }): Array<{
        source: string;
        code: string;
        message: string;
      }> =>
        error === null
          ? []
          : [{ source, code: error.code, message: error.message }],
      ),
    ].map((error, index) => ({
      key: `query:${index}:${error.source}:${error.code}`,
      source: error.source,
      code: error.code,
      message: error.message,
      retryable: null,
      occurred_at: null,
    })),
  ];

  const overviewResources = Array.isArray(overview.data?.resources)
    ? overview.data.resources
    : [];
  const metricsResources = Array.isArray(metrics.data?.resources)
    ? metrics.data.resources
    : [];
  const resources = overviewResources.length > 0 ? overviewResources : metricsResources;
  const resourceReferenceTime =
    overview.data?.generated_at ?? metrics.data?.generated_at;
  const staleResources = resources.filter((sample) =>
    isResourceSampleStale(sample, resourceReferenceTime),
  );
  const staleLastSampleAt = latestSampledAt(staleResources);

  const anySourceLoading =
    overview.isLoading ||
    captureSnapshot.isLoading ||
    metrics.isLoading ||
    clock.isLoading ||
    feeds.isLoading ||
    recordings.isLoading ||
    applied.isLoading ||
    desired.isLoading;

  return (
    <PageLayout
      title="总览"
    >
      {staleResources.length === 0 ? null : (
        <div
          className="attention-banner text-critical"
          role="alert"
          data-testid="overview-stale-banner"
        >
          STALE：资源采样过期（{staleResources.length} 项），最后成功采样时间{' '}
          {formatTimestamp(staleLastSampleAt)}
        </div>
      )}
      <PageSection title="服务状态">
        <QueryStatus query={captureSnapshot} />
        <dl className="detail-grid">
          <div>
            <dt>状态</dt>
            <dd>
              <StateBadge state={service?.state} />
            </dd>
          </div>
          <div>
            <dt>就绪</dt>
            <dd>
              {service === undefined ? (
                UNKNOWN_LABEL
              ) : service.ready ? (
                '已就绪'
              ) : (
                <span className="text-critical">
                  未就绪：
                  {capture?.last_error === undefined || capture.last_error === ''
                    ? 'API 未提供原因'
                    : capture.last_error}
                </span>
              )}
            </dd>
          </div>
          <div>
            <dt>版本</dt>
            <dd>{textOrUnknown(service?.version)}</dd>
          </div>
          <div>
            <dt>Commit</dt>
            <dd>{shortCommit(service?.commit)}</dd>
          </div>
          <div>
            <dt>Commit（完整）</dt>
            <dd className="text-muted">{textOrUnknown(service?.commit)}</dd>
          </div>
          <div>
            <dt>快照时间</dt>
            <dd>{formatTimestamp(captureSnapshot.data?.generated_at)}</dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="采集源">
        <dl className="detail-grid">
          <div>
            <dt>采集状态</dt>
            <dd>
              <StateBadge state={capture?.state} />
            </dd>
          </div>
          <div>
            <dt>源</dt>
            <dd>
              <CaptureSourceValue source={capture?.source} />
            </dd>
          </div>
          <div>
            <dt>接口</dt>
            <dd>{textOrUnknown(capture?.interface)}</dd>
          </div>
          <div>
            <dt>环缓冲</dt>
            <dd>
              <UnknownValue
                value={capture?.ring_mib}
                format={(value) => `${value} MiB`}
              />
            </dd>
          </div>
          <div>
            <dt>Requested profile</dt>
            <dd>
              <ProfileValue profile={capture?.requested_profile} />
            </dd>
          </div>
          <div>
            <dt>Effective profile</dt>
            <dd>
              <ProfileValue profile={capture?.effective_profile} />
            </dd>
          </div>
          <div>
            <dt>Profile 比较</dt>
            <dd data-testid="profile-comparison">
              {profileComparison(
                capture?.requested_profile,
                capture?.effective_profile,
              )}
            </dd>
          </div>
          <div>
            <dt>启动时间</dt>
            <dd>{formatTimestamp(capture?.started_at)}</dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="配置版本">
        <QueryStatus query={desired} />
        <QueryStatus query={applied} />
        <dl className="detail-grid">
          <div>
            <dt>Desired revision</dt>
            <dd>
              <UnknownValue value={desiredRevision} />
            </dd>
          </div>
          <div>
            <dt>Applied revision</dt>
            <dd>
              <UnknownValue value={appliedRevision} />
            </dd>
          </div>
          <div>
            <dt>一致性</dt>
            <dd data-testid="config-revision-state">
              {desiredRevision === undefined || appliedRevision === undefined ? (
                UNKNOWN_LABEL
              ) : revisionsDiffer ? (
                <>
                  <StateBadge state="PENDING" />
                  <span className="text-critical"> 待应用</span>
                </>
              ) : (
                <StateBadge state="APPLIED" />
              )}
            </dd>
          </div>
          <div>
            <dt>Applied 时间</dt>
            <dd>{formatTimestamp(applied.data?.applied_at)}</dd>
          </div>
          <div>
            <dt>Applied hash</dt>
            <dd>{textOrUnknown(applied.data?.applied_hash)}</dd>
          </div>
          <div>
            <dt>Desired hash</dt>
            <dd>{textOrUnknown(desired.data?.desired_hash)}</dd>
          </div>
          <div>
            <dt>revision_error</dt>
            <dd data-testid="overview-applied-revision-error">
              {applied.data === undefined
                ? UNKNOWN_LABEL
                : formatOperationError(applied.data.revision_error, '无')}
            </dd>
          </div>
          <div>
            <dt>last_error</dt>
            <dd data-testid="overview-desired-last-error">
              {desired.data === undefined
                ? UNKNOWN_LABEL
                : formatOperationError(desired.data.last_error, '无')}
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="丢包汇总">
        <QueryStatus query={metrics} />
        <dl className="detail-grid">
          <DropCount label="capture.ring_drops" value={metricsCapture?.ring_drops} />
          <DropCount
            label="capture.feed_queue_drops"
            value={metricsCapture?.feed_queue_drops}
          />
          <DropCount
            label="capture.recorder_drops"
            value={metricsCapture?.recorder_drops}
          />
        </dl>
      </PageSection>

      <PageSection title="连续性">
        <dl className="detail-grid">
          <div>
            <dt>capture_continuity</dt>
            <dd>
              {metrics.data === undefined ? (
                UNKNOWN_LABEL
              ) : (
                <StateBadge state={metrics.data.capture_continuity} />
              )}
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="Feed 计数">
        <QueryStatus query={feeds} />
        <dl className="detail-grid">
          <div>
            <dt>READY</dt>
            <dd>
              <StateBadge state="READY" />{' '}
              <UnknownValue value={feedCount(feedItems, 'READY')} />
            </dd>
          </div>
          <div>
            <dt>DEGRADED</dt>
            <dd>
              <StateBadge state="DEGRADED" />{' '}
              <UnknownValue value={feedCount(feedItems, 'DEGRADED')} />
            </dd>
          </div>
          <div>
            <dt>FAILED</dt>
            <dd>
              <StateBadge state="FAILED" />{' '}
              <UnknownValue value={feedCount(feedItems, 'FAILED')} />
            </dd>
          </div>
          <div>
            <dt>合计</dt>
            <dd>
              <UnknownValue value={feedItems === undefined ? undefined : feedItems.length} />
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="录制中">
        <QueryStatus query={recordings} showError={false} />
        <dl className="detail-grid">
          <div>
            <dt>数量</dt>
            <dd>
              <UnknownValue
                value={
                  activeRecordings === undefined ? undefined : activeRecordings.length
                }
              />
            </dd>
          </div>
          <div>
            <dt>最近一条</dt>
            <dd>
              {mostRecentRecording === undefined ? (
                activeRecordings === undefined ? (
                  UNKNOWN_LABEL
                ) : (
                  '无'
                )
              ) : (
                <>
                  {mostRecentRecording.id} <RecordingStateBadge state={mostRecentRecording.state} />
                </>
              )}
            </dd>
          </div>
        </dl>
        <DataTable<RecordingStatus>
          rowKey="id"
          columns={ACTIVE_RECORDING_COLUMNS}
          data={sortedActiveRecordings}
          loading={recordings.isLoading}
          error={recordings.data === undefined ? recordings.error : null}
          empty="当前没有录制中的任务"
        />
      </PageSection>

      <PageSection title="资源水位">
        <QueryStatus query={metrics} showError={false} />
        <ResourceTable
          resources={resources}
          loading={metrics.isLoading}
          error={metrics.data === undefined ? metrics.error : null}
          referenceTime={resourceReferenceTime}
        />
      </PageSection>

      <PageSection title="时间源">
        <QueryStatus query={clock} />
        <dl className="detail-grid">
          <div>
            <dt>同步状态</dt>
            <dd>
              {clock.data === undefined ? (
                UNKNOWN_LABEL
              ) : (
                <StateBadge state={clockStatus?.state} />
              )}
            </dd>
          </div>
          <div>
            <dt>源类型</dt>
            <dd>{textOrUnknown(clockStatus?.source_type)}</dd>
          </div>
          <div>
            <dt>Stratum</dt>
            <dd>
              <UnknownValue value={clockStatus?.stratum} />
            </dd>
          </div>
          <div>
            <dt>偏移</dt>
            <dd>
              <UnknownValue
                value={clockStatus?.offset_ms}
                format={(value) => `${value.toFixed(1)} ms`}
              />
            </dd>
          </div>
          <div>
            <dt>最大误差</dt>
            <dd>
              <UnknownValue
                value={clockStatus?.max_error_ms}
                format={(value) => `${value.toFixed(1)} ms`}
              />
            </dd>
          </div>
          <div>
            <dt>最近同步</dt>
            <dd>{formatTimestamp(clockStatus?.last_sync_at)}</dd>
          </div>
          <div>
            <dt>采样时间</dt>
            <dd>{formatTimestamp(clockStatus?.sampled_at)}</dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="数据源错误">
        <DataTable<SourceErrorRow>
          rowKey="key"
          columns={SOURCE_ERROR_COLUMNS}
          data={derivedSourceErrorRows}
          loading={anySourceLoading && derivedSourceErrorRows.length === 0}
          empty="无数据源错误"
        />
      </PageSection>
    </PageLayout>
  );
}
