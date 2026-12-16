import type { ReactNode } from 'react';
import { CapabilityUnavailable } from '../components/CapabilityUnavailable';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { FanoutStatusBadge } from '../components/FanoutStatusBadge';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { StateBadge } from '../components/StateBadge';
import { UnknownValue } from '../components/UnknownValue';
import {
  useAppliedConfig,
  useCapabilities,
  useCaptureStatus,
  useDesiredConfig,
} from '../api/queries';
import type {
  AppliedFeed,
  CapabilitySource,
} from '../api/types';
import {
  UNKNOWN_LABEL,
  formatOperationError,
  formatTimestamp,
} from '../format';
import { isEffectiveProfileLower, isLegacyProfile } from '../profile';
import { formatRecordingReason } from '../recording';

function textOrUnknown(value: string | null | undefined): string {
  return value === null || value === undefined || value === '' ? UNKNOWN_LABEL : value;
}

function formatList(value: ReadonlyArray<string> | undefined): string {
  if (value === undefined) {
    return UNKNOWN_LABEL;
  }
  return value.length === 0 ? '空' : value.join('、');
}

function BooleanValue({ value }: { readonly value: boolean | undefined }) {
  if (value === undefined) {
    return <>{UNKNOWN_LABEL}</>;
  }
  return value ? <>是</> : <span className="text-critical">否（不支持）</span>;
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

const SOURCE_COLUMNS: DataTableColumn<CapabilitySource>[] = [
  { key: 'name', title: '源', dataIndex: 'name', width: 180 },
  { key: 'kind', title: '类型', dataIndex: 'kind', width: 140 },
  {
    key: 'available',
    title: '可用性',
    width: 120,
    render: (_value, source) =>
      source.available ? (
        <span className="state-badge state-badge--normal">可用</span>
      ) : (
        <span className="state-badge state-badge--critical">不可用</span>
      ),
  },
  {
    key: 'reason',
    title: '原因',
    width: 320,
    render: (_value, source) =>
      source.reason === undefined || source.reason === ''
        ? source.available
          ? '—'
          : 'API 未提供原因'
        : source.reason,
  },
  {
    key: 'packet_format',
    title: '报文格式',
    width: 160,
    render: (_value, source) => textOrUnknown(source.packet_format),
  },
];

const APPLIED_FEED_COLUMNS: DataTableColumn<AppliedFeed>[] = [
  { key: 'feed_id', title: 'Feed', dataIndex: 'feed_id', width: 140 },
  { key: 'engine', title: '引擎', dataIndex: 'engine', width: 110 },
  {
    key: 'interface',
    title: '接口',
    width: 120,
    render: (_value, feed) => textOrUnknown(feed.interface),
  },
  {
    key: 'queue_capacity',
    title: '队列',
    dataIndex: 'queue_capacity',
    width: 90,
    align: 'right',
  },
  {
    key: 'configured_fanout_id',
    title: '配置 fanout',
    width: 130,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.configured_fanout_id} />,
  },
  {
    key: 'fanout_id',
    title: '当前 fanout',
    width: 130,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.fanout_id} />,
  },
  {
    key: 'fanout_status',
    title: 'fanout 状态',
    width: 130,
    render: (_value, feed) => <FanoutStatusBadge state={feed.fanout_status} />,
  },
  {
    key: 'failure',
    title: '失败原因',
    width: 260,
    render: (_value, feed) =>
      feed.failure === undefined || feed.failure === null
        ? '无'
        : `${feed.failure.code ?? UNKNOWN_LABEL}: ${
            feed.failure.message ?? UNKNOWN_LABEL
          }`,
  },
];

export function CapturePage() {
  const captureSnapshot = useCaptureStatus();
  const capabilities = useCapabilities();
  const applied = useAppliedConfig();
  const desired = useDesiredConfig();

  const capture = captureSnapshot.data?.capture;
  const capabilityData = capabilities.data;
  const appliedRevision = applied.data?.applied_revision;
  const desiredRevision = desired.data?.desired_revision;
  const comparedAppliedRevision = appliedRevision ?? desired.data?.applied_revision;
  const revisionsDiffer =
    desiredRevision !== undefined &&
    comparedAppliedRevision !== undefined &&
    desiredRevision !== comparedAppliedRevision;

  return (
    <PageLayout
      title="采集"
    >
      <PageSection title="启动错误">
        <QueryStatus query={captureSnapshot} />
        <dl className="detail-grid">
          <div>
            <dt>采集状态</dt>
            <dd>
              <StateBadge state={capture?.state} />
            </dd>
          </div>
          <div>
            <dt>启动时间</dt>
            <dd>{formatTimestamp(capture?.started_at)}</dd>
          </div>
          <div>
            <dt>最近错误</dt>
            <dd>
              {capture?.last_error === undefined || capture.last_error === '' ? (
                capture === undefined ? UNKNOWN_LABEL : '无'
              ) : (
                <span className="text-critical">{capture.last_error}</span>
              )}
            </dd>
          </div>
          <div>
            <dt>快照时间</dt>
            <dd>{formatTimestamp(captureSnapshot.data?.generated_at)}</dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="源与可用性">
        <QueryStatus query={capabilities} showError={false} />
        <DataTable<CapabilitySource>
          rowKey="name"
          columns={SOURCE_COLUMNS}
          data={Array.isArray(capabilityData?.sources) ? capabilityData.sources : []}
          loading={capabilities.isLoading}
          error={capabilityData === undefined ? capabilities.error : null}
          empty="能力清单没有采集源"
        />
      </PageSection>

      <PageSection title="能力边界">
        <QueryStatus query={capabilities} />
        <h4 className="section-subtitle">Fanout</h4>
        <dl className="detail-grid">
          <div>
            <dt>mechanism</dt>
            <dd>{textOrUnknown(capabilityData?.fanout?.mechanism)}</dd>
          </div>
          <div>
            <dt>per_engine_socket</dt>
            <dd>
              <BooleanValue value={capabilityData?.fanout?.per_engine_socket} />
            </dd>
          </div>
          <div>
            <dt>cross_engine_fanout</dt>
            <dd>
              <BooleanValue value={capabilityData?.fanout?.cross_engine_fanout} />
            </dd>
          </div>
        </dl>
        {capabilityData !== undefined &&
        capabilityData.fanout?.cross_engine_fanout === false ? (
          <CapabilityUnavailable
            feature="跨引擎 fanout"
            detail="每个引擎使用独立 socket，不能跨引擎共享。"
          />
        ) : null}

        <h4 className="section-subtitle">Filter</h4>
        <dl className="detail-grid">
          <div>
            <dt>version</dt>
            <dd>{textOrUnknown(capabilityData?.filter?.version)}</dd>
          </div>
          <div>
            <dt>raw_bpf_external_api</dt>
            <dd>
              <BooleanValue value={capabilityData?.filter?.raw_bpf_external_api} />
            </dd>
          </div>
          <div>
            <dt>protocols</dt>
            <dd>{formatList(capabilityData?.filter?.protocols)}</dd>
          </div>
          <div>
            <dt>directions</dt>
            <dd>{formatList(capabilityData?.filter?.directions)}</dd>
          </div>
        </dl>
        {capabilityData?.filter?.raw_bpf_external_api === false ? (
          <CapabilityUnavailable
            feature="外部原始 BPF"
            detail="只接受结构化 filter/v1 规则。"
          />
        ) : null}

        <h4 className="section-subtitle">录制</h4>
        <dl className="detail-grid">
          <div>
            <dt>recording.available</dt>
            <dd>
              <BooleanValue value={capabilityData?.recording?.available} />
            </dd>
          </div>
          <div>
            <dt>recording.reason</dt>
            <dd>{textOrUnknown(capabilityData?.recording?.reason)}</dd>
          </div>
        </dl>
        {capabilityData === undefined ? (
          <p className="text-muted">录制能力未知。</p>
        ) : capabilityData.recording?.available === true ? (
          <p className="text-muted">录制能力可用。</p>
        ) : (
          <CapabilityUnavailable
            feature="临时录制"
            detail={
              capabilityData.recording?.reason === undefined ||
              capabilityData.recording?.reason === ''
                ? 'API 未提供原因'
                : formatRecordingReason(capabilityData.recording.reason)
            }
          />
        )}

        <h4 className="section-subtitle">指标未知值</h4>
        <dl className="detail-grid">
          <div>
            <dt>metrics.unknown_representation</dt>
            <dd>{textOrUnknown(capabilityData?.metrics?.unknown_representation)}</dd>
          </div>
        </dl>

        <h4 className="section-subtitle">Kafka</h4>
        <dl className="detail-grid">
          <div>
            <dt>capture_metrics_only</dt>
            <dd>
              <BooleanValue value={capabilityData?.kafka?.capture_metrics_only} />
            </dd>
          </div>
          <div>
            <dt>raw_packets</dt>
            <dd>
              <BooleanValue value={capabilityData?.kafka?.raw_packets} />
            </dd>
          </div>
          <div>
            <dt>business_events</dt>
            <dd>
              <BooleanValue value={capabilityData?.kafka?.business_events} />
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="已应用配置">
        <QueryStatus query={applied} />
        <dl className="detail-grid">
          <div>
            <dt>config_revision</dt>
            <dd>
              <UnknownValue value={applied.data?.config_revision} />
            </dd>
          </div>
          <div>
            <dt>applied_revision</dt>
            <dd>
              <UnknownValue value={applied.data?.applied_revision} />
            </dd>
          </div>
          <div>
            <dt>desired_revision</dt>
            <dd>
              <UnknownValue value={applied.data?.desired_revision} />
            </dd>
          </div>
          <div>
            <dt>revision_state</dt>
            <dd>
              {applied.data === undefined ? (
                UNKNOWN_LABEL
              ) : (
                <StateBadge state={applied.data.revision_state} />
              )}
            </dd>
          </div>
          <div>
            <dt>fanout_profile</dt>
            <dd>{textOrUnknown(applied.data?.fanout_profile)}</dd>
          </div>
          <div>
            <dt>requested_profile</dt>
            <dd>
              <ProfileValue profile={applied.data?.requested_profile} />
            </dd>
          </div>
          <div>
            <dt>effective_profile</dt>
            <dd>
              <ProfileValue profile={applied.data?.effective_profile} />
            </dd>
          </div>
          <div>
            <dt>Profile 比较</dt>
            <dd data-testid="applied-profile-comparison">
              {profileComparison(
                applied.data?.requested_profile,
                applied.data?.effective_profile,
              )}
            </dd>
          </div>
          <div>
            <dt>effective_profile_source</dt>
            <dd>{textOrUnknown(applied.data?.effective_profile_source)}</dd>
          </div>
          <div>
            <dt>applied_at</dt>
            <dd>{formatTimestamp(applied.data?.applied_at)}</dd>
          </div>
          <div>
            <dt>revision_error</dt>
            <dd data-testid="capture-applied-revision-error">
              {applied.data === undefined
                ? UNKNOWN_LABEL
                : formatOperationError(applied.data.revision_error, '无')}
            </dd>
          </div>
        </dl>
        <DataTable<AppliedFeed>
          rowKey="feed_id"
          columns={APPLIED_FEED_COLUMNS}
          data={Array.isArray(applied.data?.feeds) ? applied.data.feeds : []}
          loading={applied.isLoading}
          error={applied.data === undefined ? applied.error : null}
          empty="已应用配置没有 feed"
        />
      </PageSection>

      <PageSection title="目标配置">
        <QueryStatus query={desired} />
        <dl className="detail-grid">
          <div>
            <dt>desired_revision</dt>
            <dd>
              <UnknownValue value={desiredRevision} />
            </dd>
          </div>
          <div>
            <dt>applied_revision</dt>
            <dd>
              <UnknownValue value={comparedAppliedRevision} />
            </dd>
          </div>
          <div>
            <dt>比较</dt>
            <dd data-testid="desired-config-state">
              {desiredRevision === undefined || comparedAppliedRevision === undefined ? (
                UNKNOWN_LABEL
              ) : revisionsDiffer ? (
                <>
                  <StateBadge state="PENDING" />
                  <span className="text-critical"> 待应用（目标 revision 尚未生效）</span>
                </>
              ) : (
                <StateBadge state="APPLIED" />
              )}
            </dd>
          </div>
          <div>
            <dt>revision_state</dt>
            <dd>
              {desired.data === undefined ? (
                UNKNOWN_LABEL
              ) : (
                <StateBadge state={desired.data.revision_state} />
              )}
            </dd>
          </div>
          <div>
            <dt>updated_at</dt>
            <dd>{formatTimestamp(desired.data?.updated_at)}</dd>
          </div>
          <div>
            <dt>desired_hash</dt>
            <dd>{textOrUnknown(desired.data?.desired_hash)}</dd>
          </div>
          <div>
            <dt>last_error</dt>
            <dd data-testid="capture-desired-last-error">
              {desired.data === undefined
                ? UNKNOWN_LABEL
                : formatOperationError(desired.data.last_error, '无')}
            </dd>
          </div>
        </dl>
        {desired.data === undefined ? (
          <p className="text-muted">尚未收到目标配置。</p>
        ) : desired.data.config === undefined ? (
          <p className="text-muted">本快照未包含目标配置内容。</p>
        ) : (
          <pre className="json-block" data-testid="desired-config-content">
            {JSON.stringify(desired.data.config, null, 2)}
          </pre>
        )}
      </PageSection>
    </PageLayout>
  );
}
