import { DataTable, type DataTableColumn } from '../components/DataTable';
import { FeedStateBadge } from '../components/FeedStateBadge';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { ResourceTable } from '../components/ResourceTable';
import { StateBadge } from '../components/StateBadge';
import { UnknownValue } from '../components/UnknownValue';
import { useMetricsSnapshot } from '../api/queries';
import type { Metrics } from '../api/types';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';

type MetricsFeed = Metrics['feeds'][number];

function textOrUnknown(value: string | null | undefined): string {
  return value === null || value === undefined || value === ''
    ? UNKNOWN_LABEL
    : value;
}

function CountItem({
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
      </dd>
    </div>
  );
}

function BooleanFlag({ value }: { readonly value: boolean | null | undefined }) {
  if (value === null || value === undefined) {
    return (
      <span className="unknown-value" data-unknown="true">
        {UNKNOWN_LABEL}
      </span>
    );
  }
  return (
    <span className="known-value" data-unknown="false">
      {value ? 'true' : 'false'}
    </span>
  );
}

export const METRICS_FEED_COLUMNS: DataTableColumn<MetricsFeed>[] = [
  {
    key: 'feed_id',
    title: 'Feed',
    dataIndex: 'feed_id',
    width: 150,
    fixed: 'left',
  },
  { key: 'role', title: '角色', dataIndex: 'role', width: 110 },
  {
    key: 'state',
    title: '状态',
    width: 130,
    render: (_value, feed) => <FeedStateBadge state={feed.state} />,
  },
  {
    key: 'n_received',
    title: 'n_received',
    width: 130,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.n_received} />,
  },
  {
    key: 'n_ingested',
    title: 'n_ingested',
    width: 130,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.n_ingested} />,
  },
  {
    key: 'ring_drops',
    title: 'ring drops',
    width: 120,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.ring_drops} />,
  },
  {
    key: 'feed_queue_drops',
    title: 'queue drops',
    width: 150,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.feed_queue_drops} />,
  },
  {
    key: 'drops',
    title: '丢包',
    width: 100,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.drops} />,
  },
  {
    key: 'queue_depth',
    title: '队列深度',
    width: 120,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.queue_depth} />,
  },
  {
    key: 'queue_capacity',
    title: '队列容量',
    width: 130,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.queue_capacity} />,
  },
  {
    key: 'restart_count',
    title: '重启',
    width: 110,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.restart_count} />,
  },
  {
    key: 'gap_count',
    title: 'Gap',
    width: 100,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.gap_count} />,
  },
  {
    key: 'last_packet_at',
    title: '最近报文',
    width: 210,
    render: (_value, feed) => formatTimestamp(feed.last_packet_at),
  },
  {
    key: 'reconciliation_state',
    title: '对账状态',
    width: 130,
    render: (_value, feed) => textOrUnknown(feed.reconciliation?.state),
  },
  {
    key: 'reconciliation_unexplained',
    title: '对账差额',
    width: 120,
    align: 'right',
    render: (_value, feed) => (
      <UnknownValue value={feed.reconciliation?.unexplained} />
    ),
  },
  {
    key: 'reconciliation_counter_reset',
    title: '计数重置',
    width: 130,
    render: (_value, feed) => (
      <BooleanFlag value={feed.reconciliation?.counter_reset} />
    ),
  },
];

export const METRICS_FEED_TABLE_WIDTH = METRICS_FEED_COLUMNS.reduce(
  (total, column) => total + (typeof column.width === 'number' ? column.width : 0),
  0,
);

export const METRICS_FEED_TABLE_SCROLL = {
  x: METRICS_FEED_TABLE_WIDTH,
  y: 480,
} as const;

export function MetricsPage() {
  const metrics = useMetricsSnapshot();
  const capture = metrics.data?.capture;
  const reconciliation = capture?.reconciliation;
  const continuity = metrics.data?.capture_continuity;
  const continuityCritical =
    continuity === 'GAPS_DETECTED' || continuity === 'UNKNOWN';

  return (
    <PageLayout
      title="指标诊断"
    >
      <QueryStatus query={metrics} showError={metrics.data === undefined} />

      {continuityCritical ? (
        <div
          className="attention-banner text-critical"
          role="alert"
          data-testid="continuity-attention"
        >
          采集连续性：{continuity}
        </div>
      ) : null}

      <PageSection title="快照语义">
        <dl className="detail-grid">
          <div>
            <dt>sample_kind</dt>
            <dd>{metrics.data?.sample_kind ?? UNKNOWN_LABEL}</dd>
          </div>
          <div>
            <dt>generated_at</dt>
            <dd>{formatTimestamp(metrics.data?.generated_at)}</dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="采集计数">
        <dl className="detail-grid">
          <CountItem
            label="source_total_frames"
            value={capture?.source_total_frames}
          />
          <CountItem label="n_sent" value={capture?.n_sent} />
          <CountItem label="n_received" value={capture?.n_received} />
          <CountItem label="n_ingested" value={capture?.n_ingested} />
          <CountItem label="n_written" value={capture?.n_written} />
          <CountItem label="filtered_out" value={capture?.filtered_out} />
          <CountItem
            label="expected_advanced_by_filter"
            value={capture?.expected_advanced_by_filter}
          />
          <CountItem
            label="truncated_by_snaplen"
            value={capture?.truncated_by_snaplen}
          />
          <CountItem label="malformed_decode" value={capture?.malformed_decode} />
        </dl>
      </PageSection>

      <PageSection title="丢包">
        <dl className="detail-grid">
          <CountItem label="ring_drops" value={capture?.ring_drops} />
          <CountItem label="feed_queue_drops" value={capture?.feed_queue_drops} />
          <CountItem label="recorder_drops" value={capture?.recorder_drops} />
          <CountItem
            label="component_drops.ring"
            value={metrics.data?.component_drops?.ring}
          />
          <CountItem
            label="component_drops.feed"
            value={metrics.data?.component_drops?.feed}
          />
          <CountItem
            label="component_drops.recorder"
            value={metrics.data?.component_drops?.recorder}
          />
          <CountItem
            label="component_drops.filter"
            value={metrics.data?.component_drops?.filter}
          />
        </dl>
      </PageSection>

      <PageSection title="完整性">
        <dl className="detail-grid">
          <CountItem label="missing_seq" value={capture?.missing_seq} />
          <CountItem label="dup_seq" value={capture?.dup_seq} />
          <CountItem label="missing_frames" value={capture?.missing_frames} />
          <CountItem label="truncated_frames" value={capture?.truncated_frames} />
          <CountItem label="malformed_packets" value={capture?.malformed_packets} />
        </dl>
      </PageSection>

      <PageSection title="对账">
        <dl className="detail-grid">
          <div>
            <dt>state</dt>
            <dd data-testid="reconciliation-state">
              {textOrUnknown(reconciliation?.state)}
            </dd>
          </div>
          <div>
            <dt>unexplained</dt>
            <dd data-testid="reconciliation-unexplained">
              <UnknownValue value={reconciliation?.unexplained} />
            </dd>
          </div>
          <div>
            <dt>run_state</dt>
            <dd data-testid="reconciliation-run-state">
              {textOrUnknown(reconciliation?.run_state)}
            </dd>
          </div>
          <div>
            <dt>counter_reset</dt>
            <dd data-testid="reconciliation-counter-reset">
              <BooleanFlag value={reconciliation?.counter_reset} />
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="连续性">
        <dl className="detail-grid">
          <div>
            <dt>capture_continuity</dt>
            <dd>
              <StateBadge state={metrics.data?.capture_continuity} />
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="配置版本">
        <dl className="detail-grid">
          <CountItem label="rule_revision" value={metrics.data?.rule_revision} />
          <CountItem
            label="desired_config_revision"
            value={metrics.data?.desired_config_revision}
          />
          <CountItem
            label="applied_config_revision"
            value={metrics.data?.applied_config_revision}
          />
        </dl>
      </PageSection>

      <PageSection title="资源水位">
        <ResourceTable
          resources={Array.isArray(metrics.data?.resources) ? metrics.data.resources : []}
          loading={metrics.isLoading}
          error={metrics.data === undefined ? metrics.error : null}
          referenceTime={metrics.data?.generated_at}
        />
      </PageSection>

      <PageSection title="逐 Feed">
        <DataTable<MetricsFeed>
          rowKey="feed_id"
          columns={METRICS_FEED_COLUMNS}
          data={Array.isArray(metrics.data?.feeds) ? metrics.data.feeds : []}
          loading={metrics.isLoading}
          empty="本快照没有 feed"
          virtualized
          scroll={METRICS_FEED_TABLE_SCROLL}
        />
      </PageSection>
    </PageLayout>
  );
}
