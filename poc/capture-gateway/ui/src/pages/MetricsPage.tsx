import { CapabilityUnavailable } from '../components/CapabilityUnavailable';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { ResourceTable } from '../components/ResourceTable';
import { StateBadge } from '../components/StateBadge';
import { UnknownValue } from '../components/UnknownValue';
import { useAppliedConfig, useDesiredConfig, useMetrics } from '../api/queries';
import type { Metrics } from '../api/types';
import { formatTimestamp } from '../format';

type MetricsFeed = Metrics['feeds'][number];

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

const METRICS_FEED_COLUMNS: DataTableColumn<MetricsFeed>[] = [
  { key: 'feed_id', title: 'Feed', dataIndex: 'feed_id', width: 140 },
  { key: 'role', title: '角色', dataIndex: 'role', width: 110 },
  {
    key: 'state',
    title: '状态',
    width: 120,
    render: (_value, feed) => <StateBadge state={feed.state} />,
  },
  {
    key: 'n_received',
    title: 'n_received',
    width: 120,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.n_received} />,
  },
  {
    key: 'n_ingested',
    title: 'n_ingested',
    width: 120,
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
    width: 120,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.feed_queue_drops} />,
  },
  {
    key: 'queue_depth',
    title: '队列深度',
    width: 110,
    align: 'right',
    render: (_value, feed) => String(feed.queue_depth),
  },
  {
    key: 'queue_capacity',
    title: '队列容量',
    width: 110,
    align: 'right',
    render: (_value, feed) => String(feed.queue_capacity),
  },
  {
    key: 'restart_count',
    title: '重启',
    dataIndex: 'restart_count',
    width: 90,
    align: 'right',
  },
  {
    key: 'gap_count',
    title: 'Gap',
    dataIndex: 'gap_count',
    width: 90,
    align: 'right',
  },
  {
    key: 'last_packet_at',
    title: '最近报文',
    width: 200,
    render: (_value, feed) => formatTimestamp(feed.last_packet_at),
  },
];

export function MetricsPage() {
  const metrics = useMetrics();
  const applied = useAppliedConfig();
  const desired = useDesiredConfig();
  const capture = metrics.data?.capture;

  return (
    <PageLayout
      title="指标"
      description="只读快照；服务端不提供时序，本页不画趋势。"
    >
      <QueryStatus query={metrics} />
      <QueryStatus query={applied} />
      <QueryStatus query={desired} />

      <PageSection title="快照语义">
        <dl className="detail-grid">
          <div>
            <dt>sample_kind</dt>
            <dd>{metrics.data?.sample_kind ?? '未知'}</dd>
          </div>
          <div>
            <dt>generated_at</dt>
            <dd>{formatTimestamp(metrics.data?.generated_at)}</dd>
          </div>
          <div>
            <dt>snapshot_seq</dt>
            <dd>
              <UnknownValue value={metrics.data?.snapshot_seq} />
            </dd>
          </div>
          <div>
            <dt>monotonic_ns</dt>
            <dd>
              <UnknownValue value={metrics.data?.monotonic_ns} />
            </dd>
          </div>
          <div>
            <dt>run_marker</dt>
            <dd>{capture?.run_marker ?? '未知'}</dd>
          </div>
          <div>
            <dt>offered_source</dt>
            <dd>{capture?.offered_source ?? '未知'}</dd>
          </div>
          <div>
            <dt>window_started_at</dt>
            <dd>{formatTimestamp(capture?.window_started_at)}</dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="采集计数">
        <dl className="detail-grid">
          <CountItem label="n_sent" value={capture?.n_sent} />
          <CountItem label="n_received" value={capture?.n_received} />
          <CountItem label="n_ingested" value={capture?.n_ingested} />
          <CountItem label="n_written" value={capture?.n_written} />
          <CountItem label="source_total_frames" value={capture?.source_total_frames} />
          <CountItem label="counter_epoch" value={capture?.counter_epoch} />
        </dl>
      </PageSection>

      <PageSection title="丢包与完整性">
        <dl className="detail-grid">
          <CountItem label="ring_drops" value={capture?.ring_drops} />
          <CountItem label="feed_queue_drops" value={capture?.feed_queue_drops} />
          <CountItem label="recorder_drops" value={capture?.recorder_drops} />
          <CountItem label="filtered_out" value={capture?.filtered_out} />
          <CountItem
            label="expected_advanced_by_filter"
            value={capture?.expected_advanced_by_filter}
          />
          <CountItem label="missing_frames" value={capture?.missing_frames} />
          <CountItem label="missing_seq" value={capture?.missing_seq} />
          <CountItem label="dup_seq" value={capture?.dup_seq} />
          <CountItem
            label="truncated_by_snaplen"
            value={capture?.truncated_by_snaplen}
          />
          <CountItem label="malformed_decode" value={capture?.malformed_decode} />
          <CountItem label="component ring" value={metrics.data?.component_drops?.ring} />
          <CountItem label="component feed" value={metrics.data?.component_drops?.feed} />
          <CountItem
            label="component recorder"
            value={metrics.data?.component_drops?.recorder}
          />
          <CountItem
            label="component filter"
            value={metrics.data?.component_drops?.filter}
          />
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
          <div>
            <dt>reconciliation.state</dt>
            <dd>
              <StateBadge state={capture?.reconciliation?.state} />
            </dd>
          </div>
          <div>
            <dt>reconciliation.unexplained</dt>
            <dd>
              <UnknownValue value={capture?.reconciliation?.unexplained} />
            </dd>
          </div>
          <div>
            <dt>reconciliation.run_state</dt>
            <dd>
              <StateBadge state={capture?.reconciliation?.run_state} />
            </dd>
          </div>
          <div>
            <dt>counter_reset</dt>
            <dd>
              {capture === undefined
                ? '未知'
                : capture.reconciliation?.counter_reset
                  ? '是'
                  : '否'}
            </dd>
          </div>
          <div>
            <dt>clock</dt>
            <dd>
              <StateBadge state={metrics.data?.clock?.state} />
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="逐 Feed">
        <DataTable<MetricsFeed>
          rowKey="feed_id"
          columns={METRICS_FEED_COLUMNS}
          data={metrics.data?.feeds ?? []}
          loading={metrics.isLoading}
          empty="本快照没有 feed"
        />
      </PageSection>

      <PageSection title="资源水位">
        <ResourceTable
          resources={metrics.data?.resources ?? []}
          loading={metrics.isLoading}
        />
      </PageSection>

      <PageSection title="配置版本">
        <dl className="detail-grid">
          <CountItem label="rule_revision" value={metrics.data?.rule_revision} />
          <CountItem label="config_revision" value={metrics.data?.config_revision} />
          <CountItem
            label="desired_config_revision"
            value={metrics.data?.desired_config_revision}
          />
          <CountItem
            label="applied_config_revision"
            value={metrics.data?.applied_config_revision}
          />
          <div>
            <dt>applied.revision_state</dt>
            <dd>
              <StateBadge state={applied.data?.revision_state} />
            </dd>
          </div>
          <div>
            <dt>desired.revision_state</dt>
            <dd>
              <StateBadge state={desired.data?.revision_state} />
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="诊断日志">
        <CapabilityUnavailable
          feature="有界日志（GET /v1/logs）"
          detail="契约已定义，P2 使用；本页不展示日志。"
        />
      </PageSection>
    </PageLayout>
  );
}
