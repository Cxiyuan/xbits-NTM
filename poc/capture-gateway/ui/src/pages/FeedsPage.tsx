import { CapabilityUnavailable } from '../components/CapabilityUnavailable';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { StateBadge } from '../components/StateBadge';
import { UnknownValue } from '../components/UnknownValue';
import { useFeeds } from '../api/queries';
import type { FeedStatus } from '../api/types';
import { formatTimestamp } from '../format';

const FEED_COLUMNS: DataTableColumn<FeedStatus>[] = [
  { key: 'feed_id', title: 'Feed', dataIndex: 'feed_id', width: 140 },
  { key: 'engine', title: '引擎', dataIndex: 'engine', width: 110 },
  {
    key: 'interface',
    title: '接口',
    width: 120,
    render: (_value, feed) => feed.interface ?? '未知',
  },
  {
    key: 'state',
    title: '状态',
    width: 120,
    render: (_value, feed) => <StateBadge state={feed.state} />,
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
    key: 'drops',
    title: '丢包',
    width: 100,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.drops} />,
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
  {
    key: 'fanout_status',
    title: 'Fanout',
    width: 130,
    render: (_value, feed) => <StateBadge state={feed.fanout_status} />,
  },
  {
    key: 'failure',
    title: '失败原因',
    width: 260,
    render: (_value, feed) =>
      feed.failure === undefined || feed.failure === null
        ? '无'
        : `${feed.failure.code ?? '未知'}: ${feed.failure.message ?? '未知'}`,
  },
];

export function FeedsPage() {
  const feeds = useFeeds();

  return (
    <PageLayout title="Feeds" description="三引擎与 recorder 的只读状态。">
      <QueryStatus query={feeds} />

      <PageSection title="Feed 状态">
        <DataTable<FeedStatus>
          rowKey="feed_id"
          columns={FEED_COLUMNS}
          data={feeds.data?.items ?? []}
          loading={feeds.isLoading}
          empty="当前没有 feed"
        />
      </PageSection>

      <PageSection title="Feed 重启">
        <CapabilityUnavailable
          feature="重启单个 feed（POST /v1/feeds/{id}/restart）"
          detail="P0/P1 契约中该写操作返回 501；P2 提供编排。"
        />
      </PageSection>
    </PageLayout>
  );
}
