import { Button, Message } from '@arco-design/web-react';
import type { ReactNode } from 'react';
import { createContext, useCallback, useContext, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { ConfirmAction } from '../components/ConfirmAction';
import { FanoutStatusBadge, isFanoutConflict } from '../components/FanoutStatusBadge';
import { FeedStateBadge, isFeedState } from '../components/FeedStateBadge';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { UnknownValue } from '../components/UnknownValue';
import { WriteErrorBanner } from '../components/WriteErrorBanner';
import { useFeeds } from '../api/queries';
import { feedRestartPath, type FeedList, type FeedStatus } from '../api/types';
import {
  useWriteSubmission,
  type WriteSubmissionCallbacks,
} from '../api/useWriteSubmission';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';

function textOrUnknown(value: string | null | undefined): string {
  return value === null || value === undefined || value === '' ? UNKNOWN_LABEL : value;
}

function FanoutCell({ feed }: { readonly feed: FeedStatus }) {
  const conflicts = Array.isArray(feed.failure?.conflicts) ? feed.failure.conflicts : [];
  return (
    <div className="fanout-cell" data-testid={`fanout-${feed.feed_id}`}>
      <FanoutStatusBadge state={feed.fanout_status} />
      {isFanoutConflict(feed.fanout_status) ? (
        <div className="text-critical" data-testid={`fanout-detail-${feed.feed_id}`}>
          配置 <UnknownValue value={feed.configured_fanout_id} /> · 当前{' '}
          <UnknownValue value={feed.fanout_id} />
          {conflicts.length === 0 ? null : <> · 占用者：{conflicts.join('、')}</>}
        </div>
      ) : null}
    </div>
  );
}

function FailureCell({ feed }: { readonly feed: FeedStatus }) {
  let content: ReactNode;
  if (feed.failure !== null && feed.failure !== undefined) {
    content = (
      <>
        {textOrUnknown(feed.failure.code)}: {textOrUnknown(feed.failure.message)}
      </>
    );
  } else if (typeof feed.last_error === 'string' && feed.last_error.trim() !== '') {
    content = feed.last_error;
  } else {
    content = '无';
  }
  return <span data-testid={`feed-failure-${feed.feed_id}`}>{content}</span>;
}

interface FeedActionContextValue {
  readonly restartingFeedId: string | null;
  readonly onRestart: (feed: FeedStatus) => Promise<void>;
}

const FeedActionContext = createContext<FeedActionContextValue>({
  restartingFeedId: null,
  onRestart: async () => undefined,
});

function RestartActionCell({ feed }: { readonly feed: FeedStatus }) {
  const { restartingFeedId, onRestart } = useContext(FeedActionContext);
  const loading = restartingFeedId === feed.feed_id;
  return (
    <ConfirmAction
      title={`重启 ${feed.feed_id}？`}
      okText="重启"
      cancelText="取消"
      onConfirm={() => onRestart(feed)}
    >
      <Button
        size="small"
        loading={loading}
        data-testid={`restart-feed-${feed.feed_id}`}
      >
        重启
      </Button>
    </ConfirmAction>
  );
}

export const FEED_COLUMNS: DataTableColumn<FeedStatus>[] = [
  {
    key: 'feed_id',
    title: 'Feed',
    dataIndex: 'feed_id',
    width: 150,
    fixed: 'left',
  },
  {
    key: 'engine',
    title: '引擎',
    width: 110,
    render: (_value, feed) => textOrUnknown(feed.engine),
  },
  {
    key: 'interface',
    title: '接口',
    width: 130,
    render: (_value, feed) => textOrUnknown(feed.interface),
  },
  {
    key: 'state',
    title: '状态',
    width: 130,
    render: (_value, feed) => <FeedStateBadge state={feed.state} />,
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
    key: 'drops',
    title: '丢包',
    width: 100,
    align: 'right',
    render: (_value, feed) => <UnknownValue value={feed.drops} />,
  },
  {
    key: 'restart_count',
    title: '重启',
    width: 100,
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
    width: 200,
    render: (_value, feed) => formatTimestamp(feed.last_packet_at),
  },
  {
    key: 'configured_fanout_id',
    title: '配置 fanout',
    width: 140,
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
    title: 'Fanout 状态',
    width: 240,
    render: (_value, feed) => <FanoutCell feed={feed} />,
  },
  {
    key: 'failure',
    title: '失败原因',
    width: 280,
    render: (_value, feed) => <FailureCell feed={feed} />,
  },
  {
    key: 'actions',
    title: '操作',
    width: 100,
    fixed: 'right',
    render: (_value, feed) => <RestartActionCell feed={feed} />,
  },
];

export const FEED_TABLE_WIDTH = FEED_COLUMNS.reduce(
  (total, column) => total + (typeof column.width === 'number' ? column.width : 0),
  0,
);

export const FEED_TABLE_SCROLL = { x: FEED_TABLE_WIDTH, y: 480 } as const;

export function FeedsPage() {
  const feeds = useFeeds();
  const queryClient = useQueryClient();
  const write = useWriteSubmission<FeedStatus>();
  const [restartingFeedId, setRestartingFeedId] = useState<string | null>(null);

  const refreshFeeds = useCallback(
    (): Promise<void> =>
      queryClient.invalidateQueries({ queryKey: ['feeds'] }).then(() => undefined),
    [queryClient],
  );

  const applyAccepted = useCallback(
    async (status: FeedStatus): Promise<void> => {
      queryClient.setQueryData<FeedList>(['feeds'], (current) => {
        if (current === undefined) {
          return current;
        }
        return {
          ...current,
          items: current.items.map((item) =>
            item.feed_id === status.feed_id ? status : item,
          ),
        };
      });
      await refreshFeeds();
      Message.success(`已受理重启 ${status.feed_id}`);
    },
    [queryClient, refreshFeeds],
  );

  const buildCallbacks = useCallback(
    (): WriteSubmissionCallbacks<FeedStatus> => ({
      onSuccess: async (status) => {
        setRestartingFeedId(null);
        await applyAccepted(status);
      },
      onError: async (_error, info) => {
        setRestartingFeedId(null);
        if (info.refresh) {
          await refreshFeeds();
        }
      },
    }),
    [applyAccepted, refreshFeeds],
  );

  const onRestart = useCallback(
    async (feed: FeedStatus): Promise<void> => {
      if (write.state.status === 'submitting') {
        return;
      }
      setRestartingFeedId(feed.feed_id);
      await write.submit(
        { method: 'POST', path: feedRestartPath(feed.feed_id) },
        buildCallbacks(),
      );
    },
    [buildCallbacks, write],
  );

  const handleRetry = useCallback((): void => {
    void write.retry(buildCallbacks());
  }, [buildCallbacks, write]);

  const items = Array.isArray(feeds.data?.items) ? feeds.data.items : [];
  const attention = items.filter(
    (feed) =>
      feed.state === 'DEGRADED' ||
      feed.state === 'FAILED' ||
      (feed.state !== 'READY' && !isFeedState(feed.state)),
  );
  const errorInfo = write.state.errorInfo;
  const shownError =
    errorInfo === null
      ? null
      : errorInfo.kind === 'conflict'
        ? { ...errorInfo, title: '重启已在进行中', message: '重启已在进行中' }
        : errorInfo;

  return (
    <PageLayout
      title="引擎与 Feed"
    >
      <QueryStatus query={feeds} showError={feeds.data === undefined} />

      {shownError === null ? null : (
        <WriteErrorBanner
          info={shownError}
          feature="重启 Feed"
          testId="feed-write-error"
          retrying={write.state.status === 'submitting'}
          onRetry={
            shownError.retryableSameKey ? handleRetry : undefined
          }
        />
      )}

      {attention.length === 0 ? null : (
        <div
          className="attention-banner text-critical"
          role="alert"
          data-testid="feed-attention"
        >
          异常 feed：
          {attention
            .map((feed) =>
              `${feed.feed_id}（${
                isFeedState(feed.state) ? feed.state : UNKNOWN_LABEL
              }）`,
            )
            .join('、')}
        </div>
      )}

      <PageSection title="Feed 状态">
        <FeedActionContext.Provider
          value={{ restartingFeedId, onRestart }}
        >
          <DataTable<FeedStatus>
            rowKey="feed_id"
            columns={FEED_COLUMNS}
            data={items}
            loading={feeds.isLoading}
            error={feeds.data === undefined ? feeds.error : null}
            empty="当前没有 feed"
            virtualized
            scroll={FEED_TABLE_SCROLL}
          />
        </FeedActionContext.Provider>
      </PageSection>
    </PageLayout>
  );
}
