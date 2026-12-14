import { CapabilityUnavailable } from '../components/CapabilityUnavailable';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { StateBadge } from '../components/StateBadge';
import { UnknownValue } from '../components/UnknownValue';
import {
  useAppliedConfig,
  useCapabilities,
  useDesiredConfig,
  useOverview,
} from '../api/queries';
import type {
  AppliedFeed,
  Capabilities,
  DesiredConfig,
} from '../api/types';
import { formatTimestamp } from '../format';

interface CapabilityRow {
  readonly path: string;
  readonly value: string;
}

function formatCapabilityLeaf(value: unknown): string {
  if (value === null || value === undefined) {
    return '未知';
  }
  if (typeof value === 'boolean') {
    return value ? '是' : '否';
  }
  return String(value);
}

function flattenCapability(
  value: unknown,
  path: string,
  rows: CapabilityRow[],
): void {
  if (Array.isArray(value)) {
    if (value.length === 0) {
      rows.push({ path, value: '空' });
      return;
    }
    value.forEach((item, index) => {
      flattenCapability(item, `${path}[${index}]`, rows);
    });
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const [key, child] of Object.entries(value)) {
      flattenCapability(child, path.length === 0 ? key : `${path}.${key}`, rows);
    }
    return;
  }
  rows.push({ path, value: formatCapabilityLeaf(value) });
}

function capabilityRows(capabilities: Capabilities | undefined): CapabilityRow[] {
  if (capabilities === undefined) {
    return [];
  }
  const rows: CapabilityRow[] = [];
  flattenCapability(capabilities, '', rows);
  return rows;
}

const CAPABILITY_COLUMNS: DataTableColumn<CapabilityRow>[] = [
  { key: 'path', title: '能力字段', dataIndex: 'path', width: 360 },
  { key: 'value', title: '值', dataIndex: 'value', width: 320 },
];

const APPLIED_FEED_COLUMNS: DataTableColumn<AppliedFeed>[] = [
  { key: 'feed_id', title: 'Feed', dataIndex: 'feed_id', width: 140 },
  { key: 'engine', title: '引擎', dataIndex: 'engine', width: 110 },
  {
    key: 'interface',
    title: '接口',
    width: 120,
    render: (_value, feed) => feed.interface ?? '未知',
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

function textOrUnknown(value: string | null | undefined): string {
  return value === null || value === undefined || value === '' ? '未知' : value;
}

function desiredConfigNote(desired: DesiredConfig | undefined): string {
  if (desired === undefined) {
    return '尚未收到目标配置。';
  }
  if (desired.config === undefined) {
    return '本快照未包含目标配置内容。';
  }
  return `目标配置包含 ${Object.keys(desired.config).length} 个顶层字段，本页只展示 revision 与 hash。`;
}

export function CapturePage() {
  const overview = useOverview();
  const capabilities = useCapabilities();
  const applied = useAppliedConfig();
  const desired = useDesiredConfig();
  const capture = overview.data?.capture;
  const capabilityData = capabilities.data;

  return (
    <PageLayout
      title="采集"
      description="只读。profile 写操作在契约定稿前不启用。"
    >
      <QueryStatus query={overview} />
      <QueryStatus query={capabilities} />
      <QueryStatus query={applied} />
      <QueryStatus query={desired} />

      <PageSection title="采集状态">
        <dl className="detail-grid">
          <div>
            <dt>状态</dt>
            <dd>
              <StateBadge state={capture?.state} />
            </dd>
          </div>
          <div>
            <dt>源</dt>
            <dd>{textOrUnknown(capture?.source)}</dd>
          </div>
          <div>
            <dt>接口</dt>
            <dd>{textOrUnknown(capture?.interface)}</dd>
          </div>
          <div>
            <dt>Ring</dt>
            <dd>
              <UnknownValue
                value={capture?.ring_mib}
                format={(value) => `${value} MiB`}
              />
            </dd>
          </div>
          <div>
            <dt>Requested profile</dt>
            <dd>{textOrUnknown(capture?.requested_profile)}</dd>
          </div>
          <div>
            <dt>Effective profile</dt>
            <dd>{textOrUnknown(capture?.effective_profile)}</dd>
          </div>
          <div>
            <dt>启动时间</dt>
            <dd>{formatTimestamp(capture?.started_at)}</dd>
          </div>
          <div>
            <dt>最近错误</dt>
            <dd>
              {capture?.last_error === undefined ? (
                '无'
              ) : (
                <span className="text-critical">{capture.last_error}</span>
              )}
            </dd>
          </div>
        </dl>
        <CapabilityUnavailable
          feature="Deployment profile 写操作"
          detail="契约 v0.3.4 定稿前保持只读。"
        />
      </PageSection>

      <PageSection title="能力清单">
        {capabilityData === undefined && capabilities.error !== null ? (
          <CapabilityUnavailable
            feature="能力清单"
            detail="GET /v1/capture/capabilities 当前不可用。"
          />
        ) : (
          <DataTable<CapabilityRow>
            rowKey="path"
            columns={CAPABILITY_COLUMNS}
            data={capabilityRows(capabilityData)}
            loading={capabilities.isLoading}
            empty="能力清单为空"
          />
        )}
      </PageSection>

      <PageSection title="已应用配置">
        <dl className="detail-grid">
          <div>
            <dt>Applied revision</dt>
            <dd>
              <UnknownValue value={applied.data?.applied_revision} />
            </dd>
          </div>
          <div>
            <dt>Desired revision</dt>
            <dd>
              <UnknownValue value={applied.data?.desired_revision} />
            </dd>
          </div>
          <div>
            <dt>Revision state</dt>
            <dd>
              <StateBadge state={applied.data?.revision_state} />
            </dd>
          </div>
          <div>
            <dt>Fanout profile</dt>
            <dd>{textOrUnknown(applied.data?.fanout_profile)}</dd>
          </div>
          <div>
            <dt>Requested profile</dt>
            <dd>{textOrUnknown(applied.data?.requested_profile)}</dd>
          </div>
          <div>
            <dt>Effective profile</dt>
            <dd>{textOrUnknown(applied.data?.effective_profile)}</dd>
          </div>
          <div>
            <dt>Profile 来源</dt>
            <dd>{textOrUnknown(applied.data?.effective_profile_source)}</dd>
          </div>
          <div>
            <dt>Applied hash</dt>
            <dd>{textOrUnknown(applied.data?.applied_hash)}</dd>
          </div>
          <div>
            <dt>应用时间</dt>
            <dd>{formatTimestamp(applied.data?.applied_at)}</dd>
          </div>
        </dl>
        <DataTable<AppliedFeed>
          rowKey="feed_id"
          columns={APPLIED_FEED_COLUMNS}
          data={applied.data?.feeds ?? []}
          loading={applied.isLoading}
          empty="已应用配置没有 feed"
        />
      </PageSection>

      <PageSection title="目标配置">
        <dl className="detail-grid">
          <div>
            <dt>Desired revision</dt>
            <dd>
              <UnknownValue value={desired.data?.desired_revision} />
            </dd>
          </div>
          <div>
            <dt>Applied revision</dt>
            <dd>
              <UnknownValue value={desired.data?.applied_revision} />
            </dd>
          </div>
          <div>
            <dt>Revision state</dt>
            <dd>
              <StateBadge state={desired.data?.revision_state} />
            </dd>
          </div>
          <div>
            <dt>Desired hash</dt>
            <dd>{textOrUnknown(desired.data?.desired_hash)}</dd>
          </div>
          <div>
            <dt>Applied hash</dt>
            <dd>{textOrUnknown(desired.data?.applied_hash)}</dd>
          </div>
          <div>
            <dt>更新时间</dt>
            <dd>{formatTimestamp(desired.data?.updated_at)}</dd>
          </div>
        </dl>
        <p className="text-muted">{desiredConfigNote(desired.data)}</p>
      </PageSection>
    </PageLayout>
  );
}
