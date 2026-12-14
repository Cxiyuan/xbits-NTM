import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { ResourceTable } from '../components/ResourceTable';
import { StateBadge } from '../components/StateBadge';
import { UnknownValue } from '../components/UnknownValue';
import { useAppliedConfig, useDesiredConfig, useOverview } from '../api/queries';
import type { OperationError, RecordingStatus } from '../api/types';
import { formatTimestamp } from '../format';

const ACTIVE_RECORDING_COLUMNS: DataTableColumn<RecordingStatus>[] = [
  { key: 'id', title: '录制 ID', dataIndex: 'id', width: 220 },
  {
    key: 'state',
    title: '状态',
    width: 130,
    render: (_value, recording) => <StateBadge state={recording.state} />,
  },
  { key: 'revision', title: 'Revision', dataIndex: 'revision', width: 100 },
  {
    key: 'updated_at',
    title: '更新时间',
    width: 200,
    render: (_value, recording) => formatTimestamp(recording.updated_at),
  },
];

const SOURCE_ERROR_COLUMNS: DataTableColumn<OperationError>[] = [
  { key: 'code', title: '错误码', dataIndex: 'code', width: 200 },
  { key: 'message', title: '消息', dataIndex: 'message', width: 360 },
  {
    key: 'retryable',
    title: '可重试',
    width: 100,
    render: (_value, error) => (error.retryable ? '是' : '否'),
  },
  {
    key: 'occurred_at',
    title: '发生时间',
    width: 200,
    render: (_value, error) => formatTimestamp(error.occurred_at),
  },
];

function textOrUnknown(value: string | null | undefined): string {
  return value === null || value === undefined || value === '' ? '未知' : value;
}

export function OverviewPage() {
  const overview = useOverview();
  const applied = useAppliedConfig();
  const desired = useDesiredConfig();

  const service = overview.data?.service;
  const capture = overview.data?.capture;
  const clock = overview.data?.clock;
  const revisionsDiffer =
    overview.data !== undefined &&
    overview.data.desired_config_revision !== overview.data.applied_config_revision;

  return (
    <PageLayout title="总览" description="只读快照。未知值显示为“未知”，不会折叠成 0。">
      <QueryStatus query={overview} />
      <QueryStatus query={applied} />
      <QueryStatus query={desired} />

      <PageSection title="服务状态">
        <dl className="detail-grid">
          <div>
            <dt>状态</dt>
            <dd>
              <StateBadge state={service?.state} />
            </dd>
          </div>
          <div>
            <dt>就绪</dt>
            <dd>{service === undefined ? '未知' : service.ready ? '是' : '否'}</dd>
          </div>
          <div>
            <dt>版本</dt>
            <dd>{textOrUnknown(service?.version)}</dd>
          </div>
          <div>
            <dt>Commit</dt>
            <dd>{service === undefined ? '未知' : service.commit.slice(0, 7)}</dd>
          </div>
          <div>
            <dt>快照时间</dt>
            <dd>{formatTimestamp(overview.data?.generated_at)}</dd>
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
          {capture?.last_error === undefined ? null : (
            <div>
              <dt>最近错误</dt>
              <dd className="text-critical">{capture.last_error}</dd>
            </div>
          )}
        </dl>
      </PageSection>

      <PageSection title="配置版本">
        <dl className="detail-grid">
          <div>
            <dt>Desired</dt>
            <dd>
              <UnknownValue value={overview.data?.desired_config_revision} />
            </dd>
          </div>
          <div>
            <dt>Applied</dt>
            <dd>
              <UnknownValue value={overview.data?.applied_config_revision} />
            </dd>
          </div>
          <div>
            <dt>一致性</dt>
            <dd>
              {overview.data === undefined ? (
                '未知'
              ) : revisionsDiffer ? (
                <StateBadge state="PENDING" />
              ) : (
                <StateBadge state="APPLIED" />
              )}
            </dd>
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
            <dt>Revision state</dt>
            <dd>
              <StateBadge state={applied.data?.revision_state} />
            </dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="资源水位">
        <ResourceTable
          resources={overview.data?.resources ?? []}
          loading={overview.isLoading}
        />
      </PageSection>

      <PageSection title="录制中">
        <DataTable<RecordingStatus>
          rowKey="id"
          columns={ACTIVE_RECORDING_COLUMNS}
          data={overview.data?.active_recordings ?? []}
          loading={overview.isLoading}
          empty="当前没有录制中的任务"
        />
      </PageSection>

      <PageSection title="时间源">
        <dl className="detail-grid">
          <div>
            <dt>同步状态</dt>
            <dd>
              <StateBadge state={clock?.state} />
            </dd>
          </div>
          <div>
            <dt>源类型</dt>
            <dd>{textOrUnknown(clock?.source_type)}</dd>
          </div>
          <div>
            <dt>Stratum</dt>
            <dd>
              <UnknownValue value={clock?.stratum} />
            </dd>
          </div>
          <div>
            <dt>偏移</dt>
            <dd>
              <UnknownValue
                value={clock?.offset_ms}
                format={(value) => `${value.toFixed(1)} ms`}
              />
            </dd>
          </div>
          <div>
            <dt>最大误差</dt>
            <dd>
              <UnknownValue
                value={clock?.max_error_ms}
                format={(value) => `${value.toFixed(1)} ms`}
              />
            </dd>
          </div>
          <div>
            <dt>最近同步</dt>
            <dd>{formatTimestamp(clock?.last_sync_at)}</dd>
          </div>
          <div>
            <dt>采样时间</dt>
            <dd>{formatTimestamp(clock?.sampled_at)}</dd>
          </div>
        </dl>
      </PageSection>

      <PageSection title="数据源错误">
        {overview.data === undefined ? (
          <p className="text-muted">尚未收到快照。</p>
        ) : overview.data.source_errors === undefined ? (
          <p className="text-muted">本快照未包含数据源错误字段。</p>
        ) : (
          <DataTable<OperationError>
            rowKey={(error) => `${error.code}:${error.occurred_at}`}
            columns={SOURCE_ERROR_COLUMNS}
            data={overview.data.source_errors}
            empty="无数据源错误"
          />
        )}
      </PageSection>
    </PageLayout>
  );
}
