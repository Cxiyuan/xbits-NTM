import { CapabilityUnavailable } from '../components/CapabilityUnavailable';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { StateBadge } from '../components/StateBadge';
import { UnknownValue } from '../components/UnknownValue';
import { useRecordings } from '../api/queries';
import type { RecordingStatus } from '../api/types';
import { formatTimestamp } from '../format';

const ACTIVE_STATES = new Set(['ARMING', 'ACTIVE', 'FINALIZING']);

const RECORDING_COLUMNS: DataTableColumn<RecordingStatus>[] = [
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
  {
    key: 'artifact_bytes',
    title: '产物字节',
    width: 120,
    align: 'right',
    render: (_value, recording) => (
      <UnknownValue value={recording.manifest?.bytes} />
    ),
  },
  {
    key: 'artifact_packets',
    title: '报文数',
    width: 110,
    align: 'right',
    render: (_value, recording) => (
      <UnknownValue value={recording.manifest?.packets} />
    ),
  },
  {
    key: 'upload_state',
    title: '上传状态',
    width: 140,
    render: (_value, recording) => (
      <StateBadge state={recording.upload?.state} />
    ),
  },
  {
    key: 'error',
    title: '错误',
    width: 240,
    render: (_value, recording) => recording.error ?? '无',
  },
];

export function RecordingsPage() {
  const recordings = useRecordings();
  const items = recordings.data?.items ?? [];
  const active = items.filter((recording) => ACTIVE_STATES.has(recording.state));
  const idle = items.filter((recording) => !ACTIVE_STATES.has(recording.state));

  return (
    <PageLayout
      title="录制"
      description="活动与非活动录制。"
    >
      <QueryStatus query={recordings} />

      <PageSection title="活动录制">
        <DataTable<RecordingStatus>
          rowKey="id"
          columns={RECORDING_COLUMNS}
          data={active}
          loading={recordings.isLoading}
          empty="当前没有活动录制"
        />
      </PageSection>

      <PageSection title="其他录制">
        <DataTable<RecordingStatus>
          rowKey="id"
          columns={RECORDING_COLUMNS}
          data={idle}
          loading={recordings.isLoading}
          empty="没有非活动录制"
        />
      </PageSection>

      <PageSection title="发起录制">
        <CapabilityUnavailable feature="发起临时录制" />
      </PageSection>

      <PageSection title="产物与上传">
        <CapabilityUnavailable
          feature="产物取回与上传重试"
          detail="当前快照只包含录制状态，不含产物。"
        />
      </PageSection>
    </PageLayout>
  );
}
