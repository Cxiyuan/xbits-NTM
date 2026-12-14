import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { RecordingStateBadge } from '../components/RecordingStateBadge';
import { UnknownValue } from '../components/UnknownValue';
import { useRecordings } from '../api/queries';
import type { RecordingStatus } from '../api/types';
import { formatTimestamp } from '../format';
import { isActiveRecordingState } from '../recording';

export function recordingErrorText(value: string | null | undefined): string {
  return typeof value === 'string' && value.trim() !== '' ? value : '无';
}

export const RECORDING_COLUMNS: DataTableColumn<RecordingStatus>[] = [
  {
    key: 'id',
    title: 'id',
    dataIndex: 'id',
    width: 240,
    fixed: 'left',
  },
  {
    key: 'state',
    title: 'state',
    width: 140,
    render: (_value, recording) => (
      <RecordingStateBadge state={recording.state} />
    ),
  },
  {
    key: 'revision',
    title: 'revision',
    width: 110,
    align: 'right',
    render: (_value, recording) => (
      <UnknownValue value={recording.revision} />
    ),
  },
  {
    key: 'updated_at',
    title: 'updated_at',
    width: 220,
    render: (_value, recording) => formatTimestamp(recording.updated_at),
  },
  {
    key: 'manifest.bytes',
    title: 'manifest.bytes',
    width: 180,
    align: 'right',
    render: (_value, recording) => (
      <UnknownValue value={recording.manifest?.bytes} />
    ),
  },
  {
    key: 'manifest.packets',
    title: 'manifest.packets',
    width: 180,
    align: 'right',
    render: (_value, recording) => (
      <UnknownValue value={recording.manifest?.packets} />
    ),
  },
  {
    key: 'error',
    title: 'error',
    width: 380,
    render: (_value, recording) => {
      const text = recordingErrorText(recording.error);
      return (
        <span
          className={text === '无' ? undefined : 'text-critical'}
          data-testid={`recording-error-${recording.id}`}
        >
          {text}
        </span>
      );
    },
  },
];

export const RECORDING_TABLE_WIDTH = RECORDING_COLUMNS.reduce(
  (total, column) => total + (typeof column.width === 'number' ? column.width : 0),
  0,
);

export const RECORDING_TABLE_SCROLL = {
  x: RECORDING_TABLE_WIDTH,
  y: 480,
} as const;

export function RecordingsPage() {
  const recordings = useRecordings();
  const items = Array.isArray(recordings.data?.items)
    ? recordings.data.items
    : [];
  const active = items.filter((recording) =>
    isActiveRecordingState(recording.state),
  );

  return (
    <PageLayout
      title="录制"
      description="临时录制状态列表：状态、版本、清单计数与错误。"
    >
      <QueryStatus
        query={recordings}
        showError={recordings.data === undefined}
      />

      {active.length === 0 ? null : (
        <div
          className="attention-banner attention-banner--warning"
          role="status"
          data-testid="recording-active-banner"
        >
          进行中录制：
          {active
            .map((recording) => `${recording.id}（${recording.state}）`)
            .join('、')}
        </div>
      )}

      <PageSection title="录制列表">
        <DataTable<RecordingStatus>
          rowKey="id"
          columns={RECORDING_COLUMNS}
          data={items}
          loading={recordings.isLoading}
          error={recordings.data === undefined ? recordings.error : null}
          empty="当前没有录制"
          virtualized
          scroll={RECORDING_TABLE_SCROLL}
        />
      </PageSection>
    </PageLayout>
  );
}
