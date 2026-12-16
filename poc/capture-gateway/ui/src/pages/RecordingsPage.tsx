import { Button } from '@arco-design/web-react';
import { createContext, useCallback, useContext, useState } from 'react';
import type { MouseEvent } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { CapabilityUnavailable } from '../components/CapabilityUnavailable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { RecordingDetailDrawer } from '../components/RecordingDetailDrawer';
import { RecordingStartDrawer } from '../components/RecordingStartDrawer';
import { RecordingStateBadge } from '../components/RecordingStateBadge';
import { UnknownValue } from '../components/UnknownValue';
import { UploadStateBadge } from '../components/UploadStateBadge';
import { WriteErrorBanner } from '../components/WriteErrorBanner';
import { useCapabilities, useRecordings } from '../api/queries';
import type { RecordingStatus, RecordingUploadStatus } from '../api/types';
import { useRecordingDownload } from '../api/useRecordingDownload';
import { formatTimestamp } from '../format';
import { formatRecordingReason, isActiveRecordingState } from '../recording';

export function recordingErrorText(value: string | null | undefined): string {
  return formatRecordingReason(value);
}

interface RecordingRowContextValue {
  readonly highlightId: string | null;
  readonly downloadingId: string | null;
  readonly openDetail: (recordingId: string) => void;
  readonly downloadArtifact: (recordingId: string) => void;
}

const RecordingRowContext = createContext<RecordingRowContextValue>({
  highlightId: null,
  downloadingId: null,
  openDetail: () => undefined,
  downloadArtifact: () => undefined,
});

function RecordingIdCell({ recording }: { readonly recording: RecordingStatus }) {
  const { highlightId } = useContext(RecordingRowContext);
  const highlighted = highlightId === recording.id;
  return (
    <span
      className={
        highlighted
          ? 'recording-id-cell recording-id-cell--highlight'
          : 'recording-id-cell'
      }
      data-testid={`recording-id-${recording.id}`}
      data-highlighted={highlighted ? 'true' : 'false'}
    >
      {recording.id}
    </span>
  );
}

function UploadStatusCell({
  recording,
}: {
  readonly recording: RecordingStatus;
}) {
  const upload: RecordingUploadStatus | null | undefined = recording.upload;
  if (upload === undefined) {
    return (
      <span
        className="unknown-value"
        data-testid={`recording-upload-${recording.id}`}
        data-upload-state="missing"
      >
        未提供
      </span>
    );
  }
  if (upload === null) {
    return (
      <span
        className="unknown-value"
        data-testid={`recording-upload-${recording.id}`}
        data-upload-state="null"
      >
        未知
      </span>
    );
  }
  return (
    <span data-testid={`recording-upload-${recording.id}`}>
      <UploadStateBadge state={upload.state} />
    </span>
  );
}

function RecordingActionCell({ recording }: { readonly recording: RecordingStatus }) {
  const { downloadingId, openDetail, downloadArtifact } =
    useContext(RecordingRowContext);
  const canDownload =
    recording.artifact?.available === true &&
    recording.manifest?.complete === true;
  return (
    <div className="recording-actions">
      <Button
        size="small"
        htmlType="button"
        onClick={(event) => {
          event.stopPropagation();
          openDetail(recording.id);
        }}
        data-testid={`recording-detail-${recording.id}`}
      >
        详情
      </Button>
      {canDownload ? (
        <Button
          size="small"
          htmlType="button"
          loading={downloadingId === recording.id}
          onClick={(event) => {
            event.stopPropagation();
            downloadArtifact(recording.id);
          }}
          data-testid={`download-recording-${recording.id}`}
        >
          下载产物
        </Button>
      ) : null}
    </div>
  );
}

export const RECORDING_COLUMNS: DataTableColumn<RecordingStatus>[] = [
  {
    key: 'id',
    title: 'id',
    width: 240,
    fixed: 'left',
    render: (_value, recording) => <RecordingIdCell recording={recording} />,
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
    key: 'upload.state',
    title: '上传状态',
    width: 170,
    render: (_value, recording) => <UploadStatusCell recording={recording} />,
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
          title={
            typeof recording.error === 'string' && recording.error.trim() !== ''
              ? recording.error
              : undefined
          }
        >
          {text}
        </span>
      );
    },
  },
  {
    key: 'actions',
    title: '操作',
    width: 240,
    fixed: 'right',
    render: (_value, recording) => (
      <RecordingActionCell recording={recording} />
    ),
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

function findRowKey(target: EventTarget | null): string | null {
  if (!(target instanceof HTMLElement)) {
    return null;
  }
  const row = target.closest<HTMLElement>('[data-row-key]');
  return row?.dataset.rowKey ?? null;
}

function isInteractiveTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  return target.closest('button, a, input, label, .arco-checkbox') !== null;
}

export function RecordingsPage() {
  const queryClient = useQueryClient();
  const recordings = useRecordings();
  const capabilities = useCapabilities();
  const [startOpen, setStartOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [highlightId, setHighlightId] = useState<string | null>(null);

  const recordingCapability = capabilities.data?.recording;

  const handleDownloadNotFound = useCallback(async (): Promise<void> => {
    await queryClient.invalidateQueries({ queryKey: ['recordings'] });
  }, [queryClient]);
  const download = useRecordingDownload(handleDownloadNotFound);

  const openDetail = useCallback((recordingId: string): void => {
    setSelectedId(recordingId);
  }, []);

  const downloadArtifact = useCallback(
    (recordingId: string): void => {
      void download.download(recordingId);
    },
    [download],
  );

  const handleRowClick = useCallback(
    (event: MouseEvent<HTMLDivElement>): void => {
      if (isInteractiveTarget(event.target)) {
        return;
      }
      const key = findRowKey(event.target);
      if (key !== null) {
        setSelectedId(key);
      }
    },
    [],
  );

  const handleAccepted = useCallback((recordingId: string): void => {
    setStartOpen(false);
    setHighlightId(recordingId);
  }, []);

  const items = Array.isArray(recordings.data?.items)
    ? recordings.data.items
    : [];
  const active = items.filter((recording) =>
    isActiveRecordingState(recording.state),
  );

  let headerAction = null;
  if (recordingCapability !== undefined) {
    if (recordingCapability.available === true) {
      headerAction = (
        <Button
          type="primary"
          htmlType="button"
          onClick={() => setStartOpen(true)}
          data-testid="recording-start-open"
        >
          发起录制
        </Button>
      );
    } else {
      const rawReason = recordingCapability.reason;
      headerAction = (
        <div
          className="recording-start-action"
          data-testid="recording-start-action"
          data-capability-available="false"
          data-raw-reason={typeof rawReason === 'string' ? rawReason : undefined}
          title={
            typeof rawReason === 'string' && rawReason.trim() !== ''
              ? rawReason
              : undefined
          }
        >
          <CapabilityUnavailable
            feature="发起录制"
            detail={
              typeof rawReason === 'string' && rawReason.trim() !== ''
                ? formatRecordingReason(rawReason)
                : '未提供原因'
            }
          />
        </div>
      );
    }
  }

  return (
    <PageLayout title="临时录制" action={headerAction}>
      <QueryStatus
        query={recordings}
        showError={recordings.data === undefined}
      />

      {download.error === null ? null : (
        <WriteErrorBanner
          info={download.error}
          feature="下载产物"
          testId="recording-list-download-error"
        />
      )}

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
        <RecordingRowContext.Provider
          value={{
            highlightId,
            downloadingId: download.downloadingId,
            openDetail,
            downloadArtifact,
          }}
        >
          <div
            className="recordings-table-wrap"
            onClick={handleRowClick}
            data-testid="recordings-table-wrap"
          >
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
          </div>
        </RecordingRowContext.Provider>
      </PageSection>

      {startOpen ? (
        <RecordingStartDrawer
          onClose={() => setStartOpen(false)}
          onAccepted={handleAccepted}
        />
      ) : null}

      {selectedId === null ? null : (
        <RecordingDetailDrawer
          recordingId={selectedId}
          onClose={() => setSelectedId(null)}
        />
      )}
    </PageLayout>
  );
}
