import { Button, Drawer, Message, Progress, Steps } from '@arco-design/web-react';
import { useCallback, useEffect } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import {
  recordingDetailQueryKey,
  useRecordingDetail,
} from '../api/queries';
import {
  recordingStopPath,
  type RecordingManifest,
  type RecordingStatus,
  type RecordingUploadStatus,
  type UploadSegmentStatus,
} from '../api/types';
import { useRecordingDownload } from '../api/useRecordingDownload';
import { useWriteSubmission } from '../api/useWriteSubmission';
import {
  writeRequestFingerprint,
  type WriteErrorInfo,
  type WriteRequest,
} from '../api/write';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';
import { isActiveRecordingState, isRecordingState, formatRecordingReason } from '../recording';
import { DataTable, type DataTableColumn } from './DataTable';
import { QueryStatus } from './QueryStatus';
import { RecordingStateBadge } from './RecordingStateBadge';
import { UnknownValue } from './UnknownValue';
import { UploadStateBadge } from './UploadStateBadge';
import { WriteErrorBanner } from './WriteErrorBanner';

function textOrUnknown(value: string | null | undefined): string {
  return typeof value === 'string' && value.trim() !== ''
    ? value
    : UNKNOWN_LABEL;
}

function booleanOrUnknown(value: boolean | null | undefined): string {
  if (value === null || value === undefined) {
    return UNKNOWN_LABEL;
  }
  return value ? '是' : '否';
}

function errorText(value: string | null | undefined): string {
  return formatRecordingReason(value);
}

function uploadAbsentText(upload: RecordingStatus['upload']): string {
  return upload === undefined ? '未提供' : UNKNOWN_LABEL;
}

export const SEGMENT_COLUMNS: DataTableColumn<UploadSegmentStatus>[] = [
  {
    key: 'segment_seq',
    title: 'segment_seq',
    width: 130,
    fixed: 'left',
    render: (_value, segment) => <UnknownValue value={segment.segment_seq} />,
  },
  {
    key: 'state',
    title: 'state',
    width: 150,
    render: (_value, segment) => <UploadStateBadge state={segment.state} />,
  },
  {
    key: 'bytes_total',
    title: 'bytes_total',
    width: 140,
    align: 'right',
    render: (_value, segment) => <UnknownValue value={segment.bytes_total} />,
  },
  {
    key: 'bytes_confirmed',
    title: 'bytes_confirmed',
    width: 160,
    align: 'right',
    render: (_value, segment) => <UnknownValue value={segment.bytes_confirmed} />,
  },
  {
    key: 'current_rate_bytes_per_second',
    title: 'current_rate_bytes_per_second',
    width: 220,
    align: 'right',
    render: (_value, segment) => (
      <UnknownValue value={segment.current_rate_bytes_per_second} />
    ),
  },
  {
    key: 'client_sha256',
    title: 'client_sha256',
    width: 260,
    render: (_value, segment) => textOrUnknown(segment.client_sha256),
  },
  {
    key: 'remote_checksum',
    title: 'remote_checksum',
    width: 260,
    render: (_value, segment) => textOrUnknown(segment.remote_checksum),
  },
  {
    key: 'remote_object_id',
    title: 'remote_object_id',
    width: 260,
    render: (_value, segment) => textOrUnknown(segment.remote_object_id),
  },
  {
    key: 'attempts',
    title: 'attempts',
    width: 110,
    align: 'right',
    render: (_value, segment) => <UnknownValue value={segment.attempts} />,
  },
  {
    key: 'next_retry_at',
    title: 'next_retry_at',
    width: 220,
    render: (_value, segment) => formatTimestamp(segment.next_retry_at),
  },
  {
    key: 'last_error_code',
    title: 'last_error_code',
    width: 190,
    render: (_value, segment) => textOrUnknown(segment.last_error_code),
  },
];

export const SEGMENT_TABLE_WIDTH = SEGMENT_COLUMNS.reduce(
  (total, column) => total + (typeof column.width === 'number' ? column.width : 0),
  0,
);

const SEGMENT_TABLE_SCROLL = { x: SEGMENT_TABLE_WIDTH, y: 240 } as const;

const FLOW_STEPS = [
  'REQUESTED',
  'ARMING',
  'ACTIVE',
  'FINALIZING',
  'COMPLETED',
] as const;

function RecordingSteps({
  state,
  error,
}: {
  readonly state: string | null | undefined;
  readonly error: string | null | undefined;
}) {
  if (!isRecordingState(state)) {
    return (
      <div data-testid="recording-steps">
        <Steps direction="vertical" current={1} status="wait">
          <Steps.Step title={UNKNOWN_LABEL} />
        </Steps>
      </div>
    );
  }
  if (state === 'FAILED' || state === 'EXPIRED' || state === 'CANCELLED') {
    return (
      <div data-testid="recording-steps">
        <Steps direction="vertical" current={1} status="error">
          <Steps.Step title={state} description={errorText(error)} status="error" />
        </Steps>
      </div>
    );
  }
  const index = FLOW_STEPS.indexOf(state);
  const current = index >= 0 ? index + 1 : 1;
  return (
    <div data-testid="recording-steps">
      <Steps
        direction="vertical"
        current={current}
        status={state === 'COMPLETED' ? 'finish' : 'process'}
      >
        {FLOW_STEPS.map((step) => (
          <Steps.Step key={step} title={step} />
        ))}
      </Steps>
    </div>
  );
}

function ManifestSection({ manifest }: { readonly manifest: RecordingManifest | null | undefined }) {
  return (
    <section className="recording-detail-section" data-testid="recording-manifest">
      <div className="section-subtitle">manifest</div>
      {manifest === null || manifest === undefined ? (
        <div className="text-muted" data-testid="recording-manifest-missing">
          清单未生成
        </div>
      ) : (
        <dl className="detail-grid">
          <div>
            <dt>artifact</dt>
            <dd data-testid="manifest-artifact">{textOrUnknown(manifest.artifact)}</dd>
          </div>
          <div>
            <dt>format</dt>
            <dd data-testid="manifest-format">{textOrUnknown(manifest.format)}</dd>
          </div>
          <div>
            <dt>bytes</dt>
            <dd data-testid="manifest-bytes">
              <UnknownValue value={manifest.bytes} />
            </dd>
          </div>
          <div>
            <dt>packets</dt>
            <dd data-testid="manifest-packets">
              <UnknownValue value={manifest.packets} />
            </dd>
          </div>
          <div>
            <dt>first_packet</dt>
            <dd data-testid="manifest-first-packet">
              {formatTimestamp(manifest.first_packet)}
            </dd>
          </div>
          <div>
            <dt>last_packet</dt>
            <dd data-testid="manifest-last-packet">
              {formatTimestamp(manifest.last_packet)}
            </dd>
          </div>
          <div>
            <dt>checksum.algorithm</dt>
            <dd data-testid="manifest-checksum-algorithm">
              {textOrUnknown(manifest.checksum?.algorithm)}
            </dd>
          </div>
          <div>
            <dt>checksum.value</dt>
            <dd data-testid="manifest-checksum-value">
              {textOrUnknown(manifest.checksum?.value)}
            </dd>
          </div>
          <div>
            <dt>complete</dt>
            <dd data-testid="manifest-complete">
              {booleanOrUnknown(manifest.complete)}
            </dd>
          </div>
        </dl>
      )}
    </section>
  );
}

function UploadSection({ upload }: { readonly upload: RecordingUploadStatus | null | undefined }) {
  if (upload === null || upload === undefined) {
    // 0.3.x does not emit `upload` and has no upload/segment endpoints; never
    // default to NOT_CONFIGURED or fabricate bytes/progress/segments.
    return (
      <section className="recording-detail-section" data-testid="recording-upload">
        <div className="section-subtitle">upload</div>
        <div
          className="unknown-value"
          data-testid="recording-upload-missing"
          data-upload-state={upload === undefined ? 'missing' : 'null'}
        >
          {uploadAbsentText(upload)}
        </div>
      </section>
    );
  }
  const total = upload.bytes_total;
  const confirmed = upload.bytes_confirmed;
  const hasProgress =
    typeof total === 'number' &&
    Number.isFinite(total) &&
    total > 0 &&
    typeof confirmed === 'number' &&
    Number.isFinite(confirmed);
  const percent = hasProgress
    ? Math.min(100, Math.max(0, (confirmed / total) * 100))
    : null;
  const rawSegments = (upload as { readonly segments?: UploadSegmentStatus[] | null })
    .segments;
  const segments = Array.isArray(rawSegments) ? rawSegments : null;

  return (
    <section className="recording-detail-section" data-testid="recording-upload">
      <div className="section-subtitle">upload</div>
      <dl className="detail-grid">
        <div>
          <dt>state</dt>
          <dd data-testid="upload-state">
            <UploadStateBadge state={upload.state} />
          </dd>
        </div>
        <div>
          <dt>bytes_total</dt>
          <dd data-testid="upload-bytes-total">
            <UnknownValue value={upload.bytes_total} />
          </dd>
        </div>
        <div>
          <dt>bytes_confirmed</dt>
          <dd data-testid="upload-bytes-confirmed">
            <UnknownValue value={upload.bytes_confirmed} />
          </dd>
        </div>
        <div>
          <dt>backlog_bytes</dt>
          <dd data-testid="upload-backlog-bytes">
            <UnknownValue value={upload.backlog_bytes} />
          </dd>
        </div>
        <div>
          <dt>current_rate_bytes_per_second</dt>
          <dd data-testid="upload-rate">
            <UnknownValue value={upload.current_rate_bytes_per_second} />
          </dd>
        </div>
        <div>
          <dt>attempts</dt>
          <dd data-testid="upload-attempts">
            <UnknownValue value={upload.attempts} />
          </dd>
        </div>
        <div>
          <dt>next_retry_at</dt>
          <dd data-testid="upload-next-retry-at">
            {formatTimestamp(upload.next_retry_at)}
          </dd>
        </div>
        <div>
          <dt>last_error_code</dt>
          <dd data-testid="upload-last-error-code">
            {textOrUnknown(upload.last_error_code)}
          </dd>
        </div>
      </dl>
      {percent === null ? null : (
        <div className="recording-upload-progress" data-testid="recording-upload-progress">
          <Progress
            percent={Number(percent.toFixed(2))}
            size="small"
            formatText={(value) => `${Math.round(value)}%`}
          />
        </div>
      )}
      <div className="section-subtitle">segments</div>
      {segments === null ? (
        <span
          className="unknown-value"
          data-testid="upload-segments-missing"
          data-segments-state={rawSegments === undefined ? 'missing' : 'null'}
        >
          {rawSegments === undefined ? '未提供' : UNKNOWN_LABEL}
        </span>
      ) : (
        <DataTable<UploadSegmentStatus>
          rowKey={(segment) => String(segment.segment_seq)}
          columns={SEGMENT_COLUMNS}
          data={segments}
          empty="暂无分段"
          virtualized
          scroll={SEGMENT_TABLE_SCROLL}
        />
      )}
    </section>
  );
}

function DetailDownloadError({ info }: { readonly info: WriteErrorInfo }) {
  return (
    <WriteErrorBanner
      info={info}
      feature="下载产物"
      testId="recording-download-error"
    />
  );
}

export interface RecordingDetailDrawerProps {
  readonly recordingId: string;
  readonly onClose: () => void;
}

export function RecordingDetailDrawer({
  recordingId,
  onClose,
}: RecordingDetailDrawerProps) {
  const queryClient = useQueryClient();
  const detail = useRecordingDetail(recordingId);
  const recording = detail.data;
  const write = useWriteSubmission<RecordingStatus>();

  useEffect(
    () => () => {
      // Closing the Drawer must stop polling/requests: remove the cached
      // detail query and its observer so later global visibility refreshes
      // cannot fetch a closed recording.
      queryClient.removeQueries({
        queryKey: recordingDetailQueryKey(recordingId),
        exact: true,
      });
    },
    [queryClient, recordingId],
  );

  const resetStopWrite = write.reset;
  useEffect(() => {
    resetStopWrite();
  }, [recordingId, resetStopWrite]);

  const handleDownloadNotFound = useCallback(
    async (id: string): Promise<void> => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['recordings'] }),
        queryClient.invalidateQueries({ queryKey: recordingDetailQueryKey(id) }),
      ]);
    },
    [queryClient],
  );
  const download = useRecordingDownload(handleDownloadNotFound);

  const canStop = isActiveRecordingState(recording?.state);
  const submitting = write.state.status === 'submitting';

  const buildStopRequest = useCallback(
    (): WriteRequest => ({
      method: 'POST',
      path: recordingStopPath(recordingId),
    }),
    [recordingId],
  );

  const buildStopCallbacks = useCallback(
    () => ({
      onSuccess: async (status: RecordingStatus) => {
        queryClient.setQueryData(
          recordingDetailQueryKey(recordingId),
          status,
        );
        Message.success('已停止录制');
        write.reset();
        await queryClient.invalidateQueries({
          queryKey: ['recordings'],
          exact: true,
        });
      },
      onError: async (_error: unknown, info: WriteErrorInfo) => {
        if (info.refresh) {
          await queryClient.invalidateQueries({ queryKey: ['recordings'] });
        }
      },
    }),
    [queryClient, recordingId, write],
  );

  const handleStop = useCallback((): void => {
    if (write.state.status === 'submitting') {
      return;
    }
    void write.submit(buildStopRequest(), buildStopCallbacks());
  }, [buildStopCallbacks, buildStopRequest, write]);

  const handleStopRetry = useCallback((): void => {
    if (write.state.status === 'submitting') {
      return;
    }
    const request = buildStopRequest();
    const callbacks = buildStopCallbacks();
    const lastRequest = write.state.request;
    if (
      lastRequest !== null &&
      writeRequestFingerprint(lastRequest) === writeRequestFingerprint(request)
    ) {
      void write.retry(callbacks);
    } else {
      void write.submit(request, callbacks);
    }
  }, [buildStopCallbacks, buildStopRequest, write]);

  const closeDrawer = useCallback((): void => {
    if (write.state.status === 'submitting') {
      return;
    }
    write.reset();
    onClose();
  }, [onClose, write]);

  const artifact = recording?.artifact;
  const canDownload =
    artifact?.available === true && recording?.manifest?.complete === true;
  const errorInfo =
    download.error !== null && download.errorRecordingId === recordingId
      ? download.error
      : null;
  const stopErrorInfo = write.state.errorInfo;

  const footer = (
    <div className="recording-drawer__footer">
      {canStop ? (
        <Button
          type="primary"
          status="danger"
          htmlType="button"
          loading={submitting}
          disabled={submitting}
          onClick={handleStop}
          data-testid="recording-stop-submit"
        >
          停止录制
        </Button>
      ) : null}
      <Button
        htmlType="button"
        disabled={submitting}
        onClick={closeDrawer}
        data-testid="recording-detail-close"
      >
        关闭
      </Button>
    </div>
  );

  return (
    <Drawer
      visible
      width={720}
      placement="right"
      title={`录制详情 ${recordingId}`}
      footer={footer}
      closable={!submitting}
      maskClosable={false}
      focusLock={false}
      unmountOnExit
      onCancel={closeDrawer}
      wrapClassName="recording-detail-drawer"
    >
      <div data-testid="recording-detail-content">
        <QueryStatus query={detail} showError={false} />
        {recording === undefined && detail.error !== null ? (
          <div
            className="filter-detail-state text-critical"
            role="alert"
            data-testid="recording-detail-error"
          >
            <div>
              {detail.error.code}: {detail.error.message}
              {detail.error.requestId === null
                ? ''
                : `（请求 ${detail.error.requestId}）`}
            </div>
            <Button
              size="small"
              htmlType="button"
              onClick={() => {
                void detail.refetch();
              }}
              data-testid="recording-detail-retry"
            >
              重试
            </Button>
          </div>
        ) : null}
        {recording === undefined && detail.isLoading ? (
          <div role="status" data-testid="recording-detail-loading">
            加载中…
          </div>
        ) : null}
        {errorInfo === null ? null : <DetailDownloadError info={errorInfo} />}
        {stopErrorInfo === null ? null : (
          <WriteErrorBanner
            info={stopErrorInfo}
            feature="停止录制"
            testId="recording-stop-error"
            retrying={submitting}
            onRetry={
              stopErrorInfo.retryableSameKey ? handleStopRetry : undefined
            }
          />
        )}
        {recording === undefined ? null : (
          <div className="recording-detail">
            <dl className="detail-grid">
              <div>
                <dt>id</dt>
                <dd data-testid="recording-detail-id">{recording.id}</dd>
              </div>
              <div>
                <dt>state</dt>
                <dd data-testid="recording-detail-state">
                  <RecordingStateBadge state={recording.state} />
                </dd>
              </div>
              <div>
                <dt>updated_at</dt>
                <dd data-testid="recording-detail-updated-at">
                  {formatTimestamp(recording.updated_at)}
                </dd>
              </div>
              <div>
                <dt>error</dt>
                <dd
                  className={
                    errorText(recording.error) === '无' ? undefined : 'text-critical'
                  }
                  data-testid="recording-detail-error-text"
                  title={
                    typeof recording.error === 'string' &&
                    recording.error.trim() !== ''
                      ? recording.error
                      : undefined
                  }
                >
                  {errorText(recording.error)}
                </dd>
              </div>
            </dl>

            <section className="recording-detail-section" data-testid="recording-state-steps">
              <div className="section-subtitle">状态</div>
              <RecordingSteps state={recording.state} error={recording.error} />
            </section>

            <ManifestSection manifest={recording.manifest} />

            <section className="recording-detail-section" data-testid="recording-artifact">
              <div className="section-subtitle">artifact</div>
              {artifact === null || artifact === undefined ? (
                <div
                  className="unknown-value"
                  data-testid="recording-artifact-missing"
                  data-artifact-state={artifact === undefined ? 'missing' : 'null'}
                >
                  {UNKNOWN_LABEL}
                </div>
              ) : (
                <dl className="detail-grid">
                  <div>
                    <dt>available</dt>
                    <dd data-testid="artifact-available">
                      {booleanOrUnknown(artifact.available)}
                    </dd>
                  </div>
                  <div>
                    <dt>size_bytes</dt>
                    <dd data-testid="artifact-size-bytes">
                      <UnknownValue value={artifact.size_bytes} />
                    </dd>
                  </div>
                  <div>
                    <dt>sha256</dt>
                    <dd data-testid="artifact-sha256">
                      {textOrUnknown(artifact.sha256)}
                    </dd>
                  </div>
                  <div>
                    <dt>remote_state</dt>
                    <dd data-testid="artifact-remote-state">
                      <UploadStateBadge state={artifact.remote_state} />
                    </dd>
                  </div>
                </dl>
              )}
              {canDownload ? (
                <Button
                  size="small"
                  type="primary"
                  loading={download.downloadingId === recordingId}
                  onClick={() => {
                    void download.download(recordingId);
                  }}
                  data-testid={`detail-download-recording-${recordingId}`}
                >
                  下载产物
                </Button>
              ) : null}
            </section>

            <UploadSection upload={recording.upload} />
          </div>
        )}
      </div>
    </Drawer>
  );
}
