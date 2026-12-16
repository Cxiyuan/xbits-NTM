import { Button, DatePicker, Drawer, Form, Input, Message, Select } from '@arco-design/web-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ApiError, networkApiError } from '../api/errors';
import {
  fetchFilterDetail,
  filterDetailQueryKey,
  useFilters,
} from '../api/queries';
import {
  API_PATHS,
  type FilterDetail,
  type RecordingLimit,
  type RecordingRequest,
  type RecordingStatus,
} from '../api/types';
import {
  useWriteSubmission,
  type WriteSubmissionCallbacks,
} from '../api/useWriteSubmission';
import { writeRequestFingerprint } from '../api/write';
import {
  defaultEditorSpec,
  editorToSpec,
  specToEditor,
  type EditorFilterSpec,
} from '../filterSpec';
import { FilterSpecEditor } from './FilterSpecEditor';
import { WriteErrorBanner } from './WriteErrorBanner';

interface LimitsFormValues {
  readonly trigger?: unknown;
  readonly duration_seconds?: unknown;
  readonly ends_at?: unknown;
  readonly max_bytes?: unknown;
  readonly max_packets?: unknown;
  readonly snaplen?: unknown;
  readonly ttl_seconds?: unknown;
}

type EndMode = 'duration' | 'ends_at';

function parsePositiveInteger(
  raw: unknown,
  minimum = 1,
  maximum?: number,
): number | null {
  if (typeof raw === 'number') {
    if (!Number.isInteger(raw) || raw < minimum) {
      return null;
    }
    if (maximum !== undefined && raw > maximum) {
      return null;
    }
    return raw;
  }
  if (typeof raw !== 'string') {
    return null;
  }
  const text = raw.trim();
  if (!/^\d+$/.test(text)) {
    return null;
  }
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < minimum) {
    return null;
  }
  if (maximum !== undefined && value > maximum) {
    return null;
  }
  return value;
}

function parseEndsAt(raw: unknown): Date | null {
  if (raw instanceof Date) {
    return Number.isNaN(raw.getTime()) ? null : raw;
  }
  if (typeof raw !== 'string') {
    return null;
  }
  const text = raw.trim();
  if (text === '') {
    return null;
  }
  const normalized = text.includes('T') ? text : text.replace(' ', 'T');
  const parsed = new Date(normalized);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function isBlank(raw: unknown): boolean {
  return raw === undefined || raw === null || (typeof raw === 'string' && raw.trim() === '');
}

function validateOptionalInteger(
  raw: unknown,
  minimum: number,
  maximum: number | undefined,
  message: string,
): string | undefined {
  if (isBlank(raw)) {
    return undefined;
  }
  return parsePositiveInteger(raw, minimum, maximum) === null ? message : undefined;
}

export interface RecordingStartDrawerProps {
  readonly onClose: () => void;
  readonly onAccepted: (recordingId: string) => void;
}

export function RecordingStartDrawer({
  onClose,
  onAccepted,
}: RecordingStartDrawerProps) {
  const queryClient = useQueryClient();
  const filters = useFilters();
  const write = useWriteSubmission<RecordingStatus>();
  const [limitsForm] = Form.useForm();

  const [editorSpec, setEditorSpec] = useState<EditorFilterSpec>(() =>
    defaultEditorSpec(),
  );
  const [editorKey, setEditorKey] = useState(0);
  const [endMode, setEndMode] = useState<EndMode>('duration');

  const [selectedFilterId, setSelectedFilterId] = useState<string | null>(null);
  const [filterLoading, setFilterLoading] = useState(false);
  const [filterError, setFilterError] = useState<ApiError | null>(null);
  const filterSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      filterSeqRef.current += 1;
    };
  }, []);

  const loadFilterDetail = useCallback(
    async (filterId: string): Promise<void> => {
      filterSeqRef.current += 1;
      const seq = filterSeqRef.current;
      setFilterLoading(true);
      setFilterError(null);
      try {
        const detail = await queryClient.fetchQuery<FilterDetail>({
          queryKey: filterDetailQueryKey(filterId),
          queryFn: ({ signal }) => fetchFilterDetail(filterId, signal),
          staleTime: 0,
        });
        if (filterSeqRef.current !== seq) {
          return;
        }
        setEditorSpec(specToEditor(detail.spec));
        setEditorKey((key) => key + 1);
        setFilterLoading(false);
      } catch (cause) {
        if (filterSeqRef.current !== seq) {
          return;
        }
        setFilterLoading(false);
        setFilterError(cause instanceof ApiError ? cause : networkApiError(cause));
      }
    },
    [queryClient],
  );

  const resetForm = useCallback((): void => {
    limitsForm.resetFields();
    setEditorSpec(defaultEditorSpec());
    setEditorKey((key) => key + 1);
    setEndMode('duration');
    setSelectedFilterId(null);
    setFilterError(null);
    setFilterLoading(false);
    filterSeqRef.current += 1;
  }, [limitsForm]);

  const buildCallbacks = useCallback(
    (): WriteSubmissionCallbacks<RecordingStatus> => ({
      onSuccess: async (status) => {
        if (!mountedRef.current) {
          return;
        }
        resetForm();
        write.reset();
        onAccepted(status.id);
        Message.success('已受理');
        await queryClient.invalidateQueries({ queryKey: ['recordings'] });
      },
      onError: async (_error, info) => {
        if (!mountedRef.current || !info.refresh) {
          return;
        }
        await queryClient.invalidateQueries({ queryKey: ['recordings'] });
      },
    }),
    [onAccepted, queryClient, resetForm, write],
  );

  const buildRequest = useCallback(
    (values: LimitsFormValues): RecordingRequest | null => {
      const trigger = typeof values.trigger === 'string' ? values.trigger.trim() : '';
      if (trigger === '') {
        return null;
      }
      const ttlSeconds = parsePositiveInteger(values.ttl_seconds, 1);
      if (ttlSeconds === null) {
        return null;
      }
      let timing: { readonly duration_seconds: number } | { readonly ends_at: string };
      if (endMode === 'duration') {
        const duration = parsePositiveInteger(values.duration_seconds, 1, 600);
        if (duration === null) {
          return null;
        }
        timing = { duration_seconds: duration };
      } else {
        const endsAt = parseEndsAt(values.ends_at);
        if (endsAt === null) {
          return null;
        }
        timing = { ends_at: endsAt.toISOString() };
      }
      const maxBytes = isBlank(values.max_bytes)
        ? null
        : parsePositiveInteger(values.max_bytes, 1);
      const maxPackets = isBlank(values.max_packets)
        ? null
        : parsePositiveInteger(values.max_packets, 1);
      const snaplen = isBlank(values.snaplen)
        ? null
        : parsePositiveInteger(values.snaplen, 64, 262144);
      const limits: RecordingLimit = {
        mode: 'triggered',
        trigger,
        ttl_seconds: ttlSeconds,
        ...timing,
        ...(maxBytes === null ? {} : { max_bytes: maxBytes }),
        ...(maxPackets === null ? {} : { max_packets: maxPackets }),
        ...(snaplen === null ? {} : { snaplen }),
      };
      return {
        filter: editorToSpec(editorSpec),
        limits,
      };
    },
    [editorSpec, endMode],
  );

  const submitting = write.state.status === 'submitting';

  const handleSubmit = useCallback((): void => {
    if (submitting) {
      return;
    }
    void limitsForm
      .validate()
      .then((values: LimitsFormValues) => {
        const body = buildRequest(values);
        if (body === null) {
          return;
        }
        void write.submit(
          { method: 'POST', path: API_PATHS.recordings, body },
          buildCallbacks(),
        );
      })
      .catch(() => undefined);
  }, [buildCallbacks, buildRequest, limitsForm, submitting, write]);

  const handleRetry = useCallback((): void => {
    if (submitting) {
      return;
    }
    void limitsForm
      .validate()
      .then((values: LimitsFormValues) => {
        const body = buildRequest(values);
        if (body === null) {
          return;
        }
        const request = {
          method: 'POST' as const,
          path: API_PATHS.recordings,
          body,
        };
        const lastRequest = write.state.request;
        if (
          lastRequest !== null &&
          writeRequestFingerprint(lastRequest) === writeRequestFingerprint(request)
        ) {
          void write.retry(buildCallbacks());
        } else {
          void write.submit(request, buildCallbacks());
        }
      })
      .catch(() => undefined);
  }, [buildCallbacks, buildRequest, limitsForm, submitting, write]);

  const closeDrawer = useCallback((): void => {
    if (submitting) {
      return;
    }
    write.reset();
    resetForm();
    onClose();
  }, [onClose, resetForm, submitting, write]);

  const filterItems = Array.isArray(filters.data?.items) ? filters.data.items : [];
  const filterOptions = filterItems.map((filter) => ({
    value: filter.id,
    label: filter.id,
  }));
  const errorInfo = write.state.errorInfo;

  const footer = (
    <div className="recording-drawer__footer">
      <Button
        htmlType="button"
        disabled={submitting}
        onClick={closeDrawer}
        data-testid="recording-start-cancel"
      >
        取消
      </Button>
      <Button
        type="primary"
        htmlType="button"
        loading={submitting}
        disabled={submitting}
        onClick={handleSubmit}
        data-testid="recording-start-submit"
      >
        发起录制
      </Button>
    </div>
  );

  return (
    <Drawer
      visible
      width={720}
      placement="right"
      title="发起录制"
      footer={footer}
      closable={!submitting}
      maskClosable={false}
      focusLock={false}
      unmountOnExit
      onCancel={closeDrawer}
      wrapClassName="recording-start-drawer"
    >
      <div data-testid="recording-start-content">
        {errorInfo === null ? null : (
          <WriteErrorBanner
            info={errorInfo}
            feature="发起录制"
            testId="recording-write-error"
            retrying={submitting}
            onRetry={errorInfo.retryableSameKey ? handleRetry : undefined}
          />
        )}

        <section className="recording-start-section" data-testid="recording-load-filter-section">
          <div className="section-subtitle">从已有过滤器载入</div>
          <Select
            value={selectedFilterId ?? undefined}
            options={filterOptions}
            loading={filters.isLoading}
            allowClear
            placeholder="选择已有过滤器"
            disabled={submitting || filterLoading}
            onChange={(value) => {
              if (typeof value !== 'string' || value === '') {
                setSelectedFilterId(null);
                setFilterError(null);
                return;
              }
              setSelectedFilterId(value);
              void loadFilterDetail(value);
            }}
            data-testid="recording-load-filter-select"
          />
          {filterLoading ? (
            <div role="status" data-testid="recording-load-filter-loading">
              加载过滤器详情…
            </div>
          ) : null}
          {filterError === null ? null : (
            <div
              className="filter-detail-state text-critical"
              role="alert"
              data-testid="recording-load-filter-error"
            >
              <div>
                {filterError.code}: {filterError.message}
                {filterError.requestId === null
                  ? ''
                  : `（请求 ${filterError.requestId}）`}
              </div>
              <Button
                size="small"
                htmlType="button"
                disabled={submitting || selectedFilterId === null}
                onClick={() => {
                  if (selectedFilterId !== null) {
                    void loadFilterDetail(selectedFilterId);
                  }
                }}
                data-testid="recording-load-filter-retry"
              >
                重试
              </Button>
            </div>
          )}
          {filters.data === undefined && filters.error !== null ? (
            <div className="filter-detail-state text-critical" role="alert">
              过滤器列表不可用：{filters.error.code}: {filters.error.message}
              <Button
                size="small"
                htmlType="button"
                onClick={() => {
                  void filters.refetch();
                }}
                data-testid="recording-filter-list-retry"
              >
                重试
              </Button>
            </div>
          ) : null}
        </section>

        <section className="recording-start-section" data-testid="recording-filter-section">
          <div className="section-subtitle">filter</div>
          <FilterSpecEditor
            key={editorKey}
            value={editorSpec}
            onChange={(next) => setEditorSpec(next)}
            disabled={submitting}
            testIdPrefix="recording-filter"
          />
        </section>

        <section className="recording-start-section" data-testid="recording-limits-section">
          <div className="section-subtitle">limits</div>
          <Form
            form={limitsForm}
            layout="vertical"
            initialValues={{
              trigger: '',
              duration_seconds: '',
              ends_at: undefined,
              max_bytes: '',
              max_packets: '',
              snaplen: '',
              ttl_seconds: '',
            }}
            disabled={submitting}
            data-testid="recording-limits-form"
          >
            <Form.Item label="mode">
              <Input value="triggered" disabled data-testid="recording-mode" />
            </Form.Item>
            <Form.Item
              label="trigger"
              field="trigger"
              required
              rules={[
                {
                  validator: (value, callback) => {
                    const text = typeof value === 'string' ? value.trim() : '';
                    callback(text === '' ? 'trigger 必填' : undefined);
                  },
                },
              ]}
            >
              <Input placeholder="trigger" data-testid="recording-trigger" />
            </Form.Item>
            <Form.Item label="结束条件">
              <Select
                value={endMode}
                options={[
                  { value: 'duration', label: 'duration_seconds' },
                  { value: 'ends_at', label: 'ends_at' },
                ]}
                disabled={submitting}
                onChange={(value) => {
                  const next = value === 'ends_at' ? 'ends_at' : 'duration';
                  setEndMode(next);
                  limitsForm.setFieldsValue({
                    duration_seconds: undefined,
                    ends_at: undefined,
                  });
                }}
                data-testid="recording-end-mode"
              />
            </Form.Item>
            {endMode === 'duration' ? (
              <Form.Item
                label="duration_seconds（1–600）"
                field="duration_seconds"
                required
                rules={[
                  {
                    validator: (value, callback) => {
                      callback(
                        parsePositiveInteger(value, 1, 600) === null
                          ? 'duration_seconds 须为 1–600 的整数'
                          : undefined,
                      );
                    },
                  },
                ]}
              >
                <Input
                  inputMode="numeric"
                  placeholder="1–600"
                  data-testid="recording-duration-seconds"
                />
              </Form.Item>
            ) : (
              <Form.Item
                label="ends_at"
                field="ends_at"
                required
                rules={[
                  {
                    validator: (value, callback) => {
                      callback(
                        parseEndsAt(value) === null
                          ? 'ends_at 必填且须为有效时间'
                          : undefined,
                      );
                    },
                  },
                ]}
              >
                <DatePicker
                  showTime
                  format="YYYY-MM-DD HH:mm:ss"
                  placeholder="选择结束时间"
                  data-testid="recording-ends-at"
                />
              </Form.Item>
            )}
            <Form.Item
              label="max_bytes（可选）"
              field="max_bytes"
              rules={[
                {
                  validator: (value, callback) => {
                    callback(
                      validateOptionalInteger(
                        value,
                        1,
                        undefined,
                        'max_bytes 须为正整数',
                      ),
                    );
                  },
                },
              ]}
            >
              <Input inputMode="numeric" data-testid="recording-max-bytes" />
            </Form.Item>
            <Form.Item
              label="max_packets（可选）"
              field="max_packets"
              rules={[
                {
                  validator: (value, callback) => {
                    callback(
                      validateOptionalInteger(
                        value,
                        1,
                        undefined,
                        'max_packets 须为正整数',
                      ),
                    );
                  },
                },
              ]}
            >
              <Input inputMode="numeric" data-testid="recording-max-packets" />
            </Form.Item>
            <Form.Item
              label="snaplen（可选，64–262144）"
              field="snaplen"
              rules={[
                {
                  validator: (value, callback) => {
                    callback(
                      validateOptionalInteger(
                        value,
                        64,
                        262144,
                        'snaplen 须为 64–262144 的整数',
                      ),
                    );
                  },
                },
              ]}
            >
              <Input inputMode="numeric" data-testid="recording-snaplen" />
            </Form.Item>
            <Form.Item
              label="ttl_seconds"
              field="ttl_seconds"
              required
              rules={[
                {
                  validator: (value, callback) => {
                    callback(
                      parsePositiveInteger(value, 1) === null
                        ? 'ttl_seconds 须为正整数'
                        : undefined,
                    );
                  },
                },
              ]}
            >
              <Input inputMode="numeric" data-testid="recording-ttl-seconds" />
            </Form.Item>
          </Form>
        </section>
      </div>
    </Drawer>
  );
}
