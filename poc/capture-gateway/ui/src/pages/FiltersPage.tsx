import { Button, Drawer, Message } from '@arco-design/web-react';
import { createContext, useCallback, useContext, useMemo, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ApiError, isFilterValidationDetails, networkApiError } from '../api/errors';
import {
  fetchFilterDetail,
  filterDetailQueryKey,
  useFilters,
} from '../api/queries';
import {
  filterDetailPath,
  type FilterDetail,
  type FilterList,
  type FilterStatus,
} from '../api/types';
import {
  useWriteSubmission,
  type WriteSubmissionCallbacks,
} from '../api/useWriteSubmission';
import {
  writeRequestFingerprint,
  type WriteErrorInfo,
  type WriteRequest,
} from '../api/write';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { FilterApplyStateBadge } from '../components/FilterApplyStateBadge';
import {
  FilterSpecEditor,
  type FilterSpecEditorHandle,
} from '../components/FilterSpecEditor';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { UnknownValue } from '../components/UnknownValue';
import { WriteErrorBanner } from '../components/WriteErrorBanner';
import {
  defaultEditorSpec,
  diffFilterSpecs,
  editorToSpec,
  specToEditor,
  type EditorFilterSpec,
} from '../filterSpec';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';

function textOrUnknown(value: string | null | undefined): string {
  return typeof value === 'string' && value.trim() !== ''
    ? value
    : UNKNOWN_LABEL;
}

export function filterLastErrorText(value: string | null | undefined): string {
  return typeof value === 'string' && value.trim() !== '' ? value : '无';
}

export function filterHasPendingChanges(filter: FilterStatus): boolean {
  return (
    filter.desired_revision !== filter.applied_revision ||
    filter.desired_hash !== filter.applied_hash
  );
}

function isFilterPending(filter: FilterStatus): boolean {
  return filterHasPendingChanges(filter) || filter.apply_state === 'PENDING';
}

function abbreviateHash(hash: string): string {
  return hash.length > 24 ? `${hash.slice(0, 20)}…` : hash;
}

const FilterEditContext = createContext<{
  readonly onEdit: (filter: FilterStatus) => void;
}>({ onEdit: () => undefined });

function EditActionCell({ filter }: { readonly filter: FilterStatus }) {
  const { onEdit } = useContext(FilterEditContext);
  return (
    <Button
      size="small"
      data-testid={`edit-filter-${filter.id}`}
      onClick={() => onEdit(filter)}
    >
      编辑
    </Button>
  );
}

export const FILTER_COLUMNS: DataTableColumn<FilterStatus>[] = [
  {
    key: 'id',
    title: 'id',
    dataIndex: 'id',
    width: 180,
    fixed: 'left',
  },
  {
    key: 'revision',
    title: 'revision',
    width: 100,
    align: 'right',
    render: (_value, filter) => <UnknownValue value={filter.revision} />,
  },
  {
    key: 'desired_revision',
    title: 'desired_revision',
    width: 150,
    align: 'right',
    render: (_value, filter) => (
      <UnknownValue value={filter.desired_revision} />
    ),
  },
  {
    key: 'applied_revision',
    title: 'applied_revision',
    width: 150,
    align: 'right',
    render: (_value, filter) => (
      <UnknownValue value={filter.applied_revision} />
    ),
  },
  {
    key: 'version',
    title: 'version',
    width: 120,
    render: (_value, filter) => textOrUnknown(filter.version),
  },
  {
    key: 'hash',
    title: 'hash',
    width: 260,
    render: (_value, filter) => (
      <span className="hash-cell" data-testid={`filter-hash-${filter.id}`}>
        {textOrUnknown(filter.hash)}
      </span>
    ),
  },
  {
    key: 'desired_hash',
    title: 'desired_hash',
    width: 260,
    render: (_value, filter) => (
      <span
        className="hash-cell"
        data-testid={`filter-desired-hash-${filter.id}`}
      >
        {textOrUnknown(filter.desired_hash)}
      </span>
    ),
  },
  {
    key: 'applied_hash',
    title: 'applied_hash',
    width: 260,
    render: (_value, filter) => (
      <span
        className="hash-cell"
        data-testid={`filter-applied-hash-${filter.id}`}
      >
        {textOrUnknown(filter.applied_hash)}
      </span>
    ),
  },
  {
    key: 'apply_state',
    title: 'apply_state',
    width: 180,
    render: (_value, filter) => (
      <div
        className="filter-apply-state"
        data-testid={`filter-apply-${filter.id}`}
      >
        <FilterApplyStateBadge state={filter.apply_state} />
        {isFilterPending(filter) ? (
          <>
            {' '}
            <span
              className="state-badge state-badge--warning"
              data-testid={`filter-pending-${filter.id}`}
            >
              待应用
            </span>
          </>
        ) : null}
      </div>
    ),
  },
  {
    key: 'interface',
    title: 'interface',
    width: 120,
    render: (_value, filter) => (
      <span data-testid={`filter-interface-${filter.id}`}>
        {textOrUnknown(filter.interface)}
      </span>
    ),
  },
  {
    key: 'rules',
    title: 'rules',
    width: 90,
    align: 'right',
    render: (_value, filter) => (
      <span data-testid={`filter-rules-${filter.id}`}>
        <UnknownValue value={filter.rules} />
      </span>
    ),
  },
  {
    key: 'updated_at',
    title: 'updated_at',
    width: 200,
    render: (_value, filter) => formatTimestamp(filter.updated_at),
  },
  {
    key: 'applied_at',
    title: 'applied_at',
    width: 200,
    render: (_value, filter) => formatTimestamp(filter.applied_at),
  },
  {
    key: 'last_error',
    title: 'last_error',
    width: 260,
    render: (_value, filter) => {
      const text = filterLastErrorText(filter.last_error);
      return (
        <span
          className={text === '无' ? undefined : 'text-critical'}
          data-testid={`filter-last-error-${filter.id}`}
        >
          {text}
        </span>
      );
    },
  },
  {
    key: 'actions',
    title: '操作',
    width: 100,
    fixed: 'right',
    render: (_value, filter) => <EditActionCell filter={filter} />,
  },
];

export const FILTER_TABLE_WIDTH = FILTER_COLUMNS.reduce(
  (total, column) => total + (typeof column.width === 'number' ? column.width : 0),
  0,
);

export const FILTER_TABLE_SCROLL = { x: FILTER_TABLE_WIDTH, y: 480 } as const;

interface ConflictState {
  readonly kind: 'conflict' | 'precondition';
  readonly latest: FilterDetail;
  readonly previousRevision: number;
  readonly previousHash: string;
}

function DetailMeta({
  detail,
  onCopy,
}: {
  readonly detail: FilterDetail;
  readonly onCopy: (text: string, label: string) => void;
}) {
  const versions = [
    { label: 'hash', value: detail.hash },
    { label: 'desired_hash', value: detail.desired_hash },
    { label: 'applied_hash', value: detail.applied_hash },
  ];
  return (
    <div className="filter-drawer__meta" data-testid="filter-detail-meta">
      <dl className="detail-grid">
        <div>
          <dt>id</dt>
          <dd data-testid="filter-detail-id">{detail.id}</dd>
        </div>
        <div>
          <dt>apply_state</dt>
          <dd data-testid="filter-detail-apply-state">
            <FilterApplyStateBadge state={detail.apply_state} />
          </dd>
        </div>
        <div>
          <dt>desired_revision</dt>
          <dd data-testid="filter-detail-desired-revision">
            <UnknownValue value={detail.desired_revision} />
          </dd>
        </div>
        <div>
          <dt>applied_revision</dt>
          <dd data-testid="filter-detail-applied-revision">
            <UnknownValue value={detail.applied_revision} />
          </dd>
        </div>
      </dl>
      <div className="filter-hash-list">
        {versions.map((version) => {
          const text = textOrUnknown(version.value);
          return (
            <div key={version.label} className="filter-hash">
              <span>{version.label}：</span>
              <span
                title={text === UNKNOWN_LABEL ? undefined : text}
                data-testid={`filter-detail-${version.label}`}
              >
                {text === UNKNOWN_LABEL ? text : abbreviateHash(text)}
              </span>
              {text === UNKNOWN_LABEL ? null : (
                <Button
                  size="mini"
                  htmlType="button"
                  onClick={() => onCopy(text, version.label)}
                  data-testid={`filter-copy-${version.label}`}
                >
                  复制
                </Button>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function ConflictPanel({
  conflict,
  localSpec,
  onLoadServer,
  onKeepLocal,
}: {
  readonly conflict: ConflictState;
  readonly localSpec: EditorFilterSpec;
  readonly onLoadServer: () => void;
  readonly onKeepLocal: () => void;
}) {
  const serverSpec = useMemo(
    () => specToEditor(conflict.latest.spec),
    [conflict.latest.spec],
  );
  const diffRows = useMemo(
    () => diffFilterSpecs(serverSpec, localSpec),
    [serverSpec, localSpec],
  );
  return (
    <section className="filter-conflict" data-testid="filter-conflict">
      <div className="filter-conflict__title">
        {conflict.kind === 'precondition'
          ? '配置已被修改，请刷新后重试'
          : '配置已变更'}
      </div>
      <div data-testid="filter-conflict-revision">
        desired_revision：{conflict.previousRevision} → {conflict.latest.desired_revision}
      </div>
      <div className="filter-conflict__hash">
        desired_hash：{abbreviateHash(textOrUnknown(conflict.previousHash))} →{' '}
        {abbreviateHash(textOrUnknown(conflict.latest.desired_hash))}
      </div>
      <div className="filter-conflict__actions">
        <Button
          size="small"
          htmlType="button"
          onClick={onLoadServer}
          data-testid="filter-load-server"
        >
          载入服务端版本
        </Button>
        <Button
          size="small"
          htmlType="button"
          onClick={onKeepLocal}
          data-testid="filter-keep-local"
        >
          保留我的修改
        </Button>
      </div>
      {diffRows.length === 0 ? (
        <div data-testid="filter-diff-empty">规则内容无差异</div>
      ) : (
        <table className="filter-diff-table" data-testid="filter-diff">
          <thead>
            <tr>
              <th>变更点</th>
              <th>服务端最新</th>
              <th>本地修改</th>
            </tr>
          </thead>
          <tbody>
            {diffRows.map((row) => (
              <tr key={row.key} data-testid={`filter-diff-${row.key}`}>
                <td>{row.label}</td>
                <td>{row.server}</td>
                <td>{row.local}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function FiltersPage() {
  const filters = useFilters();
  const queryClient = useQueryClient();
  const write = useWriteSubmission<FilterStatus>();
  const editorRef = useRef<FilterSpecEditorHandle | null>(null);
  const requestSeqRef = useRef(0);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [detail, setDetail] = useState<FilterDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<Error | null>(null);
  const [editorSpec, setEditorSpec] = useState<EditorFilterSpec | null>(null);
  const [editorKey, setEditorKey] = useState(0);
  const [conflict, setConflict] = useState<ConflictState | null>(null);

  const filtersItems = Array.isArray(filters.data?.items) ? filters.data.items : [];
  const errored = filtersItems.filter(
    (filter) => filterLastErrorText(filter.last_error) !== '无',
  );

  const refreshList = useCallback(
    () => queryClient.invalidateQueries({ queryKey: ['filters'] }).then(() => undefined),
    [queryClient],
  );

  const loadDetail = useCallback(
    async (filterId: string, requestSeq: number): Promise<void> => {
      setDetailLoading(true);
      setDetailError(null);
      try {
        const loaded = await queryClient.fetchQuery<FilterDetail>({
          queryKey: filterDetailQueryKey(filterId),
          queryFn: ({ signal }) => fetchFilterDetail(filterId, signal),
          staleTime: 0,
        });
        if (requestSeqRef.current !== requestSeq) {
          return;
        }
        setDetail(loaded);
        setEditorSpec(specToEditor(loaded.spec));
        setEditorKey((key) => key + 1);
        setDetailLoading(false);
      } catch (cause) {
        if (requestSeqRef.current !== requestSeq) {
          return;
        }
        setDetailLoading(false);
        setDetailError(cause instanceof ApiError ? cause : networkApiError(cause));
      }
    },
    [queryClient],
  );

  const openEditor = useCallback(
    (filter: FilterStatus): void => {
      requestSeqRef.current += 1;
      const seq = requestSeqRef.current;
      setDrawerOpen(true);
      setActiveId(filter.id);
      setDetail(null);
      setEditorSpec(null);
      setDetailError(null);
      setConflict(null);
      write.reset();
      void loadDetail(filter.id, seq);
    },
    [loadDetail, write],
  );

  const retryDetail = useCallback((): void => {
    if (activeId === null) {
      return;
    }
    requestSeqRef.current += 1;
    void loadDetail(activeId, requestSeqRef.current);
  }, [activeId, loadDetail]);

  const closeDrawer = useCallback((): void => {
    if (write.state.status === 'submitting') {
      return;
    }
    requestSeqRef.current += 1;
    setDrawerOpen(false);
    setConflict(null);
    setDetailError(null);
    write.reset();
  }, [write]);

  const copyText = useCallback(async (text: string, label: string): Promise<void> => {
    try {
      const clipboard = globalThis.navigator?.clipboard;
      if (clipboard === undefined || typeof clipboard.writeText !== 'function') {
        throw new Error('clipboard unavailable');
      }
      await clipboard.writeText(text);
      Message.success(`已复制 ${label}`);
    } catch {
      Message.error('复制失败');
    }
  }, []);

  const applyFilterStatusToCache = useCallback(
    (status: FilterStatus): void => {
      queryClient.setQueryData<FilterList>(['filters'], (current) => {
        if (current === undefined || !Array.isArray(current.items)) {
          return current;
        }
        if (!current.items.some((item) => item.id === status.id)) {
          return current;
        }
        return {
          ...current,
          items: current.items.map((item) =>
            item.id === status.id ? status : item,
          ),
        };
      });
    },
    [queryClient],
  );

  const fetchLatestDetail = useCallback(
    async (filterId: string): Promise<FilterDetail | null> => {
      try {
        return await queryClient.fetchQuery<FilterDetail>({
          queryKey: filterDetailQueryKey(filterId),
          queryFn: ({ signal }) => fetchFilterDetail(filterId, signal),
          staleTime: 0,
        });
      } catch {
        return null;
      }
    },
    [queryClient],
  );

  const handleWriteError = useCallback(
    async (
      filterId: string,
      submittedDetail: FilterDetail,
      info: WriteErrorInfo,
    ): Promise<void> => {
      if (info.kind === 'validation') {
        const details = info.details;
        if (
          isFilterValidationDetails(details) &&
          editorRef.current?.focusField(details.rule_index, details.field) === true
        ) {
          return;
        }
        editorRef.current?.focusRules();
        return;
      }
      if (info.kind === 'idempotency_conflict') {
        const [latest] = await Promise.all([
          fetchLatestDetail(filterId),
          refreshList(),
        ]);
        if (latest !== null) {
          setDetail(latest);
        }
        return;
      }
      if (info.kind === 'conflict' || info.kind === 'precondition_failed') {
        const [latest] = await Promise.all([
          fetchLatestDetail(filterId),
          refreshList(),
        ]);
        if (latest !== null) {
          setConflict({
            kind:
              info.kind === 'precondition_failed' ? 'precondition' : 'conflict',
            latest,
            previousRevision: submittedDetail.desired_revision,
            previousHash: submittedDetail.desired_hash,
          });
        }
        return;
      }
      if (info.refresh) {
        await refreshList();
      }
    },
    [fetchLatestDetail, refreshList],
  );

  const buildCallbacks = useCallback(
    (
      filterId: string,
      submittedDetail: FilterDetail,
    ): WriteSubmissionCallbacks<FilterStatus> => ({
      onSuccess: async (status) => {
        applyFilterStatusToCache(status);
        await refreshList();
        Message.success('已应用');
        setDrawerOpen(false);
        setConflict(null);
        setDetailError(null);
        write.reset();
      },
      onError: async (_error, info) => {
        await handleWriteError(filterId, submittedDetail, info);
      },
    }),
    [applyFilterStatusToCache, handleWriteError, refreshList, write],
  );

  const buildRequest = useCallback((): WriteRequest | null => {
    if (activeId === null || detail === null || editorSpec === null) {
      return null;
    }
    return {
      method: 'PUT',
      path: filterDetailPath(activeId),
      body: editorToSpec(editorSpec),
      ifMatch: String(detail.desired_revision),
    };
  }, [activeId, detail, editorSpec]);

  const handleSave = useCallback((): void => {
    if (
      activeId === null ||
      detail === null ||
      editorSpec === null ||
      conflict !== null ||
      write.state.status === 'submitting'
    ) {
      return;
    }
    const request = buildRequest();
    if (request === null) {
      return;
    }
    void write.submit(request, buildCallbacks(activeId, detail));
  }, [activeId, buildCallbacks, buildRequest, conflict, detail, editorSpec, write]);

  const handleRetry = useCallback((): void => {
    if (activeId === null || detail === null || editorSpec === null) {
      return;
    }
    const request = buildRequest();
    if (request === null) {
      return;
    }
    const callbacks = buildCallbacks(activeId, detail);
    const lastRequest = write.state.request;
    if (
      lastRequest !== null &&
      writeRequestFingerprint(lastRequest) === writeRequestFingerprint(request)
    ) {
      void write.retry(callbacks);
    } else {
      void write.submit(request, callbacks);
    }
  }, [activeId, buildCallbacks, buildRequest, detail, editorSpec, write]);

  const loadServerVersion = useCallback((): void => {
    if (conflict === null) {
      return;
    }
    setDetail(conflict.latest);
    setEditorSpec(specToEditor(conflict.latest.spec));
    setEditorKey((key) => key + 1);
    setConflict(null);
    write.reset();
  }, [conflict, write]);

  const keepLocalChanges = useCallback((): void => {
    if (conflict === null) {
      return;
    }
    setDetail(conflict.latest);
    setConflict(null);
    write.reset();
  }, [conflict, write]);

  const errorInfo = write.state.errorInfo;
  const shownError: WriteErrorInfo | null =
    errorInfo === null ||
    (conflict !== null &&
      (errorInfo.kind === 'conflict' ||
        errorInfo.kind === 'precondition_failed'))
      ? null
      : errorInfo;
  const submitting = write.state.status === 'submitting';
  const localSpecForDiff = editorSpec ?? defaultEditorSpec();

  const footer = (
    <div className="filter-drawer__footer">
      <Button
        htmlType="button"
        disabled={submitting}
        onClick={closeDrawer}
        data-testid="filter-cancel"
      >
        取消
      </Button>
      <Button
        type="primary"
        htmlType="button"
        loading={submitting}
        disabled={
          detail === null ||
          editorSpec === null ||
          conflict !== null ||
          detailLoading
        }
        onClick={handleSave}
        data-testid="filter-save"
      >
        保存并应用
      </Button>
    </div>
  );

  return (
    <PageLayout title="过滤器">
      <QueryStatus query={filters} showError={filters.data === undefined} />

      {errored.length === 0 ? null : (
        <div
          className="attention-banner text-critical"
          role="alert"
          data-testid="filter-error-banner"
        >
          最近错误：
          {errored
            .map(
              (filter) =>
                `${filter.id}（${filterLastErrorText(filter.last_error)}）`,
            )
            .join('、')}
        </div>
      )}

      <PageSection title="规则列表">
        <FilterEditContext.Provider value={{ onEdit: openEditor }}>
          <DataTable<FilterStatus>
            rowKey="id"
            columns={FILTER_COLUMNS}
            data={filtersItems}
            loading={filters.isLoading}
            error={filters.data === undefined ? filters.error : null}
            empty="当前没有过滤器"
            virtualized
            scroll={FILTER_TABLE_SCROLL}
          />
        </FilterEditContext.Provider>
      </PageSection>

      <Drawer
        visible={drawerOpen}
        width={720}
        title={activeId === null ? '编辑过滤器' : `编辑过滤器 ${activeId}`}
        footer={footer}
        closable={!submitting}
        maskClosable={false}
        focusLock={false}
        unmountOnExit
        onCancel={closeDrawer}
        wrapClassName="filter-drawer"
      >
        <div data-testid="filter-drawer-content">
          {detailLoading ? (
            <div role="status" data-testid="filter-detail-loading">
              加载中…
            </div>
          ) : null}
          {detailError === null ? null : (
            <div
              className="filter-detail-state text-critical"
              role="alert"
              data-testid="filter-detail-error"
            >
              <div>
                {detailError instanceof ApiError
                  ? `${detailError.code}: ${detailError.message}${
                      detailError.requestId === null
                        ? ''
                        : `（请求 ${detailError.requestId}）`
                    }`
                  : detailError.message}
              </div>
              <Button
                size="small"
                htmlType="button"
                onClick={retryDetail}
                data-testid="filter-detail-retry"
              >
                重试
              </Button>
            </div>
          )}
          {shownError === null ? null : (
            <WriteErrorBanner
              info={shownError}
              feature="编辑过滤器"
              testId="filter-write-error"
              retrying={submitting}
              onRetry={
                shownError.retryableSameKey ? handleRetry : undefined
              }
            />
          )}
          {conflict === null ? null : (
            <ConflictPanel
              conflict={conflict}
              localSpec={localSpecForDiff}
              onLoadServer={loadServerVersion}
              onKeepLocal={keepLocalChanges}
            />
          )}
          {detail === null ? null : (
            <DetailMeta detail={detail} onCopy={(text, label) => void copyText(text, label)} />
          )}
          {detail !== null && editorSpec !== null ? (
            <FilterSpecEditor
              key={editorKey}
              value={editorSpec}
              onChange={(next) => {
                setEditorSpec(next);
              }}
              disabled={submitting}
              ref={editorRef}
            />
          ) : null}
        </div>
      </Drawer>
    </PageLayout>
  );
}
