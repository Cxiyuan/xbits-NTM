import { Button } from '@arco-design/web-react';
import { useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { ApiError, networkApiError } from '../api/errors';
import {
  fetchSettings,
  fetchSettingsOperation,
  useSettings,
} from '../api/queries';
import type {
  ApplyMode,
  OperationError,
  PlatformIPState,
  ProbeConfigCategory,
  SettingsApplyOperation,
  SettingsApplyState,
  SettingsCategory,
  SettingsFieldState,
  SettingsSnapshot,
} from '../api/types';
import { API_PATHS } from '../api/types';
import { useWriteSubmission } from '../api/useWriteSubmission';
import { hasSettingsPermission } from '../auth/permissions';
import { useSession } from '../auth/useSession';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { SettingsEditDrawer } from '../components/SettingsEditDrawer';
import { SshMaintenanceSection } from '../components/SshMaintenanceSection';
import {
  ApplyModeBadge,
  PlatformHealthBadge,
  SettingsApplyStateBadge,
} from '../components/SettingsBadges';
import { UnknownValue } from '../components/UnknownValue';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';
import {
  PROBE_CATEGORIES,
  PROBE_FIELDS,
  booleanText,
  deriveCategoryApplyState,
  formatOperationError,
  formatSettingsValue,
  getSettingsPathValue,
  isPendingOperationState,
  isTerminalOperationState,
  platformDesiredDiffersFromApplied,
} from '../settings';

const OPERATION_POLL_DEADLINE_MS = 30_000;
const OPERATION_POLL_DELAYS_MS = [1_000, 2_000, 5_000] as const;
const OPERATION_POLL_STEADY_MS = 5_000;

function displayValue(value: unknown, uninitialized: boolean): string {
  if (value === null || value === undefined) {
    return uninitialized ? '未配置' : UNKNOWN_LABEL;
  }
  return formatSettingsValue(value);
}

function BooleanHonest({
  value,
  testId,
}: {
  readonly value: boolean | null | undefined;
  readonly testId?: string;
}) {
  const dataValue =
    value === null || value === undefined ? 'unknown' : value ? 'true' : 'false';
  return (
    <span
      className={value === null || value === undefined ? 'unknown-value' : 'known-value'}
      data-boolean={dataValue}
      data-testid={testId}
    >
      {booleanText(value)}
    </span>
  );
}

function FieldStateLastError({
  error,
}: {
  readonly error: OperationError | null | undefined;
}) {
  const text = formatOperationError(error);
  return (
    <span className={text === '无' ? undefined : 'text-critical'}>
      {text}
    </span>
  );
}

function SettingsMetaGrid({ children }: { readonly children: ReactNode }) {
  return <dl className="detail-grid settings-meta">{children}</dl>;
}

function MetaItem({
  label,
  children,
  testId,
}: {
  readonly label: string;
  readonly children: ReactNode;
  readonly testId?: string;
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd data-testid={testId}>{children}</dd>
    </div>
  );
}

function FieldStatesTable({
  category,
  fieldStates,
  showRestartPending,
  testId,
}: {
  readonly category: string;
  readonly fieldStates: readonly SettingsFieldState[];
  readonly showRestartPending?: boolean;
  readonly testId?: string;
}) {
  return (
    <table className="settings-table" data-testid={testId}>
      <thead>
        <tr>
          <th>field</th>
          <th>apply_mode</th>
          <th>apply_state</th>
          <th>last_error</th>
        </tr>
      </thead>
      <tbody>
        {fieldStates.map((fieldState) => {
          const restartPending =
            showRestartPending === true &&
            fieldState.apply_mode === 'RESTART' &&
            (fieldState.apply_state === 'PENDING' ||
              fieldState.apply_state === 'APPLYING');
          return (
            <tr
              key={`${category}-${fieldState.field}`}
              data-testid={`field-state-${category}-${fieldState.field}`}
              data-field={fieldState.field}
              data-apply-mode={fieldState.apply_mode}
              data-apply-state={fieldState.apply_state}
            >
              <td>{fieldState.field}</td>
              <td>
                <ApplyModeBadge mode={fieldState.apply_mode} />
              </td>
              <td>
                <SettingsApplyStateBadge state={fieldState.apply_state} />
                {restartPending ? (
                  <span
                    className="settings-restart-pending"
                    data-testid={`restart-pending-${category}-${fieldState.field}`}
                  >
                    等待重启
                  </span>
                ) : null}
              </td>
              <td>
                <FieldStateLastError error={fieldState.last_error} />
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function OperationPanel({
  operation,
  polling,
  timedOut,
  pollError,
  manualRefreshing,
  onManualRefresh,
}: {
  readonly operation: SettingsApplyOperation;
  readonly polling: boolean;
  readonly timedOut: boolean;
  readonly pollError: ApiError | null;
  readonly manualRefreshing: boolean;
  readonly onManualRefresh: () => void;
}) {
  const changedFields =
    operation.changed_fields.length === 0
      ? '空'
      : operation.changed_fields.join('、');
  const outcome =
    operation.state === 'APPLIED'
      ? { text: '已应用', failed: false }
      : operation.state === 'FAILED'
        ? {
            text:
              operation.last_error === null
                ? 'desired 已保存，未应用'
                : `desired 已保存，未应用：${operation.last_error.message}`,
            failed: true,
          }
        : null;
  return (
    <PageSection title="应用操作">
      <div
        className="settings-operation"
        data-testid="settings-operation"
        data-state={operation.state}
        data-operation-id={operation.operation_id}
      >
        <SettingsMetaGrid>
          <MetaItem label="operation_id" testId="settings-operation-id">
            {operation.operation_id}
          </MetaItem>
          <MetaItem label="category" testId="settings-operation-category">
            {operation.category}
          </MetaItem>
          <MetaItem label="state" testId="settings-operation-state">
            <SettingsApplyStateBadge state={operation.state} />
          </MetaItem>
          <MetaItem label="requires_restart" testId="settings-operation-requires-restart">
            <span data-boolean={operation.requires_restart ? 'true' : 'false'}>
              {booleanText(operation.requires_restart)}
            </span>
          </MetaItem>
          <MetaItem label="desired_revision" testId="settings-operation-desired-revision">
            <UnknownValue value={operation.desired_revision} />
          </MetaItem>
          <MetaItem label="changed_fields" testId="settings-operation-changed-fields">
            {changedFields}
          </MetaItem>
          <MetaItem label="created_at">{formatTimestamp(operation.created_at)}</MetaItem>
          <MetaItem label="updated_at">{formatTimestamp(operation.updated_at)}</MetaItem>
          <MetaItem label="last_error" testId="settings-operation-last-error">
            <FieldStateLastError error={operation.last_error} />
          </MetaItem>
        </SettingsMetaGrid>
        <div className="settings-operation__status">
          {outcome === null ? null : (
            <span
              className={outcome.failed ? 'text-critical' : undefined}
              role="status"
              data-testid="settings-operation-outcome"
              data-outcome={outcome.failed ? 'failed' : 'applied'}
            >
              {outcome.text}
            </span>
          )}
          {polling ? (
            <span data-testid="settings-operation-polling">轮询中</span>
          ) : null}
          {timedOut ? (
            <div
              className="attention-banner attention-banner--warning"
              role="status"
              data-testid="settings-operation-timeout"
            >
              轮询超时，状态未确认
            </div>
          ) : null}
          {pollError === null ? null : (
            <div
              className="query-error"
              role="alert"
              data-testid="settings-operation-poll-error"
            >
              {pollError.code}: {pollError.message}
              {pollError.requestId === null ? '' : `（请求 ${pollError.requestId}）`}
            </div>
          )}
          <Button
            size="small"
            htmlType="button"
            loading={manualRefreshing}
            disabled={manualRefreshing}
            onClick={onManualRefresh}
            data-testid="settings-operation-refresh"
          >
            手动刷新
          </Button>
        </div>
      </div>
    </PageSection>
  );
}

function categoryStateForSnapshot(
  snapshot: SettingsSnapshot,
  category: SettingsCategory,
) {
  return snapshot[category];
}

function ProbeFinalValue({
  desired,
  applied,
  fieldState,
  field,
  fallbackApplyMode,
  testId,
}: {
  readonly desired: unknown;
  readonly applied: unknown;
  readonly fieldState: SettingsFieldState | undefined;
  readonly field: string;
  readonly fallbackApplyMode: ApplyMode;
  readonly testId: string;
}) {
  const desiredRaw = getSettingsPathValue(desired, field);
  const appliedRaw = getSettingsPathValue(applied, field);
  const applyMode = fieldState?.apply_mode ?? fallbackApplyMode;
  const applyState: SettingsApplyState = fieldState?.apply_state ?? 'UNKNOWN';
  const pending =
    (desiredRaw !== undefined &&
      (appliedRaw === undefined || desiredRaw !== appliedRaw)) ||
    applyState === 'PENDING' ||
    applyState === 'APPLYING';
  const desiredText =
    desired === null || desired === undefined
      ? '未配置'
      : desiredRaw === undefined || desiredRaw === null
        ? UNKNOWN_LABEL
        : formatSettingsValue(desiredRaw);
  const appliedText =
    applied === null || applied === undefined
      ? '未配置'
      : appliedRaw === undefined || appliedRaw === null
        ? UNKNOWN_LABEL
        : formatSettingsValue(appliedRaw);
  const restartPending =
    applyMode === 'RESTART' &&
    (applyState === 'PENDING' || applyState === 'APPLYING');
  return (
    <tr
      data-testid={testId}
      data-field={field}
      data-apply-mode={applyMode}
      data-apply-state={applyState}
      data-pending={pending ? 'true' : 'false'}
    >
      <td>{field}</td>
      <td
        className={pending ? 'settings-value settings-value--pending' : 'settings-value'}
        data-testid={`${testId}-desired`}
      >
        {desiredText}
        {pending ? (
          <span className="settings-pending-tag" data-testid={`${testId}-pending`}>
            待生效
          </span>
        ) : null}
      </td>
      <td data-testid={`${testId}-applied`}>{appliedText}</td>
      <td>
        <ApplyModeBadge mode={applyMode} />
        {restartPending ? (
          <span
            className="settings-restart-pending"
            data-testid={`${testId}-restart-pending`}
          >
            等待重启
          </span>
        ) : null}
      </td>
      <td>
        <SettingsApplyStateBadge state={applyState} />
      </td>
      <td>
        {fieldState === undefined ? (
          UNKNOWN_LABEL
        ) : (
          <FieldStateLastError error={fieldState.last_error} />
        )}
      </td>
    </tr>
  );
}

const BOOTSTRAP_FIELDS: Readonly<Record<SettingsCategory, readonly string[]>> = {
  platform: ['kafka_brokers'],
  capture: ['ring_mib', 'warn_percent', 'degrade_percent'],
  recording: [
    'default_ttl_seconds',
    'max_ttl_seconds',
    'default_snaplen',
    'max_artifact_bytes',
  ],
  filters: ['max_active_sets'],
  suppression: [
    'max_entries',
    'clock_skew_seconds',
    'command_rate_per_second',
    'command_rate_burst',
  ],
  normalization: [
    'ndpi.ja3s_fingerprint_enabled',
    'ndpi.ja4c_fingerprint_enabled',
    'ndpi.tls_max_blocks',
  ],
};

function BootstrapEffectiveCategory({
  category,
  value,
}: {
  readonly category: SettingsCategory;
  readonly value: unknown;
}) {
  if (value === null || value === undefined) {
    return (
      <span className="unknown-value" data-testid={`bootstrap-effective-${category}`}>
        未提供
      </span>
    );
  }
  return (
    <div
      className="settings-nested-values"
      data-testid={`bootstrap-effective-${category}`}
    >
      {BOOTSTRAP_FIELDS[category].map((field) => (
        <div key={field} className="settings-nested-values__row">
          <span className="settings-nested-values__field">{field}</span>
          <span data-testid={`bootstrap-effective-${category}-${field}`}>
            {formatSettingsValue(getSettingsPathValue(value, field))}
          </span>
        </div>
      ))}
    </div>
  );
}

function isRenderableSettingsSnapshot(
  value: SettingsSnapshot | undefined,
): value is SettingsSnapshot {
  if (value === undefined) {
    return false;
  }
  const candidate = value as Partial<SettingsSnapshot> | null;
  if (candidate === null || typeof candidate !== 'object') {
    return false;
  }
  return (
    typeof candidate.store?.state === 'string' &&
    typeof candidate.summary?.apply_state === 'string' &&
    Array.isArray(candidate.platform?.field_states) &&
    Array.isArray(candidate.capture?.field_states) &&
    Array.isArray(candidate.recording?.field_states) &&
    Array.isArray(candidate.filters?.field_states) &&
    Array.isArray(candidate.suppression?.field_states) &&
    Array.isArray(candidate.normalization?.field_states) &&
    candidate.system_info !== undefined &&
    candidate.system_info !== null &&
    candidate.system_info.bootstrap !== undefined &&
    candidate.system_info.bootstrap !== null &&
    candidate.normalization.derived !== undefined &&
    candidate.normalization.derived !== null
  );
}

export function SettingsPage() {
  const session = useSession();
  const queryClient = useQueryClient();
  const settings = useSettings();
  const rawSnapshot = settings.data;
  const snapshot = isRenderableSettingsSnapshot(rawSnapshot)
    ? rawSnapshot
    : undefined;
  const canWrite = hasSettingsPermission(session.principal, 'settings:write');

  const [activeTab, setActiveTab] =
    useState<ProbeConfigCategory>('capture');
  const [drawerCategory, setDrawerCategory] =
    useState<SettingsCategory | null>(null);
  const [operation, setOperation] = useState<SettingsApplyOperation | null>(null);
  const [polling, setPolling] = useState(false);
  const [operationTimedOut, setOperationTimedOut] = useState(false);
  const [operationPollError, setOperationPollError] = useState<ApiError | null>(null);
  const [manualRefreshing, setManualRefreshing] = useState(false);
  const [platformIPInput, setPlatformIPInput] = useState('');
  const platformIPWrite = useWriteSubmission<PlatformIPState>();

  const refreshSettingsOnce = useCallback(async (): Promise<void> => {
    try {
      await queryClient.fetchQuery<SettingsSnapshot>({
        queryKey: ['settings'],
        queryFn: () => fetchSettings(),
        staleTime: 0,
      });
    } catch {
      // Keep the last visible snapshot; the query hook owns the STALE UI.
    }
  }, [queryClient]);

  const uninitialized = snapshot?.store.state === 'UNINITIALIZED';
  const writesDisabled =
    snapshot === undefined ||
    snapshot.store.state !== 'READY' ||
    settings.error !== null ||
    settings.isStale;

  const handleAccepted = useCallback(
    (next: SettingsApplyOperation): void => {
      setOperation(next);
      setOperationTimedOut(false);
      setOperationPollError(null);
      if (isTerminalOperationState(next.state)) {
        setPolling(false);
        void refreshSettingsOnce();
        return;
      }
      if (isPendingOperationState(next.state)) {
        setPolling(true);
        return;
      }
      setPolling(false);
      void refreshSettingsOnce();
    },
    [refreshSettingsOnce],
  );

  const handleManualRefresh = useCallback((): void => {
    setManualRefreshing(true);
    void (async () => {
      try {
        if (operation !== null && isPendingOperationState(operation.state)) {
          try {
            const updated = await fetchSettingsOperation(operation.operation_id);
            setOperation(updated);
            setOperationPollError(null);
            if (isTerminalOperationState(updated.state)) {
              setOperationTimedOut(false);
            }
          } catch (cause) {
            setOperationPollError(
              cause instanceof ApiError ? cause : networkApiError(cause),
            );
          }
        }
        await refreshSettingsOnce();
      } finally {
        setManualRefreshing(false);
      }
    })();
  }, [operation, refreshSettingsOnce]);

  const operationId = operation?.operation_id;

  useEffect(() => {
    if (!polling || operationId === undefined) {
      return;
    }
    let cancelled = false;
    let pollTimer: ReturnType<typeof setTimeout> | null = null;
    let deadlineTimer: ReturnType<typeof setTimeout> | null = null;
    let controller: AbortController | null = null;
    let attempt = 0;

    const clearTimers = (): void => {
      if (pollTimer !== null) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
      if (deadlineTimer !== null) {
        clearTimeout(deadlineTimer);
        deadlineTimer = null;
      }
    };

    const finish = (): void => {
      cancelled = true;
      clearTimers();
      controller?.abort();
    };

    const timeout = (): void => {
      if (cancelled) {
        return;
      }
      finish();
      setPolling(false);
      setOperationTimedOut(true);
      void refreshSettingsOnce();
    };

    const scheduleNext = (): void => {
      if (cancelled) {
        return;
      }
      const delay =
        attempt < OPERATION_POLL_DELAYS_MS.length
          ? (OPERATION_POLL_DELAYS_MS[attempt] ?? OPERATION_POLL_STEADY_MS)
          : OPERATION_POLL_STEADY_MS;
      attempt += 1;
      pollTimer = setTimeout(() => {
        void pollOnce();
      }, delay);
    };

    const pollOnce = async (): Promise<void> => {
      if (cancelled) {
        return;
      }
      const activeController = new AbortController();
      controller = activeController;
      try {
        const next = await fetchSettingsOperation(
          operationId,
          activeController.signal,
        );
        if (cancelled) {
          return;
        }
        setOperation(next);
        if (isTerminalOperationState(next.state)) {
          finish();
          setPolling(false);
          setOperationTimedOut(false);
          setOperationPollError(null);
          void refreshSettingsOnce();
          return;
        }
        if (!isPendingOperationState(next.state)) {
          finish();
          setPolling(false);
          void refreshSettingsOnce();
          return;
        }
        scheduleNext();
      } catch (cause) {
        if (cancelled) {
          return;
        }
        if (cause instanceof Error && cause.name === 'AbortError') {
          return;
        }
        finish();
        setPolling(false);
        setOperationPollError(
          cause instanceof ApiError ? cause : networkApiError(cause),
        );
      }
    };

    deadlineTimer = setTimeout(timeout, OPERATION_POLL_DEADLINE_MS);
    scheduleNext();
    return () => {
      finish();
    };
  }, [operationId, polling, refreshSettingsOnce]);

  const openDrawer = useCallback((category: SettingsCategory): void => {
    if (!canWrite || uninitialized) {
      return;
    }
    setDrawerCategory(category);
  }, [canWrite, uninitialized]);

  const queryError = settings.error;

  if (snapshot === undefined) {
    return (
      <PageLayout title="系统设置">
        {queryError === null ? (
          <div
            className="data-table-state data-table-state--loading"
            data-testid="settings-loading"
          >
            加载中…
          </div>
        ) : (
          <div
            className="data-table-state data-table-state--error"
            role="alert"
            data-testid="settings-initial-error"
          >
            <div>
              {queryError.code}: {queryError.message}
            </div>
            <div className="write-error__meta">
              请求 ID：{queryError.requestId ?? UNKNOWN_LABEL}
            </div>
            <Button
              size="small"
              htmlType="button"
              onClick={() => void settings.refetch()}
              data-testid="settings-retry"
            >
              重试
            </Button>
          </div>
        )}
      </PageLayout>
    );
  }

  const headerAndStatus = <QueryStatus query={settings} />;
  const { store, summary, system_info: systemInfo } = snapshot;
  const platform = snapshot.platform;
  const platformApplyState = deriveCategoryApplyState(
    platform.field_states,
    platform.apply_state,
  );
  const platformDesired = platform.desired;
  const platformApplied = platform.applied;
  const platformDesiredPending = platformDesiredDiffersFromApplied(
    platformDesired,
    platformApplied,
  );
  const activeProbeState = categoryStateForSnapshot(snapshot, activeTab);
  const activeProbeApplyState = deriveCategoryApplyState(
    activeProbeState.field_states,
    activeProbeState.apply_state,
  );

  const renderProbeTable = (): ReactNode => {
    const category = activeTab;
    const state = activeProbeState;
    const specs = PROBE_FIELDS[category];
    const knownFields = new Set(specs.map((spec) => spec.field));
    const extraFields = state.field_states.filter(
      (fieldState) => !knownFields.has(fieldState.field),
    );
    return (
      <table className="settings-table" data-testid={`probe-values-${category}`}>
        <thead>
          <tr>
            <th>field</th>
            <th>desired</th>
            <th>applied</th>
            <th>apply_mode</th>
            <th>apply_state</th>
            <th>last_error</th>
          </tr>
        </thead>
        <tbody>
          {specs.map((spec) => (
            <ProbeFinalValue
              key={spec.field}
              desired={state.desired}
              applied={state.applied}
              fieldState={state.field_states.find(
                (fieldState) => fieldState.field === spec.field,
              )}
              field={spec.field}
              fallbackApplyMode={spec.applyMode}
              testId={`probe-field-${category}-${spec.field}`}
            />
          ))}
          {extraFields.map((fieldState) => (
            <ProbeFinalValue
              key={fieldState.field}
              desired={state.desired}
              applied={state.applied}
              fieldState={fieldState}
              field={fieldState.field}
              fallbackApplyMode={fieldState.apply_mode}
              testId={`probe-field-${category}-${fieldState.field}`}
            />
          ))}
        </tbody>
      </table>
    );
  };

  const normalizationDerived =
    snapshot.normalization.derived?.ndpi;

  return (
    <PageLayout title="系统设置">
      {headerAndStatus}

      <PageSection title="设置存储">
        {uninitialized ? (
          <>
            <div
              className="attention-banner attention-banner--warning settings-uninitialized"
              role="status"
              data-testid="settings-uninitialized"
            >
              未配置 · 设置存储未初始化
            </div>
            <div
              className="settings-hint settings-uninitialized-hint"
              data-testid="settings-uninitialized-hint"
            >
              设置存储未初始化，暂时无法保存，请先完成存储初始化
            </div>
          </>
        ) : null}
        <SettingsMetaGrid>
          <MetaItem label="store.state" testId="settings-store-state">
            <span
              className={`state-badge state-badge--${
                store.state === 'READY' ? 'normal' : 'critical'
              }`}
              data-severity={store.state === 'READY' ? 'normal' : 'critical'}
              data-state={store.state}
            >
              {store.state}
            </span>
          </MetaItem>
          <MetaItem label="store.connection_state" testId="settings-store-connection">
            <PlatformHealthBadge state={store.connection_state} />
          </MetaItem>
          <MetaItem label="store.schema_version" testId="settings-store-schema-version">
            <UnknownValue value={store.schema_version} />
          </MetaItem>
          <MetaItem
            label="store.migration_version"
            testId="settings-store-migration-version"
          >
            <UnknownValue value={store.migration_version} />
          </MetaItem>
          <MetaItem label="store.last_error" testId="settings-store-last-error">
            <FieldStateLastError error={store.last_error} />
          </MetaItem>
          <MetaItem label="summary.apply_state" testId="settings-summary-apply-state">
            <SettingsApplyStateBadge state={summary.apply_state} />
          </MetaItem>
          <MetaItem label="generated_at">{formatTimestamp(snapshot.generated_at)}</MetaItem>
        </SettingsMetaGrid>
      </PageSection>

      {operation === null ? null : (
        <OperationPanel
          operation={operation}
          polling={polling}
          timedOut={operationTimedOut}
          pollError={operationPollError}
          manualRefreshing={manualRefreshing}
          onManualRefresh={handleManualRefresh}
        />
      )}

      <PageSection title="上级对接平台">
        <div className="settings-section-head">
          {canWrite ? (
            <Button
              size="small"
              htmlType="button"
              disabled={uninitialized}
              onClick={() => openDrawer('platform')}
              data-testid="edit-settings-platform"
            >
              编辑
            </Button>
          ) : null}
        </div>
        <SettingsMetaGrid>
          <MetaItem label="apply_state" testId="platform-apply-state">
            <SettingsApplyStateBadge state={platformApplyState} />
          </MetaItem>
          <MetaItem label="desired_revision" testId="platform-desired-revision">
            <UnknownValue value={platform.desired_revision} />
          </MetaItem>
          <MetaItem label="applied_revision" testId="platform-applied-revision">
            <UnknownValue value={platform.applied_revision} />
          </MetaItem>
          <MetaItem label="source" testId="platform-source">
            {platform.source ?? UNKNOWN_LABEL}
          </MetaItem>
          <MetaItem label="updated_by" testId="platform-updated-by">
            {platform.updated_by ?? UNKNOWN_LABEL}
          </MetaItem>
          <MetaItem label="updated_at" testId="platform-updated-at">
            {formatTimestamp(platform.updated_at)}
          </MetaItem>
          <MetaItem label="applied_at" testId="platform-applied-at">
            {formatTimestamp(platform.applied_at)}
          </MetaItem>
          <MetaItem label="last_error" testId="platform-last-error">
            <FieldStateLastError error={platform.last_error} />
          </MetaItem>
          <MetaItem label="平台对接 IP" testId="platform-ip">
            {platform.platform_ip ?? '未配置'}
          </MetaItem>
          <MetaItem label="平台对接 IP 更新时间" testId="platform-ip-updated-at">
            {formatTimestamp(platform.platform_ip_updated_at)}
          </MetaItem>
          <MetaItem label="desired.kafka_brokers" testId="platform-desired-brokers">
            {displayValue(platformDesired?.kafka_brokers, uninitialized)}
          </MetaItem>
          <MetaItem label="applied.kafka_brokers" testId="platform-applied-brokers">
            {displayValue(platformApplied?.kafka_brokers, uninitialized)}
          </MetaItem>
          {platformDesiredPending ? (
            <MetaItem
              label="pending desired.kafka_brokers"
              testId="platform-pending-desired"
            >
              <span className="settings-value settings-value--pending">
                {displayValue(platformDesired?.kafka_brokers, false)}
                <span className="settings-pending-tag">待生效</span>
              </span>
            </MetaItem>
          ) : null}
        </SettingsMetaGrid>
        {canWrite && !uninitialized ? (
          <div className="settings-form" data-testid="platform-ip-form">
            <div className="section-subtitle">平台对接 IP</div>
            <div className="settings-hint">
              只校验对端证书 SAN IP 列表是否包含此 IP；不校验证书链或指纹。
            </div>
            <div className="settings-field">
              <input
                className="settings-input"
                value={platformIPInput}
                placeholder="例如 172.16.196.77 或 2001:db8::1"
                onChange={(event) => setPlatformIPInput(event.target.value)}
                disabled={writesDisabled || platformIPWrite.state.status === 'submitting'}
                data-testid="platform-ip-input"
              />
              <Button
                size="small"
                htmlType="button"
                disabled={
                  writesDisabled ||
                  platformIPWrite.state.status === 'submitting' ||
                  platformIPInput.trim() === ''
                }
                onClick={() => {
                  void platformIPWrite.submit(
                    {
                      method: 'PUT',
                      path: API_PATHS.platformSettings,
                      body: { platform_ip: platformIPInput.trim() },
                    },
                    {
                      onSuccess: () => {
                        setPlatformIPInput('');
                        void refreshSettingsOnce();
                      },
                    },
                  );
                }}
                data-testid="platform-ip-save"
              >
                保存 IP
              </Button>
            </div>
            {platformIPWrite.state.errorInfo === null ? null : (
              <div className="write-error" role="alert" data-testid="platform-ip-error">
                {platformIPWrite.state.errorInfo.code}: {platformIPWrite.state.errorInfo.message}
              </div>
            )}
          </div>
        ) : null}
        <div
          className="settings-health"
          data-testid="platform-health"
          data-state={platform.health.state}
        >
          <span className="section-subtitle">上级对接平台连通健康</span>
          <SettingsMetaGrid>
            <MetaItem label="health.state" testId="platform-health-state">
              <PlatformHealthBadge state={platform.health.state} />
            </MetaItem>
            <MetaItem label="health.checked_at" testId="platform-health-checked-at">
              {formatTimestamp(platform.health.checked_at)}
            </MetaItem>
            <MetaItem label="health.latency_ms" testId="platform-health-latency">
              <UnknownValue
                value={platform.health.latency_ms}
                format={(value) => `${value} ms`}
              />
            </MetaItem>
            <MetaItem label="health.last_error" testId="platform-health-last-error">
              <FieldStateLastError error={platform.health.last_error} />
            </MetaItem>
          </SettingsMetaGrid>
        </div>
        <FieldStatesTable
          category="platform"
          fieldStates={platform.field_states}
          testId="platform-field-states"
        />
      </PageSection>

      <PageSection title="探针配置（MySQL）">
        <div className="settings-tabs" role="tablist" aria-label="探针配置（MySQL）分类">
          {PROBE_CATEGORIES.map((category) => {
            const selected = activeTab === category;
            return (
              <button
                key={category}
                type="button"
                role="tab"
                id={`settings-tab-${category}`}
                aria-selected={selected}
                aria-controls={`settings-panel-${category}`}
                className={
                  selected ? 'settings-tab settings-tab--active' : 'settings-tab'
                }
                data-testid={`settings-tab-${category}`}
                onClick={() => setActiveTab(category)}
              >
                {category}
              </button>
            );
          })}
        </div>
        <div
          role="tabpanel"
          id={`settings-panel-${activeTab}`}
          aria-labelledby={`settings-tab-${activeTab}`}
          data-testid={`settings-panel-${activeTab}`}
        >
          <div className="settings-section-head">
            {canWrite ? (
              <Button
                size="small"
                htmlType="button"
                disabled={writesDisabled}
                onClick={() => openDrawer(activeTab)}
                data-testid={`edit-settings-${activeTab}`}
              >
                编辑
              </Button>
            ) : null}
          </div>
          <SettingsMetaGrid>
            <MetaItem label="apply_state" testId={`probe-apply-state-${activeTab}`}>
              <SettingsApplyStateBadge state={activeProbeApplyState} />
            </MetaItem>
            <MetaItem
              label="desired_revision"
              testId={`probe-desired-revision-${activeTab}`}
            >
              <UnknownValue value={activeProbeState.desired_revision} />
            </MetaItem>
            <MetaItem
              label="applied_revision"
              testId={`probe-applied-revision-${activeTab}`}
            >
              <UnknownValue value={activeProbeState.applied_revision} />
            </MetaItem>
            <MetaItem label="source" testId={`probe-source-${activeTab}`}>
              {activeProbeState.source ?? UNKNOWN_LABEL}
            </MetaItem>
            <MetaItem label="updated_by" testId={`probe-updated-by-${activeTab}`}>
              {activeProbeState.updated_by ?? UNKNOWN_LABEL}
            </MetaItem>
            <MetaItem label="updated_at" testId={`probe-updated-at-${activeTab}`}>
              {formatTimestamp(activeProbeState.updated_at)}
            </MetaItem>
            <MetaItem label="applied_at" testId={`probe-applied-at-${activeTab}`}>
              {formatTimestamp(activeProbeState.applied_at)}
            </MetaItem>
            <MetaItem label="last_error" testId={`probe-last-error-${activeTab}`}>
              <FieldStateLastError error={activeProbeState.last_error} />
            </MetaItem>
          </SettingsMetaGrid>
          {renderProbeTable()}
          {activeTab === 'normalization' ? (
            <div className="settings-derived" data-testid="normalization-derived">
              <div className="section-subtitle">只读派生值</div>
              <SettingsMetaGrid>
                <MetaItem label="ndpi.ja4r" testId="normalization-derived-ja4r">
                  {formatSettingsValue(normalizationDerived?.ja4r)}
                </MetaItem>
                <MetaItem
                  label="ndpi.risk_bitmap_version"
                  testId="normalization-derived-risk-bitmap-version"
                >
                  {formatSettingsValue(normalizationDerived?.risk_bitmap_version)}
                </MetaItem>
                <MetaItem
                  label="ndpi.model_version"
                  testId="normalization-derived-model-version"
                >
                  {formatSettingsValue(normalizationDerived?.model_version)}
                </MetaItem>
                <MetaItem
                  label="ndpi.config_sha256"
                  testId="normalization-derived-config-sha256"
                >
                  {formatSettingsValue(normalizationDerived?.config_sha256)}
                </MetaItem>
                <MetaItem
                  label="ndpi.exporter_config_sha256"
                  testId="normalization-derived-exporter-config-sha256"
                >
                  {formatSettingsValue(normalizationDerived?.exporter_config_sha256)}
                </MetaItem>
              </SettingsMetaGrid>
            </div>
          ) : null}
        </div>
      </PageSection>

      <SshMaintenanceSection canWrite={canWrite} />

      <PageSection title="系统信息">
        <div className="settings-system-info" data-testid="settings-system-info">
          <div className="section-subtitle">启动引导（只读）</div>
          <div data-testid="system-bootstrap">
            <SettingsMetaGrid>
              <MetaItem label="bootstrap.source" testId="system-bootstrap-source">
                {systemInfo.bootstrap.source ?? UNKNOWN_LABEL}
              </MetaItem>
              <MetaItem label="bootstrap.loaded_at" testId="system-bootstrap-loaded-at">
                {formatTimestamp(systemInfo.bootstrap.loaded_at)}
              </MetaItem>
            </SettingsMetaGrid>
            <div
              className="settings-bootstrap-effective"
              data-testid="bootstrap-effective-settings"
            >
              <div className="section-subtitle">启动有效设置（只读）</div>
              {(
                [
                  'platform',
                  'capture',
                  'recording',
                  'filters',
                  'suppression',
                  'normalization',
                ] as const
              ).map((category) => (
                <div
                  key={category}
                  className="settings-bootstrap-effective__category"
                  data-testid={`bootstrap-effective-row-${category}`}
                >
                  <div className="settings-bootstrap-effective__title">{category}</div>
                  <BootstrapEffectiveCategory
                    category={category}
                    value={systemInfo.bootstrap.effective_settings[category]}
                  />
                </div>
              ))}
            </div>
          </div>

          <div className="section-subtitle">采集</div>
          <div data-testid="system-capture">
            <SettingsMetaGrid>
              <MetaItem label="capture.interface" testId="system-capture-interface">
                {formatSettingsValue(systemInfo.capture.interface)}
              </MetaItem>
              <MetaItem label="capture.probe_id" testId="system-capture-probe-id">
                {formatSettingsValue(systemInfo.capture.probe_id)}
              </MetaItem>
              <MetaItem label="capture.gateway_id" testId="system-capture-gateway-id">
                {formatSettingsValue(systemInfo.capture.gateway_id)}
              </MetaItem>
              <MetaItem
                label="capture.fanout_profile"
                testId="system-capture-fanout-profile"
              >
                {formatSettingsValue(systemInfo.capture.fanout_profile)}
              </MetaItem>
              <MetaItem label="capture.feeds" testId="system-capture-feeds">
                {systemInfo.capture.feeds === null ? (
                  UNKNOWN_LABEL
                ) : systemInfo.capture.feeds.length === 0 ? (
                  '空'
                ) : (
                  <div className="settings-feed-list">
                    {systemInfo.capture.feeds.map((feed, index) => (
                      <div
                        key={`${feed.feed_id}-${index}`}
                        className="settings-feed"
                        data-testid={`system-capture-feed-${index}`}
                      >
                        <span>feed_id：{feed.feed_id}</span>
                        <span>engine：{feed.engine}</span>
                        <span>interface：{formatSettingsValue(feed.interface)}</span>
                        <span>
                          fanout_id：
                          <UnknownValue value={feed.fanout_id} />
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </MetaItem>
            </SettingsMetaGrid>
          </div>

          <div className="section-subtitle">引擎</div>
          <div data-testid="system-engines">
            <SettingsMetaGrid>
              <MetaItem label="suricata_version" testId="system-engines-suricata">
                {formatSettingsValue(systemInfo.engines.suricata_version)}
              </MetaItem>
              <MetaItem label="zeek_version" testId="system-engines-zeek">
                {formatSettingsValue(systemInfo.engines.zeek_version)}
              </MetaItem>
              <MetaItem label="ndpi_version" testId="system-engines-ndpi">
                {formatSettingsValue(systemInfo.engines.ndpi_version)}
              </MetaItem>
              <MetaItem
                label="ndpi_risk_bitmap_version"
                testId="system-engines-ndpi-risk-bitmap"
              >
                {formatSettingsValue(systemInfo.engines.ndpi_risk_bitmap_version)}
              </MetaItem>
              <MetaItem
                label="ndpi_model_version"
                testId="system-engines-ndpi-model"
              >
                {formatSettingsValue(systemInfo.engines.ndpi_model_version)}
              </MetaItem>
            </SettingsMetaGrid>
          </div>

          <div className="section-subtitle">规则镜像</div>
          <div data-testid="system-rules-image">
            <SettingsMetaGrid>
              <MetaItem label="rules_image.image" testId="system-rules-image-image">
                {formatSettingsValue(systemInfo.rules_image.image)}
              </MetaItem>
              <MetaItem label="rules_image.version" testId="system-rules-image-version">
                {formatSettingsValue(systemInfo.rules_image.version)}
              </MetaItem>
              <MetaItem label="rules_image.digest" testId="system-rules-image-digest">
                {formatSettingsValue(systemInfo.rules_image.digest)}
              </MetaItem>
              <MetaItem
                label="rules_image.source_commit"
                testId="system-rules-image-source-commit"
              >
                {formatSettingsValue(systemInfo.rules_image.source_commit)}
              </MetaItem>
              <MetaItem
                label="rules_image.ruleset_version"
                testId="system-rules-image-ruleset-version"
              >
                {formatSettingsValue(systemInfo.rules_image.ruleset_version)}
              </MetaItem>
              <MetaItem
                label="rules_image.ruleset_sha256"
                testId="system-rules-image-ruleset-sha256"
              >
                {formatSettingsValue(systemInfo.rules_image.ruleset_sha256)}
              </MetaItem>
            </SettingsMetaGrid>
          </div>

          <div className="section-subtitle">Kafka 传输</div>
          <div data-testid="system-kafka-transport">
            <SettingsMetaGrid>
              <MetaItem
                label="kafka_transport.tls_configured"
                testId="system-kafka-tls-configured"
              >
                <BooleanHonest value={systemInfo.kafka_transport.tls_configured} />
              </MetaItem>
              <MetaItem
                label="kafka_transport.sasl_configured"
                testId="system-kafka-sasl-configured"
              >
                <BooleanHonest value={systemInfo.kafka_transport.sasl_configured} />
              </MetaItem>
            </SettingsMetaGrid>
          </div>

          <div className="section-subtitle">开关</div>
          <div data-testid="system-switches">
            <SettingsMetaGrid>
              <MetaItem
                label="switches.suppression_enabled"
                testId="system-switch-suppression"
              >
                <BooleanHonest value={systemInfo.switches.suppression_enabled} />
              </MetaItem>
              <MetaItem label="switches.audit_enabled" testId="system-switch-audit">
                <BooleanHonest value={systemInfo.switches.audit_enabled} />
              </MetaItem>
              <MetaItem
                label="switches.capture_attestation_enabled"
                testId="system-switch-capture-attestation"
              >
                <BooleanHonest
                  value={systemInfo.switches.capture_attestation_enabled}
                />
              </MetaItem>
            </SettingsMetaGrid>
          </div>

          <div className="section-subtitle">保留</div>
          <div data-testid="system-retention">
            <SettingsMetaGrid>
              <MetaItem
                label="retention.recording_default_ttl_seconds"
                testId="system-retention-recording-default-ttl"
              >
                <UnknownValue
                  value={systemInfo.retention.recording_default_ttl_seconds}
                />
              </MetaItem>
              <MetaItem
                label="retention.recording_max_ttl_seconds"
                testId="system-retention-recording-max-ttl"
              >
                <UnknownValue
                  value={systemInfo.retention.recording_max_ttl_seconds}
                />
              </MetaItem>
              <MetaItem
                label="retention.pcap_staging_max_bytes"
                testId="system-retention-pcap-staging-max-bytes"
              >
                <UnknownValue
                  value={systemInfo.retention.pcap_staging_max_bytes}
                />
              </MetaItem>
              <MetaItem
                label="retention.log_max_retention_seconds"
                testId="system-retention-log-max-retention-seconds"
              >
                <UnknownValue
                  value={systemInfo.retention.log_max_retention_seconds}
                />
              </MetaItem>
            </SettingsMetaGrid>
          </div>
        </div>
      </PageSection>

      {drawerCategory === null ? null : (
        <SettingsEditDrawer
          category={drawerCategory}
          snapshot={snapshot}
          canWrite={canWrite}
          writesDisabled={writesDisabled}
          onClose={() => setDrawerCategory(null)}
          onRefreshSettings={refreshSettingsOnce}
          onAccepted={handleAccepted}
        />
      )}
    </PageLayout>
  );
}
