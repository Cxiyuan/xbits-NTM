import { Button, Drawer, Input, Message, Switch } from '@arco-design/web-react';
import { useCallback, useEffect, useState } from 'react';
import { apiClient } from '../auth/session';
import {
  ApiError,
  formatSettingsValidationPath,
  isSettingsValidationDetails,
  networkApiError,
  type SettingsValidationDetails,
} from '../api/errors';
import {
  API_PATHS,
  probeConfigPath,
  type PlatformConnectivityTestResult,
  type ProbeConfigCategory,
  type ProbeConfigState,
  type SettingsApplyOperation,
  type SettingsCategory,
  type SettingsSnapshot,
} from '../api/types';
import {
  useWriteSubmission,
  type WriteSubmissionCallbacks,
} from '../api/useWriteSubmission';
import {
  mapWriteError,
  type WriteErrorInfo,
  type WriteRequest,
} from '../api/write';
import { formatTimestamp } from '../format';
import {
  KAFKA_DEFAULT_PORT,
  MAX_KAFKA_BROKERS,
  PROBE_FIELDS,
  buildProbeConfigPayload,
  completeKafkaBrokerInput,
  formatOperationError,
  initialProbeFormValues,
  type ProbeFormValues,
} from '../settings';
import {
  ApplyModeBadge,
  PlatformHealthBadge,
  SettingsApplyStateBadge,
} from './SettingsBadges';
import { UnknownValue } from './UnknownValue';
import { WriteErrorBanner } from './WriteErrorBanner';

export interface SettingsEditDrawerProps {
  readonly category: SettingsCategory | null;
  readonly snapshot: SettingsSnapshot | undefined;
  readonly canWrite: boolean;
  /** True when store/STALE state must block settings mutations, not connectivity tests. */
  readonly writesDisabled: boolean;
  readonly onClose: () => void;
  readonly onRefreshSettings: () => Promise<void>;
  readonly onAccepted: (operation: SettingsApplyOperation) => void;
}

function ConnectivityStateBadge({ state }: { readonly state: string }) {
  const reachable = state === 'REACHABLE';
  return (
    <span
      className={`state-badge state-badge--${reachable ? 'normal' : 'critical'}`}
      data-severity={reachable ? 'normal' : 'critical'}
      data-state={state}
    >
      {state}
    </span>
  );
}

function ConnectivityResultView({
  result,
}: {
  readonly result: PlatformConnectivityTestResult;
}) {
  return (
    <div
      className="settings-connectivity-result"
      data-testid="settings-connectivity-result"
      data-state={result.state}
    >
      <div className="settings-connectivity-result__summary">
        <ConnectivityStateBadge state={result.state} />
        <span>checked_at：{formatTimestamp(result.checked_at)}</span>
        <span data-testid="connectivity-latency">
          latency_ms：
          <UnknownValue value={result.latency_ms} format={(value) => `${value} ms`} />
        </span>
        <span data-testid="connectivity-last-error">
          last_error：{formatOperationError(result.last_error)}
        </span>
      </div>
      <div className="settings-connectivity-result__list" data-testid="connectivity-results">
        {result.results.map((item, index) => (
          <div
            key={`${item.endpoint}-${index}`}
            className="settings-connectivity-result__item"
            data-testid={`connectivity-result-${index}`}
            data-endpoint={item.endpoint}
            data-state={item.state}
          >
            <span className="settings-connectivity-result__endpoint">{item.endpoint}</span>
            <ConnectivityStateBadge state={item.state} />
            <span>
              latency_ms：
              <UnknownValue value={item.latency_ms} format={(value) => `${value} ms`} />
            </span>
            <span>last_error：{formatOperationError(item.last_error)}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function ValidationDetailsLine({
  details,
}: {
  readonly details: SettingsValidationDetails | undefined;
}) {
  if (details === undefined) {
    return null;
  }
  return (
    <div
      className="settings-validation-details"
      data-testid="settings-validation-details"
      data-field={details.field}
      data-category={details.category}
    >
      字段：{formatSettingsValidationPath(details)}
    </div>
  );
}

export function SettingsEditDrawer({
  category,
  snapshot,
  canWrite,
  writesDisabled,
  onClose,
  onRefreshSettings,
  onAccepted,
}: SettingsEditDrawerProps) {
  const write = useWriteSubmission<SettingsApplyOperation>();

  const [brokers, setBrokers] = useState<string[]>(() => {
    if (category === 'platform') {
      const desired = snapshot?.platform.desired;
      return desired !== null && desired !== undefined && desired.kafka_brokers.length > 0
        ? [...desired.kafka_brokers]
        : [''];
    }
    return [''];
  });
  const [probeValues, setProbeValues] = useState<ProbeFormValues>(() =>
    category !== null && category !== 'platform'
      ? initialProbeFormValues(category, snapshot?.[category].desired)
      : {},
  );
  const [validationField, setValidationField] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [connectivityLoading, setConnectivityLoading] = useState(false);
  const [connectivityResult, setConnectivityResult] =
    useState<PlatformConnectivityTestResult | null>(null);
  const [connectivityError, setConnectivityError] = useState<WriteErrorInfo | null>(
    null,
  );

  const platformState = snapshot?.platform;
  const probeState: ProbeConfigState | undefined =
    category !== null && category !== 'platform'
      ? snapshot?.[category as ProbeConfigCategory]
      : undefined;

  useEffect(() => {
    if (category === null || validationField === null) {
      return;
    }
    const targets = Array.from(
      document.querySelectorAll<HTMLElement>('[data-settings-field]'),
    );
    const target = targets.find(
      (element) => element.dataset.settingsField === validationField,
    );
    if (target === undefined) {
      return;
    }
    if (typeof target.scrollIntoView === 'function') {
      target.scrollIntoView({ block: 'center' });
    }
    const control = target.querySelector<HTMLElement>(
      'input, button[role="switch"], [role="switch"]',
    );
    control?.focus();
  }, [category, validationField]);

  const currentRevision =
    category === 'platform'
      ? (platformState?.desired_revision ?? null)
      : (probeState?.desired_revision ?? null);
  const submitting = write.state.status === 'submitting';
  const writeDisabled = !canWrite || writesDisabled || submitting || refreshing;
  const platformInputDisabled =
    !canWrite || submitting || refreshing || connectivityLoading;
  const connectivityTestDisabled =
    !canWrite || submitting || connectivityLoading;
  const defaultPort = platformState?.default_port ?? KAFKA_DEFAULT_PORT;

  const setProbeValue = useCallback((field: string, value: string | boolean): void => {
    setProbeValues((previous) => ({ ...previous, [field]: value }));
  }, []);

  const clearConnectivityFeedback = useCallback((): void => {
    setConnectivityResult(null);
    setConnectivityError(null);
  }, []);

  const updateBroker = useCallback(
    (index: number, value: string): void => {
      clearConnectivityFeedback();
      setBrokers((previous) =>
        previous.map((item, itemIndex) => (itemIndex === index ? value : item)),
      );
    },
    [clearConnectivityFeedback],
  );

  const addBroker = useCallback((): void => {
    clearConnectivityFeedback();
    setBrokers((previous) =>
      previous.length >= MAX_KAFKA_BROKERS ? previous : [...previous, ''],
    );
  }, [clearConnectivityFeedback]);

  const removeBroker = useCallback(
    (index: number): void => {
      clearConnectivityFeedback();
      setBrokers((previous) =>
        previous.length <= 1 ? previous : previous.filter((_item, i) => i !== index),
      );
    },
    [clearConnectivityFeedback],
  );

  const completedBrokers = useCallback(
    () => brokers.map((broker) => completeKafkaBrokerInput(broker, defaultPort)),
    [brokers, defaultPort],
  );

  const buildRequest = useCallback((): WriteRequest | null => {
    if (
      category === null ||
      currentRevision === null ||
      writesDisabled ||
      !canWrite ||
      submitting ||
      refreshing
    ) {
      return null;
    }
    if (category === 'platform') {
      return {
        method: 'PUT',
        path: API_PATHS.platformSettings,
        body: { kafka_brokers: completedBrokers() },
        ifMatch: String(currentRevision),
      };
    }
    return {
      method: 'PUT',
      path: probeConfigPath(category),
      body: buildProbeConfigPayload(category, probeValues),
      ifMatch: String(currentRevision),
    };
  }, [
    canWrite,
    category,
    completedBrokers,
    currentRevision,
    probeValues,
    refreshing,
    submitting,
    writesDisabled,
  ]);

  const buildCallbacks = useCallback(
    (): WriteSubmissionCallbacks<SettingsApplyOperation> => ({
      onSuccess: async (operation) => {
        Message.success('已提交');
        write.reset();
        onAccepted(operation);
        onClose();
      },
      onError: async (_error, info) => {
        const details =
          isSettingsValidationDetails(info.details) &&
          info.details.category === category
            ? info.details
            : undefined;
        setValidationField(details?.field ?? null);
        if (info.refresh) {
          setRefreshing(true);
          try {
            await onRefreshSettings();
          } finally {
            setRefreshing(false);
          }
        }
      },
    }),
    [category, onAccepted, onClose, onRefreshSettings, write],
  );

  const handleApply = useCallback((): void => {
    if (category === null || writeDisabled || connectivityLoading) {
      return;
    }
    const request = buildRequest();
    if (request === null) {
      return;
    }
    setValidationField(null);
    setConnectivityError(null);
    void write.submit(request, buildCallbacks());
  }, [
    buildCallbacks,
    buildRequest,
    category,
    connectivityLoading,
    write,
    writeDisabled,
  ]);

  const handleRetry = useCallback((): void => {
    if (writeDisabled) {
      return;
    }
    void write.retry(buildCallbacks());
  }, [buildCallbacks, write, writeDisabled]);

  const handleConnectivityTest = useCallback((): void => {
    if (
      category !== 'platform' ||
      connectivityTestDisabled
    ) {
      return;
    }
    setConnectivityLoading(true);
    setConnectivityError(null);
    setValidationField(null);
    setConnectivityResult(null);
    const body = { kafka_brokers: completedBrokers() };
    // Connectivity test is CSRF-protected but deliberately uses neither
    // Idempotency-Key nor If-Match, so it calls the client directly.
    void apiClient
      .request<PlatformConnectivityTestResult>(API_PATHS.platformConnectivityTest, {
        method: 'POST',
        body,
      })
      .then((result) => {
        setConnectivityLoading(false);
        setConnectivityResult(result);
      })
      .catch((cause: unknown) => {
        setConnectivityLoading(false);
        const error = cause instanceof ApiError ? cause : networkApiError(cause);
        const info = mapWriteError(error);
        setConnectivityError(info);
        const details =
          isSettingsValidationDetails(info.details) &&
          info.details.category === 'platform'
            ? info.details
            : undefined;
        setValidationField(details?.field ?? null);
      });
  }, [
    category,
    completedBrokers,
    connectivityTestDisabled,
  ]);

  const handleCancel = useCallback((): void => {
    if (submitting || connectivityLoading) {
      return;
    }
    onClose();
  }, [connectivityLoading, onClose, submitting]);

  const writeInfo = write.state.errorInfo;
  const writeDetails =
    isSettingsValidationDetails(writeInfo?.details) ? writeInfo.details : undefined;
  const connectivityDetails =
    isSettingsValidationDetails(connectivityError?.details)
      ? connectivityError.details
      : undefined;

  const specs =
    category !== null && category !== 'platform' ? PROBE_FIELDS[category] : [];
  const isPlatform = category === 'platform';
  const title =
    category === null
      ? '编辑设置'
      : isPlatform
        ? '编辑上级对接平台'
        : '编辑探针配置（MySQL）';

  const footer = (
    <div className="settings-drawer__footer">
      <Button
        htmlType="button"
        disabled={submitting || connectivityLoading}
        onClick={handleCancel}
        data-testid="settings-cancel"
      >
        取消
      </Button>
      {isPlatform ? (
        <Button
          htmlType="button"
          loading={connectivityLoading}
          disabled={connectivityTestDisabled}
          onClick={handleConnectivityTest}
          data-testid="settings-test-connectivity"
        >
          测试连接
        </Button>
      ) : null}
      <Button
        type="primary"
        htmlType="button"
        loading={submitting}
        disabled={
          writeDisabled ||
          currentRevision === null ||
          connectivityLoading ||
          category === null
        }
        onClick={handleApply}
        data-testid="settings-apply"
      >
        应用
      </Button>
    </div>
  );

  return (
    <Drawer
      visible={category !== null}
      width={720}
      title={title}
      footer={footer}
      closable={!submitting}
      maskClosable={false}
      focusLock={false}
      unmountOnExit
      onCancel={handleCancel}
      wrapClassName="settings-drawer"
    >
      <div data-testid="settings-drawer-content">
        {category === null ? null : (
          <>
            {writeInfo === null ? null : (
              <>
                <WriteErrorBanner
                  info={writeInfo}
                  feature="系统设置"
                  testId="settings-write-error"
                  retrying={submitting}
                  onRetry={writeInfo.retryableSameKey ? handleRetry : undefined}
                />
                <ValidationDetailsLine details={writeDetails} />
              </>
            )}
            {connectivityError === null ? null : (
              <div data-testid="settings-connectivity-error-wrap">
                <WriteErrorBanner
                  info={connectivityError}
                  feature="测试连接"
                  testId="settings-connectivity-error"
                />
                <ValidationDetailsLine details={connectivityDetails} />
              </div>
            )}
            {isPlatform ? (
              <div className="settings-form" data-testid="settings-platform-form">
                <div className="section-subtitle">Kafka 服务地址</div>
                <div className="settings-hint" data-testid="platform-default-port-hint">
                  默认端口：{defaultPort}
                </div>
                <div
                  className={
                    validationField === 'kafka_brokers'
                      ? 'settings-field settings-broker-list settings-field--invalid'
                      : 'settings-field settings-broker-list'
                  }
                  data-settings-field="kafka_brokers"
                  data-validation-error={
                    validationField === 'kafka_brokers' ? 'true' : undefined
                  }
                >
                  {brokers.map((broker, index) => {
                    const fieldName = `kafka_brokers[${index}]`;
                    const invalid = validationField === fieldName;
                    const inputId = `settings-platform-broker-${index}`;
                    return (
                      <div
                        key={index}
                        className={
                          invalid
                            ? 'settings-field settings-platform-broker-row settings-field--invalid'
                            : 'settings-field settings-platform-broker-row'
                        }
                        data-settings-field={fieldName}
                        data-validation-error={invalid ? 'true' : undefined}
                        data-testid={`setting-platform-broker-row-${index}`}
                      >
                        <label htmlFor={inputId} className="settings-field__label">
                          地址 {index + 1}
                        </label>
                        <div className="settings-platform-broker-row__controls">
                          <Input
                            id={inputId}
                            value={broker}
                            disabled={platformInputDisabled}
                            placeholder="host 或 host:port"
                            onChange={(value) => updateBroker(index, value)}
                            data-testid={`setting-kafka_brokers-${index}`}
                          />
                          <Button
                            size="small"
                            htmlType="button"
                            disabled={platformInputDisabled || brokers.length <= 1}
                            onClick={() => removeBroker(index)}
                            data-testid={`settings-remove-broker-${index}`}
                          >
                            删除
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
                <Button
                  size="small"
                  htmlType="button"
                  disabled={platformInputDisabled || brokers.length >= MAX_KAFKA_BROKERS}
                  onClick={addBroker}
                  data-testid="settings-add-broker"
                >
                  添加地址
                </Button>
                {connectivityResult === null ? null : (
                  <ConnectivityResultView result={connectivityResult} />
                )}
              </div>
            ) : (
              <div className="settings-form" data-testid={`settings-${category}-form`}>
                {specs.map((spec) => {
                  const invalid = validationField === spec.field;
                  const fieldId = `settings-input-${category}-${spec.field}`;
                  const label = `${spec.field}（${spec.label}）`;
                  const bounds =
                    spec.kind === 'integer'
                      ? `范围 ${spec.min}–${spec.max} · 默认 ${spec.defaultValue} · ${spec.applyMode}`
                      : `默认 ${spec.defaultValue ? 'true' : 'false'} · ${spec.applyMode}`;
                  return (
                    <div
                      key={spec.field}
                      className={
                        invalid
                          ? 'settings-field settings-field--invalid'
                          : 'settings-field'
                      }
                      data-settings-field={spec.field}
                      data-validation-error={invalid ? 'true' : undefined}
                      data-testid={`setting-field-${spec.field}`}
                    >
                      <label htmlFor={fieldId} className="settings-field__label">
                        {label}
                      </label>
                      <div className="settings-field__meta">{bounds}</div>
                      {spec.kind === 'integer' ? (
                        <Input
                          id={fieldId}
                          inputMode="numeric"
                          value={
                            typeof probeValues[spec.field] === 'string'
                              ? String(probeValues[spec.field])
                              : ''
                          }
                          disabled={writeDisabled}
                          aria-label={label}
                          onChange={(value) => setProbeValue(spec.field, value)}
                          data-testid={`setting-${spec.field}`}
                        />
                      ) : (
                        <Switch
                          id={fieldId}
                          checked={probeValues[spec.field] === true}
                          disabled={writeDisabled}
                          aria-label={label}
                          onChange={(checked) => setProbeValue(spec.field, checked)}
                          data-testid={`setting-${spec.field}`}
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            )}
            <div className="settings-drawer__meta">
              <span>
                apply_state：
                <SettingsApplyStateBadge
                  state={
                    isPlatform
                      ? (platformState?.apply_state ?? null)
                      : (probeState?.apply_state ?? null)
                  }
                />
              </span>
              <span>
                apply_mode：
                {isPlatform ? (
                  <ApplyModeBadge mode="HOT" />
                ) : (
                  <span className="text-muted">
                    {specs.map((spec) => spec.applyMode).join(' / ')}
                  </span>
                )}
              </span>
              <span>
                desired_revision：
                <UnknownValue value={currentRevision} />
              </span>
              <span>last_error：{formatOperationError(platformState?.last_error ?? probeState?.last_error ?? null)}</span>
            </div>
            {isPlatform ? (
              <div className="settings-drawer__meta">
                <span>
                  health：
                  <span data-testid="drawer-platform-health">
                    <PlatformHealthBadge
                      state={platformState?.health.state ?? null}
                    />
                  </span>
                </span>
              </div>
            ) : null}
          </>
        )}
      </div>
    </Drawer>
  );
}
