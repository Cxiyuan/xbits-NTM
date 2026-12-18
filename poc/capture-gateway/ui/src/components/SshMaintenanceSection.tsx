import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Input, Message, Switch } from '@arco-design/web-react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import type { ApiError } from '../api/errors';
import { fetchSshMaintenance } from '../api/queries';
import {
  SSH_MAINTENANCE_PATH,
  describeSshMaintenanceLoadError,
  formatRemainingTime,
  isCapabilityMissing,
  parseSshMaintenanceStatus,
  sshMaintenanceDisplayState,
  sshMaintenanceRemainingSeconds,
  sshMaintenanceStateLabel,
  type SshMaintenanceStatus,
  type SshMaintenanceUpdate,
} from '../api/sshMaintenance';
import { useWriteSubmission } from '../api/useWriteSubmission';
import type { WriteErrorInfo } from '../api/write';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';
import { CapabilityUnavailable } from './CapabilityUnavailable';
import { ConfirmAction } from './ConfirmAction';
import { PageSection } from './PageLayout';
import { WriteErrorBanner } from './WriteErrorBanner';

const SSH_POLL_INTERVAL_MS = 30_000;

export interface SshMaintenanceSectionProps {
  readonly canWrite: boolean;
}

function DetailItem({
  label,
  children,
  testId,
}: {
  readonly label: string;
  readonly children: ReactNode;
  readonly testId: string;
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd data-testid={testId}>{children}</dd>
    </div>
  );
}

/**
 * SSH maintenance is a temporary, server-timed capability. The UI never
 * flips the switch to "closed" on its own: after the countdown reaches zero it
 * refetches and keeps showing the last authoritative state until the gateway
 * confirms the automatic close.
 */
export function SshMaintenanceSection({ canWrite }: SshMaintenanceSectionProps) {
  const queryClient = useQueryClient();
  const write = useWriteSubmission<SshMaintenanceStatus>();
  const [now, setNow] = useState(0);
  const refreshedExpiryRef = useRef<string | null>(null);
  const [writeError, setWriteError] = useState<WriteErrorInfo | null>(null);
  const [writeCapabilityError, setWriteCapabilityError] = useState<ApiError | null>(
    null,
  );
  const [adminPassword, setAdminPassword] = useState('');
  const [adminPasswordError, setAdminPasswordError] = useState<string | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const query = useQuery<SshMaintenanceStatus, ApiError>({
    queryKey: ['settings', 'ssh-maintenance'],
    queryFn: ({ signal }) => fetchSshMaintenance(signal),
    retry: false,
    refetchIntervalInBackground: false,
    refetchInterval: (current) =>
      isCapabilityMissing(current.state.error) ? false : SSH_POLL_INTERVAL_MS,
  });

  const status =
    query.data === undefined ? null : parseSshMaintenanceStatus(query.data);
  const shapeMismatch = query.data !== undefined && status === null;
  const enabled = status?.enabled === true;

  useEffect(() => {
    if (!enabled) {
      return;
    }
    const timer = setInterval(() => {
      setNow(Date.now());
    }, 1_000);
    return () => {
      clearInterval(timer);
    };
  }, [enabled]);

  // `dataUpdatedAt` is the browser timestamp of the authoritative response;
  // using it as the baseline avoids reading a mutable clock during render.
  const receivedAt = query.dataUpdatedAt;
  const remaining =
    status === null
      ? null
      : sshMaintenanceRemainingSeconds(
          status,
          now === 0 ? receivedAt : now,
          receivedAt,
        );

  useEffect(() => {
    if (
      status === null ||
      !status.enabled ||
      status.expires_at === undefined ||
      status.expires_at === null ||
      remaining === null ||
      remaining > 0
    ) {
      return;
    }
    if (refreshedExpiryRef.current === status.expires_at) {
      return;
    }
    refreshedExpiryRef.current = status.expires_at;
    void query.refetch();
  }, [query, remaining, status]);

  const submitting = write.state.status === 'submitting';

  const submit = async (nextEnabled: boolean): Promise<boolean> => {
    setWriteError(null);
    setWriteCapabilityError(null);
    if (!nextEnabled) {
      setAdminPassword('');
      setAdminPasswordError(null);
    }
    const body: SshMaintenanceUpdate = nextEnabled
      ? { enabled: true, admin_password: adminPassword }
      : { enabled: false };
    const redactFields = nextEnabled ? (['admin_password'] as const) : [];
    // The credential is single-use for this request: never keep it in state or
    // in the popover after the submission starts.
    setAdminPassword('');
    setAdminPasswordError(null);
    const data = await write.submit(
      {
        method: 'PUT',
        path: SSH_MAINTENANCE_PATH,
        body,
        authFailure: 'form',
        redactFields,
      },
      {
        onSuccess: (result) => {
          // The 200 body is the authoritative post-transition state; do not
          // infer the new switch position locally or from a second GET.
          const parsed = parseSshMaintenanceStatus(result);
          if (parsed === null) {
            void query.refetch();
          } else {
            queryClient.setQueryData(['settings', 'ssh-maintenance'], parsed);
          }
          Message.success('已提交');
          setAdminPassword('');
          setAdminPasswordError(null);
          write.reset();
        },
        onError: (error, info) => {
          if (nextEnabled) {
            // Re-authentication failed or the write was rejected: keep the
            // confirmation open so the inline reason stays visible. The
            // credential itself is already gone from state.
            if (
              error.code === 'invalid_admin_password' ||
              error.code === 'invalid_credentials'
            ) {
              setAdminPasswordError('管理员密码不正确');
              return;
            }
            if (
              error.status === 503 ||
              error.code === 'ssh_control_unavailable' ||
              error.code === 'SERVICE_UNAVAILABLE'
            ) {
              setAdminPasswordError('请重新输入管理员密码后重试');
              return;
            }
            if (isCapabilityMissing(error)) {
              setWriteCapabilityError(error);
              setAdminPasswordError(
                `网关未提供 SSH 维护接口（HTTP ${error.status}）`,
              );
              void query.refetch();
              return;
            }
            setAdminPasswordError(info.message);
            return;
          }
          // Closing needs no credential, so it keeps the shared error banner.
          if (isCapabilityMissing(error)) {
            setWriteCapabilityError(error);
            void query.refetch();
            return;
          }
          setWriteError(info);
          if (info.refresh) {
            void query.refetch();
          }
        },
      },
    );
    return data !== undefined;
  };

  const loadError = query.error;
  const loadErrorInfo =
    loadError !== null && loadError !== undefined && !isCapabilityMissing(loadError)
      ? describeSshMaintenanceLoadError(loadError)
      : null;

  return (
    <PageSection title="SSH 维护">
      <div className="ssh-maintenance" data-testid="ssh-maintenance-section">
        {query.isLoading ? (
          <div
            className="data-table-state data-table-state--loading"
            data-testid="ssh-maintenance-loading"
          >
            加载中…
          </div>
        ) : null}

        {loadError !== null && loadError !== undefined && isCapabilityMissing(loadError) ? (
          <div data-testid="ssh-maintenance-capability">
            <CapabilityUnavailable
              feature="SSH 维护"
              detail={`网关未提供 SSH 维护接口（HTTP ${loadError.status}）`}
            />
          </div>
        ) : null}

        {loadErrorInfo !== null ? (
          <div
            className="query-error"
            role="alert"
            data-testid="ssh-maintenance-error"
            data-error-kind={loadErrorInfo.kind}
          >
            <div>{loadErrorInfo.message}</div>
            <div className="write-error__meta">
              错误码：{loadErrorInfo.code} · 请求 ID：
              {loadErrorInfo.requestId ?? UNKNOWN_LABEL}
            </div>
          </div>
        ) : null}

        {shapeMismatch ? (
          <div
            className="query-error"
            role="alert"
            data-testid="ssh-maintenance-shape-error"
          >
            接口响应与约定形状不一致，无法展示 SSH 维护状态
          </div>
        ) : null}

        {status !== null ? (
          <>
            <div className="ssh-maintenance__controls">
              <span className="ssh-maintenance__state" data-testid="ssh-maintenance-state">
                {sshMaintenanceStateLabel(sshMaintenanceDisplayState(status))}
              </span>
              {canWrite ? (
                <ConfirmAction
                  title="临时开启 root 密码登录，最长 24 小时，到期自动关闭"
                  popupVisible={confirmOpen}
                  onVisibleChange={(visible) => {
                    setConfirmOpen(visible);
                    if (!visible) {
                      setAdminPassword('');
                      setAdminPasswordError(null);
                    }
                  }}
                  confirmLoading={submitting}
                  onConfirm={async () => {
                    if (adminPassword.trim() === '') {
                      setAdminPasswordError('请输入管理员密码');
                      return false;
                    }
                    return submit(true);
                  }}
                  onCancel={() => {
                    setAdminPassword('');
                    setAdminPasswordError(null);
                  }}
                  disabled={status.enabled}
                  content={
                    <div className="ssh-maintenance__confirm">
                      <Input.Password
                        value={adminPassword}
                        onChange={(value) => {
                          setAdminPassword(value);
                          setAdminPasswordError(null);
                        }}
                        autoComplete="current-password"
                        placeholder="管理员密码（用于重认证）"
                        data-testid="ssh-maintenance-admin-password"
                      />
                      {adminPasswordError === null ? null : (
                        <div
                          className="ssh-maintenance__confirm-error"
                          role="alert"
                          data-testid="ssh-maintenance-admin-password-error"
                        >
                          {adminPasswordError}
                        </div>
                      )}
                    </div>
                  }
                >
                  <Switch
                    checked={status.enabled}
                    disabled={submitting || status.disable_pending === true}
                    onChange={(checked) => {
                      if (!checked) {
                        submit(false);
                      }
                    }}
                    data-testid="ssh-maintenance-switch"
                  />
                </ConfirmAction>
              ) : (
                <Switch
                  checked={status.enabled}
                  disabled
                  data-testid="ssh-maintenance-switch"
                />
              )}
              {!canWrite ? (
                <span
                  className="ssh-maintenance__hint"
                  data-testid="ssh-maintenance-operator-hint"
                >
                  需要管理员权限
                </span>
              ) : null}
            </div>

            <dl className="detail-grid settings-meta">
              <DetailItem label="剩余时间" testId="ssh-maintenance-remaining">
                {status.enabled
                  ? formatRemainingTime(remaining)
                  : '未开启'}
              </DetailItem>
              <DetailItem label="root 密码登录" testId="ssh-maintenance-root-login">
                {status.root_password_login ? '允许' : '禁止'}
              </DetailItem>
              <DetailItem label="开启人" testId="ssh-maintenance-opened-by">
                {status.opened_by ?? UNKNOWN_LABEL}
              </DetailItem>
              <DetailItem label="开启时间" testId="ssh-maintenance-opened-at">
                {formatTimestamp(status.opened_at)}
              </DetailItem>
              {status.last_auto_disabled_at === undefined ||
              status.last_auto_disabled_at === null ? null : (
                <DetailItem
                  label="最近自动关闭时间"
                  testId="ssh-maintenance-last-auto-disabled"
                >
                  {formatTimestamp(status.last_auto_disabled_at)}
                </DetailItem>
              )}
            </dl>

            {writeCapabilityError !== null ? (
              <div data-testid="ssh-maintenance-write-capability">
                <CapabilityUnavailable
                  feature="SSH 维护"
                  detail={`网关未提供 SSH 维护接口（HTTP ${writeCapabilityError.status}）`}
                />
              </div>
            ) : null}
            {writeError !== null ? (
              <WriteErrorBanner
                info={writeError}
                feature="SSH 维护"
                testId="ssh-maintenance-write-error"
                retrying={submitting}
                onRetry={
                  writeError.retryableSameKey
                    ? () => {
                        void write.retry({
                          onSuccess: (data) => {
                            const parsed = parseSshMaintenanceStatus(data);
                            if (parsed === null) {
                              void query.refetch();
                            } else {
                              queryClient.setQueryData(
                                ['settings', 'ssh-maintenance'],
                                parsed,
                              );
                            }
                            Message.success('已提交');
                            write.reset();
                          },
                          onError: (error, info) => {
                            if (isCapabilityMissing(error)) {
                              setWriteCapabilityError(error);
                              void query.refetch();
                              return;
                            }
                            setWriteError(info);
                          },
                        });
                      }
                    : undefined
                }
              />
            ) : null}
          </>
        ) : null}

        {!query.isLoading &&
        loadError === null &&
        status === null &&
        !shapeMismatch ? (
          <div
            className="query-error"
            role="alert"
            data-testid="ssh-maintenance-error"
          >
            无法读取 SSH 维护状态
          </div>
        ) : null}
      </div>
    </PageSection>
  );
}
