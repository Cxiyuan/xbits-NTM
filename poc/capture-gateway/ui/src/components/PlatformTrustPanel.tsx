import { Button, Message } from '@arco-design/web-react';
import { useCallback, useState } from 'react';
import { apiClient } from '../auth/session';
import { ApiError, networkApiError } from '../api/errors';
import {
  API_PATHS,
  type PlatformSettingsState,
  type PlatformTrustAccepted,
  type PlatformTrustProbe,
} from '../api/types';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';
import { UnknownValue } from './UnknownValue';

export interface PlatformTrustPanelProps {
  readonly platform: PlatformSettingsState;
  readonly canWrite: boolean;
  readonly disabled: boolean;
  readonly onRefreshSettings: () => Promise<void>;
}

function errorText(cause: unknown): string {
  if (cause instanceof ApiError) {
    return `${cause.code}: ${cause.message}`;
  }
  return networkApiError(cause).message;
}

/**
 * savedPlatformTarget returns the already-saved platform IP. The bound trust is
 * authoritative; otherwise the first saved Kafka broker must be a literal IP.
 * The UI never lets an operator type an arbitrary probe target.
 */
function savedPlatformTarget(platform: PlatformSettingsState): string {
  return platform.saved_platform_ip ?? '';
}

/**
 * Platform egress trust: read-only projection plus the operator-confirmed
 * probe/bind/revoke actions. It deliberately offers no pin input and no
 * skip-verification switch; the gateway captures the certificate itself and a
 * bind references only the opaque probe id.
 */
export function PlatformTrustPanel({
  platform,
  canWrite,
  disabled,
  onRefreshSettings,
}: PlatformTrustPanelProps) {
  const [probe, setProbe] = useState<PlatformTrustProbe | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const run = useCallback(
    async (action: () => Promise<void>): Promise<void> => {
      setBusy(true);
      setError(null);
      try {
        await action();
      } catch (cause) {
        setError(errorText(cause));
      } finally {
        setBusy(false);
      }
    },
    [],
  );

  const savedTarget = savedPlatformTarget(platform);
  const handleProbe = useCallback((): void => {
    const candidate = savedTarget.trim();
    if (candidate === '') {
      setError('尚未保存平台 IP；请先保存平台 Kafka 目标（字面 IP），再获取证书');
      return;
    }
    void run(async () => {
      const result = await apiClient.request<PlatformTrustProbe>(
        API_PATHS.platformTrustProbe,
        { method: 'POST', body: { platform_ip: candidate } },
      );
      setProbe(result);
      setStatus('已获取证书，请核对 SAN/指纹/有效期后确认绑定');
    });
  }, [savedTarget, run]);

  const handleBind = useCallback((): void => {
    if (probe === null) {
      return;
    }
    void run(async () => {
      const accepted = await apiClient.request<PlatformTrustAccepted>(
        API_PATHS.platformTrustBind,
        {
          method: 'POST',
          body: { probe_id: probe.probe_id, platform_ip: probe.platform_ip },
        },
      );
      setStatus(`绑定意图已提交（${accepted.state}），等待 root apply 生效`);
      setProbe(null);
      await onRefreshSettings();
      Message.success('绑定意图已提交');
    });
  }, [probe, run, onRefreshSettings]);

  const handleRevoke = useCallback((): void => {
    void run(async () => {
      const accepted = await apiClient.request<PlatformTrustAccepted>(
        API_PATHS.platformTrust,
        { method: 'DELETE' },
      );
      setStatus(`解绑意图已提交（${accepted.state}），出站将 fail-closed`);
      setProbe(null);
      await onRefreshSettings();
      Message.success('解绑意图已提交');
    });
  }, [run, onRefreshSettings]);

  const bound = platform.platform_tls_bound === true;
  return (
    <div className="platform-trust" data-testid="platform-trust">
      <div className="platform-trust__head">
        <h3>平台出站 TLS 信任（叶子 DER pin）</h3>
        <span
          className={`state-badge state-badge--${bound ? 'normal' : 'critical'}`}
          data-bound={bound ? 'true' : 'false'}
          data-testid="platform-trust-bound"
        >
          {bound ? 'BOUND' : 'UNBOUND / fail-closed'}
        </span>
      </div>
      <dl className="detail-grid settings-meta">
        <div>
          <dt>已保存 platform_ip（只读）</dt>
          <dd data-testid="platform-trust-ip">
            {platform.saved_platform_ip_state === 'cleared'
              ? '已显式清空（出站 fail-closed）'
              : savedTarget === ''
                ? '由设置页管理'
                : savedTarget}
          </dd>
        </div>
        <div>
          <dt>saved_platform_ip 更新时间/人</dt>
          <dd data-testid="platform-trust-saved-meta">
            {formatTimestamp(platform.saved_platform_ip_updated_at)} ·{' '}
            {platform.saved_platform_ip_updated_by ?? UNKNOWN_LABEL}
          </dd>
        </div>
        <div>
          <dt>叶子 DER SHA-256</dt>
          <dd className="mono" data-testid="platform-trust-leaf">
            {platform.platform_tls_leaf_sha256 ?? '未绑定'}
          </dd>
        </div>
        <div>
          <dt>SPKI SHA-256（轮换记录）</dt>
          <dd className="mono" data-testid="platform-trust-spki">
            {platform.platform_tls_spki_sha256 ?? '未绑定'}
          </dd>
        </div>
        <div>
          <dt>serial_number</dt>
          <dd className="mono" data-testid="platform-trust-serial">
            {platform.platform_tls_serial_number ?? '未绑定'}
          </dd>
        </div>
        <div>
          <dt>SAN</dt>
          <dd data-testid="platform-trust-sans">
            {platform.platform_tls_sans === null ||
            platform.platform_tls_sans === undefined
              ? '未绑定'
              : platform.platform_tls_sans.join(', ')}
          </dd>
        </div>
        <div>
          <dt>生效期</dt>
          <dd data-testid="platform-trust-validity">
            {formatTimestamp(platform.platform_tls_not_before)} →{' '}
            {formatTimestamp(platform.platform_tls_not_after)}
          </dd>
        </div>
        <div>
          <dt>bound_at</dt>
          <dd data-testid="platform-trust-bound-at">
            {formatTimestamp(platform.platform_tls_bound_at)}
          </dd>
        </div>
        <div>
          <dt>bound_platform_ip（只读）</dt>
          <dd data-testid="platform-trust-bound-ip">{platform.bound_platform_ip ?? '未绑定'}</dd>
        </div>
        <div>
          <dt>绑定人</dt>
          <dd data-testid="platform-trust-actor">
            {platform.platform_tls_actor ?? '未绑定'}
          </dd>
        </div>
        <div>
          <dt>探测端口（仅取证书）</dt>
          <dd data-testid="platform-trust-probe-port">
            <UnknownValue value={platform.platform_tls_probe_port ?? 9094} />
          </dd>
        </div>
        <div>
          <dt>最近错误</dt>
          <dd className="text-critical" data-testid="platform-trust-error">
            {platform.platform_tls_last_error ?? '无'}
          </dd>
        </div>
      </dl>
      <p className="settings-hint" data-testid="platform-trust-policy">
        强制 TLS ≥ 1.2、SAN 含 IP:platform_ip、remote IP == platform_ip 与叶子 pin
        双约束；无明文回退、无跳过校验开关。更换 IP 会先失效旧信任再重绑，期间所有平台出站
        fail-closed。remote IP 检查用于发现误配和漂移，MITM 防护依赖叶子 pin 与标准
        hostname/SAN 校验。
      </p>

      {!bound ? (
        <p className="text-critical" data-testid="platform-trust-unbound-warning">
          尚未绑定平台证书：Kafka/MinIO/平台 API 出站全部 fail-closed。
        </p>
      ) : null}

      {canWrite ? (
        <div className="platform-trust__actions">
          <span className="settings-hint" data-testid="platform-trust-target">
            探测目标（只读，取自已保存平台目标）：{savedTarget === '' ? '未保存' : savedTarget}
          </span>
          <Button
            type="primary"
            size="small"
            loading={busy}
            disabled={disabled || busy || savedTarget === ''}
            onClick={handleProbe}
            data-testid="platform-trust-probe"
          >
            获取证书
          </Button>
          <Button
            size="small"
            loading={busy}
            disabled={disabled || busy || probe === null}
            onClick={handleBind}
            data-testid="platform-trust-bind"
          >
            确认绑定
          </Button>
          <Button
            status="danger"
            size="small"
            loading={busy}
            disabled={disabled || busy || !bound}
            onClick={handleRevoke}
            data-testid="platform-trust-revoke"
          >
            解绑（先失效旧信任）
          </Button>
        </div>
      ) : null}

      {platform.saved_platform_ip_audit_pending ? (
        <p className="settings-hint" data-testid="platform-trust-audit-pending">
          已保存，结果审计待重试（audit_result_pending）
        </p>
      ) : null}
      {error !== null ? (
        <p role="alert" className="text-critical" data-testid="platform-trust-action-error">
          {error}
        </p>
      ) : null}
      {status !== null ? (
        <p className="settings-hint" data-testid="platform-trust-action-status">
          {status}
        </p>
      ) : null}

      {probe !== null ? (
        <div className="platform-trust__probe" data-testid="platform-trust-probe-result">
          <h4>待确认证书（probe {probe.probe_id}）</h4>
          <dl className="detail-grid settings-meta">
            <div>
              <dt>subject / issuer</dt>
              <dd>
                {probe.subject} / {probe.issuer}
              </dd>
            </div>
            <div>
              <dt>SAN</dt>
              <dd data-testid="platform-trust-probe-sans">{probe.sans.join(', ')}</dd>
            </div>
            <div>
              <dt>叶子 DER SHA-256</dt>
              <dd className="mono" data-testid="platform-trust-probe-leaf">
                {probe.leaf_der_sha256}
              </dd>
            </div>
            <div>
              <dt>SPKI SHA-256</dt>
              <dd className="mono">{probe.spki_sha256}</dd>
            </div>
            <div>
              <dt>serial / 有效期</dt>
              <dd>
                {probe.serial_number} · {probe.validity_days} 天
              </dd>
            </div>
            <div>
              <dt>probe 过期</dt>
              <dd>{formatTimestamp(probe.probe_expires_at)}</dd>
            </div>
          </dl>
          {probe.is_ca ? (
            <p className="text-critical" data-testid="platform-trust-probe-ca-warning">
              证书为 CA:TRUE（owner 已接受该风险）；信任锚仍是叶子 DER pin。
            </p>
          ) : null}
          {probe.accepted_risk !== undefined ? (
            <p className="settings-hint" data-testid="platform-trust-accepted-risk">
              {probe.accepted_risk}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
