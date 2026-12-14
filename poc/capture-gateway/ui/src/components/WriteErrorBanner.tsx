import { Alert, Button } from '@arco-design/web-react';
import type { WriteErrorInfo } from '../api/write';
import { UNKNOWN_LABEL } from '../format';
import { CapabilityUnavailable } from './CapabilityUnavailable';

export interface WriteErrorBannerProps {
  readonly info: WriteErrorInfo;
  /** Feature name shown in the neutral 501 capability placeholder. */
  readonly feature?: string;
  /** Retry the identical request with the same Idempotency-Key (503/network). */
  readonly onRetry?: () => void;
  readonly retrying?: boolean;
  readonly testId?: string;
}

function ErrorMeta({ info }: { readonly info: WriteErrorInfo }) {
  return (
    <div className="write-error__meta">
      <div>
        错误码：{info.code}
        {info.rawMessage === '' ? null : ` · ${info.rawMessage}`}
      </div>
      <div>请求 ID：{info.requestId ?? UNKNOWN_LABEL}</div>
    </div>
  );
}

/** Shared write error display: mapped Chinese copy, code/message/request_id. */
export function WriteErrorBanner({
  info,
  feature = '该操作',
  onRetry,
  retrying = false,
  testId = 'write-error',
}: WriteErrorBannerProps) {
  if (info.neutral) {
    return (
      <div data-testid={testId} data-error-kind={info.kind}>
        <CapabilityUnavailable
          feature={feature}
          badge={info.title}
          detail={`${info.title}（${info.code}）`}
        />
        {info.requestId === null ? null : (
          <div className="write-error__meta">请求 ID：{info.requestId}</div>
        )}
      </div>
    );
  }
  return (
    <div
      className="write-error"
      data-testid={testId}
      data-error-kind={info.kind}
      role="alert"
    >
      <Alert
        type={info.kind === 'validation' ? 'warning' : 'error'}
        showIcon={false}
        content={
          <div className="write-error__body">
            <div className="write-error__title">{info.title}</div>
            <ErrorMeta info={info} />
            {info.retryableSameKey && onRetry !== undefined ? (
              <Button size="small" loading={retrying} onClick={onRetry}>
                重试
              </Button>
            ) : null}
          </div>
        }
      />
    </div>
  );
}
