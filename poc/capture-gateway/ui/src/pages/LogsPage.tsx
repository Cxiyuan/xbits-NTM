import { Input, Select } from '@arco-design/web-react';
import { useState } from 'react';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { WriteErrorBanner } from '../components/WriteErrorBanner';
import {
  isCapabilityUnavailable,
  isInvalidComponentError,
  type ApiError,
} from '../api/errors';
import { useDiagnosticLogs } from '../api/queries';
import type { LogEntry } from '../api/types';
import type { WriteErrorInfo } from '../api/write';
import { UNKNOWN_LABEL, formatTimestamp } from '../format';

export const LOG_SEVERITIES = ['DEBUG', 'INFO', 'WARN', 'ERROR', 'CRITICAL'] as const;
export type LogSeverity = (typeof LOG_SEVERITIES)[number];

export function isLogSeverity(value: string | null | undefined): value is LogSeverity {
  return (
    typeof value === 'string' &&
    (LOG_SEVERITIES as readonly string[]).includes(value)
  );
}

function severityClass(severity: string | null | undefined): string {
  if (severity === 'WARN') {
    return 'state-badge state-badge--warning';
  }
  if (severity === 'ERROR' || severity === 'CRITICAL') {
    return 'state-badge state-badge--critical';
  }
  return 'state-badge state-badge--normal';
}

export function LogSeverityBadge({ severity }: { readonly severity: string | null | undefined }) {
  if (!isLogSeverity(severity)) {
    return (
      <span
        className="state-badge state-badge--critical"
        data-severity="critical"
        data-state="UNKNOWN"
      >
        {UNKNOWN_LABEL}
      </span>
    );
  }
  return (
    <span
      className={severityClass(severity)}
      data-severity={
        severity === 'ERROR' || severity === 'CRITICAL'
          ? 'critical'
          : severity === 'WARN'
            ? 'warning'
            : 'normal'
      }
      data-state={severity}
    >
      {severity}
    </span>
  );
}

function textOrUnknown(value: string | null | undefined): string {
  return typeof value === 'string' && value.trim() !== ''
    ? value
    : UNKNOWN_LABEL;
}

function LogMessageCell({ message }: { readonly message: string | null | undefined }) {
  const text = textOrUnknown(message);
  const title = typeof message === 'string' && message !== '' ? message : undefined;
  return (
    <span className="log-message-cell" title={title} data-testid="log-message">
      {text}
    </span>
  );
}

export const LOG_COLUMNS: DataTableColumn<LogEntry>[] = [
  {
    key: 'timestamp',
    title: '时间',
    width: 220,
    fixed: 'left',
    render: (_value, entry) => formatTimestamp(entry.timestamp),
  },
  {
    key: 'severity',
    title: '级别',
    width: 120,
    render: (_value, entry) => <LogSeverityBadge severity={entry.severity} />,
  },
  {
    key: 'component',
    title: 'component',
    width: 170,
    render: (_value, entry) => textOrUnknown(entry.component),
  },
  {
    key: 'code',
    title: 'code',
    width: 200,
    render: (_value, entry) => textOrUnknown(entry.code),
  },
  {
    key: 'message',
    title: 'message',
    width: 380,
    render: (_value, entry) => <LogMessageCell message={entry.message} />,
  },
  {
    key: 'request_id',
    title: 'request_id',
    width: 230,
    render: (_value, entry) => textOrUnknown(entry.request_id),
  },
  {
    key: 'feed_id',
    title: 'feed_id',
    width: 150,
    render: (_value, entry) => textOrUnknown(entry.feed_id),
  },
  {
    key: 'recording_id',
    title: 'recording_id',
    width: 180,
    render: (_value, entry) => textOrUnknown(entry.recording_id),
  },
  {
    key: 'seq',
    title: 'seq',
    width: 100,
    align: 'right',
    render: (_value, entry) => (
      <span className="known-value" data-unknown="false">
        {String(entry.seq)}
      </span>
    ),
  },
];

export const LOG_TABLE_WIDTH = LOG_COLUMNS.reduce(
  (total, column) => total + (typeof column.width === 'number' ? column.width : 0),
  0,
);

export const LOG_TABLE_SCROLL = { x: LOG_TABLE_WIDTH, y: 480 } as const;

const SEVERITY_OPTIONS = [
  { value: 'ALL', label: '全部' },
  ...LOG_SEVERITIES.map((severity) => ({ value: severity, label: severity })),
];

const LIMIT_OPTIONS = ['50', '100', '200', '500'].map((value) => ({
  value,
  label: value,
}));

function logsValidationInfo(error: ApiError): WriteErrorInfo {
  return {
    kind: 'validation',
    title: '查询参数无效',
    code: error.code,
    message: error.message,
    rawMessage: error.message,
    requestId: error.requestId,
    status: error.status,
    retryableSameKey: false,
    refresh: false,
    neutral: false,
  };
}

export function LogsPage() {
  const [severity, setSeverity] = useState<string>('ALL');
  const [component, setComponent] = useState('');
  const [limit, setLimit] = useState(200);

  const logs = useDiagnosticLogs({
    severity: severity === 'ALL' ? '' : severity,
    component,
    limit,
  });
  const items = logs.items;
  const validationError = isInvalidComponentError(logs.error)
    ? logs.error
    : null;
  const showTableError =
    validationError === null &&
    logs.error !== null &&
    items.length === 0 &&
    !logs.isLoading;
  const capabilityError =
    logs.error !== null && isCapabilityUnavailable(logs.error);
  const showQueryError =
    validationError === null &&
    items.length === 0 &&
    !capabilityError;

  return (
    <PageLayout title="诊断日志">
      <QueryStatus query={logs} showError={showQueryError} />

      <PageSection title="日志">
        {validationError === null ? null : (
          <WriteErrorBanner
            info={logsValidationInfo(validationError)}
            feature="诊断日志"
            testId="logs-validation-error"
          />
        )}
        <div className="logs-toolbar" data-testid="logs-toolbar">
          <div className="logs-toolbar__field">
            <span className="logs-toolbar__label">severity</span>
            <Select
              value={severity}
              options={SEVERITY_OPTIONS}
              onChange={(value) => setSeverity(String(value))}
              data-testid="logs-severity"
            />
          </div>
          <div className="logs-toolbar__field">
            <span className="logs-toolbar__label">component</span>
            <Input
              value={component}
              maxLength={64}
              allowClear
              placeholder="component"
              onChange={(value) => setComponent(value)}
              data-testid="logs-component"
            />
          </div>
          <div className="logs-toolbar__field">
            <span className="logs-toolbar__label">limit</span>
            <Select
              value={String(limit)}
              options={LIMIT_OPTIONS}
              onChange={(value) => {
                const parsed = Number(value);
                if (Number.isInteger(parsed)) {
                  setLimit(parsed);
                }
              }}
              data-testid="logs-limit"
            />
          </div>
        </div>
        <DataTable<LogEntry>
          rowKey="seq"
          columns={LOG_COLUMNS}
          data={items}
          loading={logs.isLoading}
          error={showTableError ? logs.error : null}
          empty={validationError === null ? '暂无日志' : '—'}
          virtualized
          scroll={LOG_TABLE_SCROLL}
        />
      </PageSection>
    </PageLayout>
  );
}
