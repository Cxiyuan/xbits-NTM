import { DataTable, type DataTableColumn } from './DataTable';
import { StateBadge } from './StateBadge';
import { UnknownValue } from './UnknownValue';
import type { ApiError } from '../api/errors';
import type { ResourceSample } from '../api/types';
import { formatBytes, formatTimestamp } from '../format';

const BYTE_RESOURCE_KINDS = new Set([
  'memory_bytes',
  'disk_bytes',
  'ring_bytes',
  'pcap_staging_bytes',
]);

/** A resource sample older than this, relative to the snapshot, is STALE. */
export const RESOURCE_SAMPLE_STALE_MS = 60_000;

function formatResourceValue(sample: ResourceSample, value: number): string {
  return BYTE_RESOURCE_KINDS.has(sample.kind) ? formatBytes(value) : String(value);
}

export function isResourceSampleStale(
  sample: ResourceSample,
  referenceTime: string | Date | number | null | undefined,
): boolean {
  if (sample.sampled_at === null || referenceTime === null || referenceTime === undefined) {
    return false;
  }
  const sampledMs =
    typeof sample.sampled_at === 'string' ? Date.parse(sample.sampled_at) : Number.NaN;
  const referenceMs =
    referenceTime instanceof Date
      ? referenceTime.getTime()
      : typeof referenceTime === 'number'
        ? referenceTime
        : Date.parse(referenceTime);
  if (Number.isNaN(sampledMs) || Number.isNaN(referenceMs)) {
    return false;
  }
  return referenceMs - sampledMs > RESOURCE_SAMPLE_STALE_MS;
}

function resourceColumns(
  referenceTime: string | Date | number | null | undefined,
): DataTableColumn<ResourceSample>[] {
  return [
    { key: 'kind', title: '资源', dataIndex: 'kind', width: 160 },
    { key: 'component', title: '组件', dataIndex: 'component', width: 160 },
    {
      key: 'current',
      title: '当前',
      width: 140,
      align: 'right',
      render: (_value, sample) => (
        <UnknownValue
          value={sample.current}
          format={(value) => formatResourceValue(sample, value)}
        />
      ),
    },
    {
      key: 'limit',
      title: '限额',
      width: 140,
      align: 'right',
      render: (_value, sample) => (
        <UnknownValue
          value={sample.limit}
          format={(value) => formatResourceValue(sample, value)}
        />
      ),
    },
    {
      key: 'ratio',
      title: '占比',
      width: 100,
      align: 'right',
      render: (_value, sample) => (
        <UnknownValue
          value={sample.ratio}
          format={(value) => `${(value * 100).toFixed(1)}%`}
        />
      ),
    },
    {
      key: 'state',
      title: '状态',
      width: 160,
      render: (_value, sample) => (
        <>
          <StateBadge state={sample.state} />
          {isResourceSampleStale(sample, referenceTime) ? (
            <span
              className="state-badge state-badge--critical"
              data-testid={`resource-stale-${sample.kind}:${sample.component}`}
            >
              STALE
            </span>
          ) : null}
        </>
      ),
    },
    {
      key: 'sampled_at',
      title: '采样时间',
      width: 200,
      render: (_value, sample) => formatTimestamp(sample.sampled_at),
    },
  ];
}

export interface ResourceTableProps {
  readonly resources: ReadonlyArray<ResourceSample>;
  readonly loading?: boolean;
  /** API failure for the whole resource section, shown instead of a fake empty. */
  readonly error?: ApiError | Error | string | null;
  /** Snapshot reference time; a sample older than 60 s is marked STALE. */
  readonly referenceTime?: string | Date | number | null;
}

export function ResourceTable({
  resources,
  loading = false,
  error = null,
  referenceTime = null,
}: ResourceTableProps) {
  return (
    <DataTable<ResourceSample>
      rowKey={(sample) => `${sample.kind}:${sample.component}`}
      columns={resourceColumns(referenceTime)}
      data={resources}
      loading={loading}
      error={error}
      empty="本快照没有资源采样"
    />
  );
}
