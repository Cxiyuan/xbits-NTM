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

function formatResourceValue(sample: ResourceSample, value: number): string {
  return BYTE_RESOURCE_KINDS.has(sample.kind) ? formatBytes(value) : String(value);
}

const RESOURCE_COLUMNS: DataTableColumn<ResourceSample>[] = [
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
    width: 130,
    render: (_value, sample) => <StateBadge state={sample.state} />,
  },
  {
    key: 'sampled_at',
    title: '采样时间',
    width: 200,
    render: (_value, sample) => formatTimestamp(sample.sampled_at),
  },
];

export interface ResourceTableProps {
  readonly resources: ReadonlyArray<ResourceSample>;
  readonly loading?: boolean;
  /** API failure for the whole resource section, shown instead of a fake empty. */
  readonly error?: ApiError | Error | string | null;
}

export function ResourceTable({
  resources,
  loading = false,
  error = null,
}: ResourceTableProps) {
  return (
    <DataTable<ResourceSample>
      rowKey={(sample) => `${sample.kind}:${sample.component}`}
      columns={RESOURCE_COLUMNS}
      data={resources}
      loading={loading}
      error={error}
      empty="本快照没有资源采样"
    />
  );
}
