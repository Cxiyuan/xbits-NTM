import { CapabilityUnavailable } from '../components/CapabilityUnavailable';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { StateBadge } from '../components/StateBadge';
import { useFilters } from '../api/queries';
import type { FilterStatus } from '../api/types';
import { formatTimestamp } from '../format';

const FILTER_COLUMNS: DataTableColumn<FilterStatus>[] = [
  { key: 'id', title: '过滤器 ID', dataIndex: 'id', width: 180 },
  {
    key: 'revision',
    title: 'Revision',
    width: 100,
    align: 'right',
    render: (_value, filter) => String(filter.revision),
  },
  { key: 'version', title: '版本', dataIndex: 'version', width: 110 },
  { key: 'hash', title: 'Hash', dataIndex: 'hash', width: 260 },
  {
    key: 'interface',
    title: '接口',
    width: 120,
    render: (_value, filter) => filter.interface ?? '未知',
  },
  {
    key: 'rules',
    title: '规则数',
    dataIndex: 'rules',
    width: 90,
    align: 'right',
  },
  {
    key: 'apply_state',
    title: '应用状态',
    width: 130,
    render: (_value, filter) => <StateBadge state={filter.apply_state} />,
  },
  {
    key: 'updated_at',
    title: '更新时间',
    width: 200,
    render: (_value, filter) => formatTimestamp(filter.updated_at),
  },
  {
    key: 'last_error',
    title: '最近错误',
    width: 240,
    render: (_value, filter) =>
      filter.last_error === undefined || filter.last_error === null
        ? '无'
        : `${filter.last_error.code}: ${filter.last_error.message}`,
  },
];

export function FiltersPage() {
  const filters = useFilters();

  return (
    <PageLayout title="过滤器" description="只读列表；编辑与应用属于 P2。">
      <QueryStatus query={filters} />

      <PageSection title="规则列表">
        <DataTable<FilterStatus>
          rowKey="id"
          columns={FILTER_COLUMNS}
          data={filters.data?.items ?? []}
          loading={filters.isLoading}
          empty="当前没有过滤器"
        />
      </PageSection>

      <PageSection title="规则内容">
        <CapabilityUnavailable
          feature="单条规则回读与结构化编辑"
          detail="本页只展示列表，不推断规则内容。"
        />
      </PageSection>

      <PageSection title="应用与并发冲突">
        <CapabilityUnavailable
          feature="应用过滤器（PUT /v1/filters/{id}）"
          detail="P2 写操作；P1 不提供编辑入口。"
        />
      </PageSection>
    </PageLayout>
  );
}
