import { DataTable, type DataTableColumn } from '../components/DataTable';
import { FilterApplyStateBadge } from '../components/FilterApplyStateBadge';
import { PageLayout, PageSection } from '../components/PageLayout';
import { QueryStatus } from '../components/QueryStatus';
import { UnknownValue } from '../components/UnknownValue';
import { useFilters } from '../api/queries';
import type { FilterStatus } from '../api/types';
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
];

export const FILTER_TABLE_WIDTH = FILTER_COLUMNS.reduce(
  (total, column) => total + (typeof column.width === 'number' ? column.width : 0),
  0,
);

export const FILTER_TABLE_SCROLL = { x: FILTER_TABLE_WIDTH, y: 480 } as const;

export function FiltersPage() {
  const filters = useFilters();
  const items = Array.isArray(filters.data?.items) ? filters.data.items : [];
  const errored = items.filter(
    (filter) => filterLastErrorText(filter.last_error) !== '无',
  );

  return (
    <PageLayout
      title="过滤器"
      description="过滤器状态列表：应用版本、规则数与最近错误。"
    >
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
        <DataTable<FilterStatus>
          rowKey="id"
          columns={FILTER_COLUMNS}
          data={items}
          loading={filters.isLoading}
          error={filters.data === undefined ? filters.error : null}
          empty="当前没有过滤器"
          virtualized
          scroll={FILTER_TABLE_SCROLL}
        />
      </PageSection>
    </PageLayout>
  );
}
