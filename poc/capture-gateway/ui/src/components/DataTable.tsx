import { Table } from '@arco-design/web-react';
import type { TableProps } from '@arco-design/web-react';
import type { ReactNode } from 'react';
import {
  ApiError,
  capabilityUnavailableFeature,
  formatApiError,
  formatApiErrorDetail,
  isCapabilityUnavailable,
} from '../api/errors';
import { CapabilityUnavailable } from './CapabilityUnavailable';

/** One column in the project table component. */
export interface DataTableColumn<T> {
  /** Stable column key. Defaults to `dataIndex` when omitted. */
  readonly key?: string | number;
  readonly title: ReactNode;
  /** Record field rendered when `render` is absent. */
  readonly dataIndex?: string;
  readonly render?: (value: unknown, record: T, index: number) => ReactNode;
  /** Explicit width. Every page table must set one per column. */
  readonly width?: number | string;
  /** Pin the column to an edge while the body scrolls. */
  readonly fixed?: 'left' | 'right';
  readonly align?: 'left' | 'center' | 'right';
}

/** Controlled selection state. Keys are owned by the caller. */
export interface DataTableRowSelection {
  readonly selectedRowKeys?: ReadonlyArray<string | number>;
  readonly onChange?: (keys: (string | number)[]) => void;
  readonly columnWidth?: number;
  readonly fixed?: boolean;
}

/** Controlled pagination state. The caller owns the current page. */
export interface DataTablePagination {
  readonly page: number;
  readonly pageSize: number;
  readonly total: number;
  readonly onChange: (page: number, pageSize: number) => void;
}

export interface DataTableProps<T> {
  readonly columns: ReadonlyArray<DataTableColumn<T>>;
  readonly data: ReadonlyArray<T>;
  readonly rowKey?: TableProps<T>['rowKey'];
  readonly loading?: boolean;
  /** Readable inline error state; never a toast. */
  readonly error?: ApiError | Error | string | null;
  /** Explicit empty state, rendered only when there is no data and no error. */
  readonly empty?: ReactNode;
  readonly pagination?: DataTablePagination;
  readonly rowSelection?: DataTableRowSelection;
  readonly virtualized?: boolean;
  readonly scroll?: { readonly x?: number | string; readonly y?: number | string };
}

function errorText(error: ApiError | Error | string): string {
  if (typeof error === 'string') {
    return error;
  }
  if (error instanceof ApiError) {
    return formatApiError(error);
  }
  return error.message.length > 0 ? error.message : error.name;
}

/** Stable key for a column, mirroring Arco's own fallback order. */
function columnKeyFor<T>(column: DataTableColumn<T>, index: number): string | number {
  return column.key ?? column.dataIndex ?? index;
}

/** Stable row identifier, mirroring Arco's `rowKey` contract. */
function rowKeyFor<T>(
  record: T,
  rowKey: DataTableProps<T>['rowKey'],
  index: number,
): string {
  if (typeof rowKey === 'function') {
    return String(rowKey(record));
  }
  const value = (record as Record<string, unknown>)[String(rowKey ?? 'key')];
  return value === undefined || value === null ? String(index) : String(value);
}

/**
 * The project's single table component. Arco provides the rendering; this
 * wrapper owns the CSP contract (no inline style, explicit widths, static
 * stylesheet only) and the shared loading / error / empty states.
 */
export function DataTable<T>({
  columns,
  data,
  rowKey,
  loading = false,
  error = null,
  empty = '暂无数据',
  pagination,
  rowSelection,
  virtualized = false,
  scroll,
}: DataTableProps<T>) {
  if (error !== null && error !== undefined) {
    if (error instanceof ApiError && isCapabilityUnavailable(error)) {
      return (
        <div data-testid="data-table-unavailable">
          <CapabilityUnavailable
            feature={capabilityUnavailableFeature(error)}
            detail={formatApiErrorDetail(error)}
          />
        </div>
      );
    }
    return (
      <div
        className="data-table-state data-table-state--error"
        data-testid="data-table-error"
        role="alert"
      >
        {errorText(error)}
      </div>
    );
  }

  if (loading && data.length === 0) {
    return (
      <div
        className="data-table-state data-table-state--loading"
        data-testid="data-table-loading"
        role="status"
        aria-busy="true"
      >
        加载中…
      </div>
    );
  }

  if (data.length === 0) {
    return (
      <div
        className="data-table-state data-table-state--empty"
        data-testid="data-table-empty"
        role="status"
      >
        {empty}
      </div>
    );
  }

  const tableColumns = columns.map((column, index) => {
    const key = columnKeyFor(column, index);
    return {
      ...column,
      key,
      onHeaderCell: () => ({ 'data-testid': `dt-header-${String(key)}` }),
    };
  }) as unknown as TableProps<T>['columns'];
  const tablePagination: TableProps<T>['pagination'] =
    pagination === undefined
      ? false
      : {
          current: pagination.page,
          pageSize: pagination.pageSize,
          total: pagination.total,
          onChange: pagination.onChange,
        };
  const tableRowSelection: TableProps<T>['rowSelection'] =
    rowSelection === undefined
      ? undefined
      : {
          type: 'checkbox',
          selectedRowKeys: rowSelection.selectedRowKeys === undefined
            ? undefined
            : [...rowSelection.selectedRowKeys],
          onChange: (keys) => rowSelection.onChange?.(keys),
          ...(rowSelection.columnWidth === undefined
            ? {}
            : { columnWidth: rowSelection.columnWidth }),
          ...(rowSelection.fixed === undefined ? {} : { fixed: rowSelection.fixed }),
        };

  return (
    <Table<T>
      rowKey={rowKey}
      columns={tableColumns}
      data={data as T[]}
      loading={loading}
      pagination={tablePagination}
      rowSelection={tableRowSelection}
      virtualized={virtualized}
      scroll={scroll}
      virtualListProps={{ threshold: 1 }}
      onRow={(record, index) => ({
        'data-testid': 'dt-row',
        'data-row-key': rowKeyFor(record, rowKey, index),
      })}
    />
  );
}
