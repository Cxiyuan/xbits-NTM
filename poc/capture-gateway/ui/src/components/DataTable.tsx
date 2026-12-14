import { Table } from '@arco-design/web-react';
import type { TableProps } from '@arco-design/web-react';
import type { ReactNode } from 'react';
import { ApiError } from '../api/errors';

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
  /**
   * Test-only header cell hook. The strict-CSP probe attaches `data-testid`
   * here so the browser test never selects a component class name.
   */
  readonly onHeaderCell?: () => Record<string, unknown>;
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
  /**
   * Probe-only pass-throughs. The strict-CSP table proof needs the header
   * wrapper, the virtual scroll container and per-row test ids; production
   * pages do not set these.
   */
  readonly components?: TableProps<T>['components'];
  readonly onRow?: TableProps<T>['onRow'];
  readonly virtualListProps?: TableProps<T>['virtualListProps'];
}

function errorText(error: ApiError | Error | string): string {
  if (typeof error === 'string') {
    return error;
  }
  if (error instanceof ApiError) {
    const request = error.requestId === null ? '' : `（请求 ${error.requestId}）`;
    return `${error.code}: ${error.message}${request}`;
  }
  return error.message.length > 0 ? error.message : error.name;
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
  components,
  onRow,
  virtualListProps,
}: DataTableProps<T>) {
  if (error !== null && error !== undefined) {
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

  const tableColumns = columns as unknown as TableProps<T>['columns'];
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
      components={components}
      onRow={onRow}
      virtualListProps={virtualListProps}
    />
  );
}
