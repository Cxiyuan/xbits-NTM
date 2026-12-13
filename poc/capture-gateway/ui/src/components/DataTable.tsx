// poc-only, not a stable API
import { Table } from '@arco-design/web-react';
import type { TableProps } from '@arco-design/web-react';

/**
 * Minimal table wrapper for the strict-CSP PoC. It exposes only the props the
 * PoC needs and pins the requested columns to an edge. No sorting, filtering,
 * density or toolbar extensions; P1 must not depend on this component.
 */
export interface DataTableProps<T>
  extends Pick<
    TableProps<T>,
    | 'columns'
    | 'data'
    | 'rowSelection'
    | 'pagination'
    | 'virtualized'
    | 'scroll'
    | 'rowKey'
    | 'onRow'
    | 'components'
    | 'virtualListProps'
  > {
  fixedColumns?: {
    left?: string[];
    right?: string[];
  };
}

// poc-only, not a stable API
export function DataTable<T>({ columns, fixedColumns, ...tableProps }: DataTableProps<T>) {
  const resolvedColumns =
    fixedColumns === undefined
      ? columns
      : columns?.map((column) => {
          const key = String(column.key ?? column.dataIndex ?? '');
          const fixed = fixedColumns.left?.includes(key)
            ? 'left'
            : fixedColumns.right?.includes(key)
              ? 'right'
              : column.fixed;
          return { ...column, fixed };
        });
  return <Table<T> {...tableProps} columns={resolvedColumns} />;
}
