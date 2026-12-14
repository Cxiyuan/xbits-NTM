import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import {
  DataTable,
  type DataTableColumn,
  type DataTableProps,
} from './DataTable';
import { ApiError } from '../api/errors';

interface Row {
  readonly id: string;
  readonly name: string;
}

const COLUMNS: DataTableColumn<Row>[] = [
  { key: 'name', title: '名称', dataIndex: 'name', width: 120 },
];

const ROWS: Row[] = [
  { id: 'row-1', name: 'first' },
  { id: 'row-2', name: 'second' },
];

describe('DataTable states', () => {
  it('renders the loading state distinctly from the empty state', () => {
    render(<DataTable columns={COLUMNS} data={[]} rowKey="id" loading />);

    expect(screen.getByTestId('data-table-loading')).toHaveTextContent('加载中');
    expect(screen.queryByTestId('data-table-empty')).not.toBeInTheDocument();
  });

  it('renders a readable inline error, not a toast', () => {
    render(
      <DataTable
        columns={COLUMNS}
        data={ROWS}
        rowKey="id"
        error={
          new ApiError({
            status: 503,
            code: 'SERVICE_UNAVAILABLE',
            message: 'capture gateway is not ready',
            requestId: 'req-1',
          })
        }
      />,
    );

    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('服务不可用');
    expect(alert).toHaveTextContent('SERVICE_UNAVAILABLE');
    expect(alert).toHaveTextContent('capture gateway is not ready');
    expect(alert).toHaveTextContent('request_id');
    expect(alert).toHaveTextContent('req-1');
  });

  it('renders 501/recorder_unavailable as a non-red capability placeholder', () => {
    const { rerender } = render(
      <DataTable
        columns={COLUMNS}
        data={ROWS}
        rowKey="id"
        error={
          new ApiError({
            status: 501,
            code: 'recorder_unavailable',
            message: 'recorder is not implemented',
            requestId: 'req-501',
          })
        }
      />,
    );

    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('能力不可用');
    expect(screen.getByRole('status')).toHaveTextContent('录制未实现（P1）');
    expect(screen.getByRole('status')).toHaveTextContent('req-501');
    expect(screen.queryByTestId('data-table-error')).not.toBeInTheDocument();

    rerender(
      <DataTable
        columns={COLUMNS}
        data={ROWS}
        rowKey="id"
        error={
          new ApiError({
            status: 501,
            code: 'NOT_IMPLEMENTED',
            message: 'endpoint is not implemented',
            requestId: 'req-501b',
          })
        }
      />,
    );
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('能力不可用');
    expect(screen.getByTestId('data-table-unavailable')).toBeVisible();
  });

  it('renders an explicit empty state, not a zero or an empty table', () => {
    render(
      <DataTable
        columns={COLUMNS}
        data={[]}
        rowKey="id"
        empty="没有可显示的记录"
      />,
    );

    expect(screen.getByTestId('data-table-empty')).toHaveTextContent('没有可显示的记录');
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(screen.queryByText('0')).not.toBeInTheDocument();
  });
});

describe('DataTable pagination and selection', () => {
  it('reports the requested page through the controlled pagination callback', () => {
    const onChange = vi.fn();
    render(
      <DataTable
        columns={COLUMNS}
        data={ROWS}
        rowKey="id"
        pagination={{ page: 1, pageSize: 2, total: 6, onChange }}
      />,
    );

    fireEvent.click(screen.getByLabelText('第 2 页'));

    expect(onChange).toHaveBeenCalledWith(2, 2);
  });

  it('honours controlled selected keys and reports the next key set', () => {
    const onChange = vi.fn();
    render(
      <DataTable
        columns={COLUMNS}
        data={ROWS}
        rowKey="id"
        rowSelection={{ selectedRowKeys: ['row-1'], onChange }}
      />,
    );

    const checkboxes = screen.getAllByRole('checkbox');
    expect(checkboxes[1]).toBeChecked();
    expect(checkboxes[2]).not.toBeChecked();

    fireEvent.click(checkboxes[2] as HTMLInputElement);

    expect(onChange).toHaveBeenCalledWith(['row-1', 'row-2']);
  });

  it('mounts without inserting a <style> element', () => {
    const { container } = render(
      <DataTable columns={COLUMNS} data={ROWS} rowKey="id" />,
    );

    expect(container.querySelectorAll('style')).toHaveLength(0);
  });
});

describe('DataTable public API', () => {
  it('emits stable header and row attributes derived from the data', () => {
    render(<DataTable columns={COLUMNS} data={ROWS} rowKey="id" />);

    expect(screen.getByTestId('dt-header-name')).toHaveTextContent('名称');
    expect(
      screen.getAllByTestId('dt-row').map((row) => row.getAttribute('data-row-key')),
    ).toEqual(['row-1', 'row-2']);
  });

  it('does not accept the removed probe-only members at compile time', () => {
    const columns = COLUMNS;
    const data = ROWS;

    const withComponents: DataTableProps<Row> = {
      columns,
      data,
      // @ts-expect-error DataTableProps.components was removed
      components: {},
    };
    const withOnRow: DataTableProps<Row> = {
      columns,
      data,
      // @ts-expect-error DataTableProps.onRow was removed
      onRow: () => ({}),
    };
    const withVirtualListProps: DataTableProps<Row> = {
      columns,
      data,
      // @ts-expect-error DataTableProps.virtualListProps was removed
      virtualListProps: {},
    };
    const withHeaderCell: DataTableColumn<Row> = {
      title: '名称',
      // @ts-expect-error DataTableColumn.onHeaderCell was removed
      onHeaderCell: () => ({}),
    };

    expect(
      [withComponents, withOnRow, withVirtualListProps, withHeaderCell],
    ).toHaveLength(4);
  });
});
