import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/dist/css/arco.css';
import '../styles.css';
import './probe.css';
import { StrictMode, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import {
  Button,
  DatePicker,
  Dropdown,
  Form,
  Input,
  Menu,
  Message,
  Modal,
  Notification,
  Popconfirm,
  Select,
  Table,
  Tooltip,
  type TableProps,
} from '@arco-design/web-react';
import overlayContract from '../../overlay-contract.json';

const selectOptions = [
  { value: 'alpha', label: 'Alpha' },
  { value: 'beta', label: 'Beta' },
];

/**
 * Opens every overlay class the contract covers — Modal, Select, DatePicker,
 * Tooltip, Dropdown, Popconfirm — plus the imperative Message/Notification
 * surfaces and a Form.List that adds and removes rows. Each overlay is opened
 * by the strict-CSP test, which measures the locating node's rectangle,
 * re-checks the `<style>` count and checks for CSP violations.
 *
 * Triggers carry `data-testid` so the test locates them by test id, and the
 * overlay nodes themselves are found by ARIA role. The probe, the app, and
 * the test never select a component class name.
 *
 * The probe deliberately avoids the three upstream call sites that write the
 * `style` attribute as a string (`Input.TextArea` with autoSize, `Watermark`,
 * `Typography` CSS ellipsis); see `scripts/check-csp-strings.mjs`.
 */
function OverlayProbe() {
  const [modalOpen, setModalOpen] = useState(false);
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [tooltipOpen, setTooltipOpen] = useState(false);
  const [popconfirmOpen, setPopconfirmOpen] = useState(false);

  return (
    <div className="csp-probe">
      <Button type="primary" data-testid="primary-action">
        Primary action
      </Button>
      <div className="csp-probe__select" data-testid="open-select">
        <Select defaultValue="alpha" options={selectOptions} />
      </div>
      <div className="csp-probe__datepicker" data-testid="open-datepicker">
        <DatePicker />
      </div>
      <Button data-testid="open-modal" onClick={() => setModalOpen(true)}>
        Open modal
      </Button>
      <Dropdown
        droplist={
          <Menu>
            <Menu.Item key="one">One</Menu.Item>
            <Menu.Item key="two">Two</Menu.Item>
          </Menu>
        }
        trigger="click"
        popupVisible={dropdownOpen}
        onVisibleChange={setDropdownOpen}
      >
        <Button data-testid="open-dropdown">Open dropdown</Button>
      </Dropdown>
      <Tooltip
        content="Tooltip content"
        popupVisible={tooltipOpen}
        onVisibleChange={setTooltipOpen}
      >
        <Button data-testid="open-tooltip" onClick={() => setTooltipOpen(true)}>
          Open tooltip
        </Button>
      </Tooltip>
      <Popconfirm
        title="Remove row?"
        content="This removes the row from the form list."
        okText="Remove"
        cancelText="Cancel"
        popupVisible={popconfirmOpen}
        onVisibleChange={setPopconfirmOpen}
        onOk={() => setPopconfirmOpen(false)}
        onCancel={() => setPopconfirmOpen(false)}
      >
        <Button data-testid="open-popconfirm">Open popconfirm</Button>
      </Popconfirm>
      <Button
        data-testid="push-message"
        onClick={() => Message.info({ content: 'Probe message' })}
      >
        Push message
      </Button>
      <Button
        data-testid="push-notification"
        onClick={() =>
          Notification.info({ title: 'Probe notification', content: 'Probe body' })
        }
      >
        Push notification
      </Button>
      <Form className="csp-probe__form">
        <Form.List field="rows">
          {(fields, { add, remove }) => (
            <>
              {fields.map((item, index) => (
                <Form.Item key={item.key} field={`${item.field}.name`} label={`Row ${index}`}>
                  <Input />
                </Form.Item>
              ))}
              <Button data-testid="add-row" onClick={() => add()}>
                Add row
              </Button>
              <Button
                data-testid="remove-row"
                disabled={fields.length === 0}
                onClick={() => {
                  if (fields.length > 0) {
                    remove(fields.length - 1);
                  }
                }}
              >
                Remove row
              </Button>
            </>
          )}
        </Form.List>
      </Form>
      <Modal
        visible={modalOpen}
        onCancel={() => setModalOpen(false)}
        title="CSP modal"
        footer={null}
        closable={false}
        autoFocus={false}
        focusLock={false}
        wrapClassName="ui-modal-scroll-lock"
      >
        <p>Modal body</p>
      </Modal>
    </div>
  );
}

const TABLE_PROBE = overlayContract.tableProbe;
const TABLE_ROWS: Record<string, string>[] = Array.from(
  { length: TABLE_PROBE.rowCount },
  (_, rowIndex) => {
    const row: Record<string, string> = {
      id: `row-${String(rowIndex + 1).padStart(4, '0')}`,
    };
    for (const column of TABLE_PROBE.columns) {
      row[column.key] = `${column.title} row ${rowIndex + 1}`;
    }
    return row;
  },
);

const TABLE_COLUMNS: TableProps<(typeof TABLE_ROWS)[number]>['columns'] =
  TABLE_PROBE.columns.map((column, columnIndex) => ({
    key: column.key,
    dataIndex: column.key,
    title: column.title,
    width: column.width,
    fixed:
      columnIndex === 0
        ? 'left'
        : columnIndex === TABLE_PROBE.columns.length - 1
          ? 'right'
          : undefined,
    // Test ids are attached here so the strict-CSP test can locate header
    // cells without relying on a component class name. Body cells are located
    // by their position inside the row, which is in column order.
    onHeaderCell: () => ({ 'data-testid': `table-header-${column.key}` }),
  }));

// The virtualized body is the scroll container; pass a test id through the
// virtual-list props so the test can scroll it without a class selector.
const TABLE_VIRTUAL_LIST_PROPS = {
  'data-testid': 'table-body-scroll',
} as unknown as TableProps<(typeof TABLE_ROWS)[number]>['virtualListProps'];

function TableHeaderScroll(props: { className?: string; children?: ReactNode }) {
  return (
    <div className={props.className} data-testid="table-header-scroll">
      {props.children}
    </div>
  );
}

/**
 * Strict-CSP proof for the table layer: 12 explicitly sized columns with a
 * fixed left column, a fixed right column, selection, pagination and
 * virtualization all active on one table. The widths, row count and scroll
 * extent come from `overlay-contract.json`, which the test reads as well.
 */
function TableProbe() {
  const [selectedRowKeys, setSelectedRowKeys] = useState<(string | number)[]>([]);
  const [currentPage, setCurrentPage] = useState(1);

  return (
    <section className="csp-probe__table-section" data-testid="table-section">
      <div className="csp-probe__selection-count" data-testid="selected-count">
        {selectedRowKeys.length}
      </div>
      <div className="csp-probe__table" data-testid="table-probe">
        <Table<Record<string, string>>
          rowKey="id"
          columns={TABLE_COLUMNS}
          data={TABLE_ROWS}
          virtualized
          scroll={{ x: TABLE_PROBE.scrollX, y: TABLE_PROBE.scrollY }}
          rowSelection={{
            type: 'checkbox',
            fixed: true,
            columnWidth: TABLE_PROBE.selectionColumnWidth,
            selectedRowKeys,
            onChange: (keys) => setSelectedRowKeys(keys),
          }}
          pagination={{
            current: currentPage,
            pageSize: TABLE_PROBE.pageSize,
            total: TABLE_PROBE.rowCount,
            onChange: (page) => setCurrentPage(page),
          }}
          components={{ header: { wrapper: TableHeaderScroll } }}
          virtualListProps={TABLE_VIRTUAL_LIST_PROPS}
          onRow={(record) => ({
            'data-testid': 'table-row',
            'data-row-id': record.id,
          })}
        />
      </div>
    </section>
  );
}

/**
 * Strict-CSP proof for the form layer: two required fields and a real submit
 * button. `Form` installs its own submit handler, so an empty submit reaches
 * the component's validation and renders both required-field messages.
 */
function RequiredFormProbe() {
  return (
    <Form className="csp-probe__required-form" onSubmit={() => undefined}>
      <Form.Item
        field="name"
        label="Name"
        rules={[{ required: true, message: 'Name is required' }]}
      >
        <Input data-testid="required-name" />
      </Form.Item>
      <Form.Item
        field="email"
        label="Email"
        rules={[{ required: true, message: 'Email is required' }]}
      >
        <Input data-testid="required-email" />
      </Form.Item>
      <Button htmlType="submit" data-testid="submit-required-form">
        Submit required form
      </Button>
    </Form>
  );
}

const container = document.getElementById('root');
if (container === null) {
  throw new Error('root container is missing');
}

createRoot(container).render(
  <StrictMode>
    <OverlayProbe />
    <TableProbe />
    <RequiredFormProbe />
  </StrictMode>,
);
