import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/dist/css/arco.css';
import '../styles.css';
import './probe.css';
import { StrictMode, useLayoutEffect, useRef, useState } from 'react';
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
  Tooltip,
} from '@arco-design/web-react';
import { DataTable } from '../components/DataTable';
import type { DataTableColumn } from '../components/DataTable';
import overlayContract from '../../overlay-contract.json';

const selectOptions = [
  { value: 'alpha', label: 'Alpha' },
  { value: 'beta', label: 'Beta' },
];

/**
 * Opens every overlay class the contract covers — Modal, Select, DatePicker,
 * Tooltip, Dropdown, Popconfirm — plus the imperative Message/Notification
 * surfaces and a Form.List that adds, edits, validates and removes rows. Each
 * overlay is opened by the strict-CSP test, which measures the locating node's
 * rectangle, re-checks the `<style>` count and checks for CSP violations.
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
      <FormListProbe />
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

/**
 * Form.List coverage: every added row owns a required field, its own remove
 * button and a live view of the stored values. The test adds, edits,
 * validates and removes rows at least three times and checks that a witness
 * row keeps its value and error state.
 */
function FormListProbe() {
  const [form] = Form.useForm();
  return (
    <Form className="csp-probe__form" form={form} data-testid="form-list-harness">
      <Form.List field="rows">
        {(fields, { add, remove }) => (
          <>
            {fields.map((item, index) => (
              <div
                key={item.key}
                className="csp-probe__form-row"
                data-testid={`form-list-row-${index}`}
              >
                <Form.Item
                  field={`${item.field}.name`}
                  label={`Row ${index}`}
                  rules={[{ required: true, message: 'Row name is required' }]}
                >
                  <Input data-testid={`form-list-input-${index}`} />
                </Form.Item>
                <Button
                  data-testid={`remove-form-list-row-${index}`}
                  onClick={() => remove(index)}
                >
                  Remove row {index}
                </Button>
              </div>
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
      <Form.Item shouldUpdate noStyle>
        {(values) => (
          <div className="csp-probe__form-values" data-testid="form-list-values">
            {JSON.stringify(values)}
          </div>
        )}
      </Form.Item>
    </Form>
  );
}

const TABLE_PROBE = overlayContract.tableProbe;
type TableRow = Record<string, string>;

const TABLE_ROWS: TableRow[] = Array.from(
  { length: TABLE_PROBE.rowCount },
  (_, rowIndex) => {
    const rowId = `${TABLE_PROBE.rowIdPrefix}${String(rowIndex + 1).padStart(4, '0')}`;
    const row: TableRow = { id: rowId };
    for (const column of TABLE_PROBE.columns) {
      row[column.key] = `${rowId}${TABLE_PROBE.tokenSeparator}C${column.key.slice(1)}`;
    }
    return row;
  },
);

const TABLE_COLUMNS: DataTableColumn<TableRow>[] = TABLE_PROBE.columns.map(
  (column) => ({
    key: column.key,
    dataIndex: column.key,
    title: column.title,
    width: column.width,
    fixed: column.key === TABLE_PROBE.fixedRightColumnKey ? 'right' : undefined,
  }),
);

/**
 * The formal `DataTable` emits `data-testid="dt-header-<key>"` on header cells
 * and `data-testid="dt-row"`/`data-row-key` on rows. The virtual body and the
 * header scroll wrapper are internal, so this probe wrapper locates them by
 * structure inside its own subtree and owns their test ids. It never selects a
 * component class name and the formal component has no probe-only props.
 */
function tagTableScrollNodes(root: HTMLDivElement): void {
  const headerTable = root.querySelector('thead')?.closest('table') ?? null;
  const headerScroll = headerTable?.parentElement ?? null;
  const bodyScroll = headerScroll?.nextElementSibling ?? null;
  if (headerScroll instanceof HTMLElement) {
    headerScroll.setAttribute('data-testid', 'table-header-scroll');
  }
  if (bodyScroll instanceof HTMLElement) {
    bodyScroll.setAttribute('data-testid', 'table-body-scroll');
  }
}

/**
 * Strict-CSP proof for the table layer: 250 deterministic rows, 12 explicitly
 * sized columns, C12 pinned right, plus pagination, virtualization and
 * controlled row selection. Widths, offsets and page windows live in
 * `overlay-contract.json`, which the probe and the test both read.
 */
function TableProbe() {
  const [selectedRowKeys, setSelectedRowKeys] = useState<string[]>([]);
  const [currentPage, setCurrentPage] = useState(1);
  const tableRootRef = useRef<HTMLDivElement | null>(null);

  // Tag the internal scroll nodes on every render so the ids survive any
  // pagination or virtualization re-render.
  useLayoutEffect(() => {
    if (tableRootRef.current !== null) {
      tagTableScrollNodes(tableRootRef.current);
    }
  });

  return (
    <section className="csp-probe__table-section" data-testid="table-section">
      <div className="csp-probe__table-status">
        <span data-testid="selected-count">{selectedRowKeys.length}</span>
        <span data-testid="selected-keys">{JSON.stringify(selectedRowKeys)}</span>
      </div>
      <div
        className="csp-probe__table"
        data-testid="table-probe"
        ref={tableRootRef}
      >
        <DataTable<TableRow>
          rowKey="id"
          columns={TABLE_COLUMNS}
          data={TABLE_ROWS}
          virtualized
          scroll={{ x: TABLE_PROBE.scrollX, y: TABLE_PROBE.viewportHeight }}
          rowSelection={{
            fixed: true,
            columnWidth: TABLE_PROBE.selectionColumnWidth,
            selectedRowKeys,
            onChange: (keys) => setSelectedRowKeys(keys.map(String)),
          }}
          pagination={{
            page: currentPage,
            pageSize: TABLE_PROBE.pageSize,
            total: TABLE_PROBE.rowCount,
            onChange: (page) => {
              setCurrentPage(page);
              setSelectedRowKeys([]);
            },
          }}
        />
      </div>
    </section>
  );
}

interface SubmitHarnessValues {
  name?: string;
}

/**
 * Strict-CSP proof for the form layer: one required `name` field and a local
 * submit callback that never sends a request. The error message carries an id
 * and the input points at it with `aria-describedby`, so the association is
 * programmatic and the state is not conveyed by colour alone.
 */
function SubmitHarness() {
  const [callbackCount, setCallbackCount] = useState(0);
  const [lastValue, setLastValue] = useState('');
  const [error, setError] = useState<string | null>(null);

  return (
    <Form
      className="csp-probe__submit-harness"
      data-testid="submit-harness"
      onSubmit={(values: SubmitHarnessValues) => {
        setCallbackCount((count) => count + 1);
        setLastValue(values.name ?? '');
      }}
      onSubmitFailed={() => setError('Name is required')}
      onValuesChange={(changed: Partial<SubmitHarnessValues>) => {
        if (typeof changed.name === 'string' && changed.name.trim() !== '') {
          setError(null);
        }
      }}
    >
      <Form.Item
        field="name"
        label="Name"
        rules={[{ required: true, message: 'Name is required' }]}
        validateStatus={error === null ? undefined : 'error'}
        help={
          error === null ? undefined : (
            <span id="submit-name-error" role="alert" data-testid="submit-name-error">
              {error}
            </span>
          )
        }
      >
        <Input
          data-testid="submit-name"
          aria-describedby={error === null ? undefined : 'submit-name-error'}
        />
      </Form.Item>
      <Button htmlType="submit" data-testid="submit-name-form">
        Submit
      </Button>
      <div className="csp-probe__submit-status">
        <span data-testid="submit-callback-count">{callbackCount}</span>
        <span data-testid="submit-callback-value">{lastValue}</span>
      </div>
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
    <SubmitHarness />
  </StrictMode>,
);
