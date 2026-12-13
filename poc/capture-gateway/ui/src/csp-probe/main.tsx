import '@arco-design/web-react/es/_util/react-19-adapter';
import '@arco-design/web-react/dist/css/arco.css';
import '../styles.css';
import './probe.css';
import { StrictMode, useState } from 'react';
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

const container = document.getElementById('root');
if (container === null) {
  throw new Error('root container is missing');
}

createRoot(container).render(
  <StrictMode>
    <OverlayProbe />
  </StrictMode>,
);
