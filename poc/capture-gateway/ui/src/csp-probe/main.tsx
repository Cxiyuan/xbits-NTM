import { StrictMode, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { StyleProvider } from '@ant-design/cssinjs';
import { Button, ConfigProvider, DatePicker, Dropdown, Modal, Select, Tooltip } from 'antd';
import 'antd/dist/antd.css';
import '../styles.css';
import './probe.css';
import { ANTD_CSS_VAR_KEY } from '../config';

// Same provider stack as the production entry: zeroRuntime consumes the
// static AntD stylesheet, and the duplicate CSS-variable cache stays detached.
const styleContainer = document.createElement('div');
styleContainer.setAttribute('data-antd-runtime-cache', 'detached');

const selectOptions = [
  { value: 'alpha', label: 'Alpha' },
  { value: 'beta', label: 'Beta' },
];

const dropdownItems = [
  { key: 'one', label: 'One' },
  { key: 'two', label: 'Two' },
];

/**
 * Opens the three overlay classes the contract cares about — Modal, Select,
 * DatePicker — plus Dropdown/Tooltip for regression coverage. Each one is
 * opened by the strict-CSP test, which then measures its real rectangle,
 * re-checks the `<style>` count and checks for CSP violations.
 *
 * The probe deliberately avoids the three upstream call sites that write the
 * `style` attribute as a string (`Input.TextArea` with autoSize/showCount/
 * allowClear, `Watermark`, `Upload`); see `scripts/check-csp-strings.mjs`.
 *
 * No inline `style` props are used here: the probe itself must not introduce
 * style-attribute writes.
 */
function OverlayProbe() {
  const [modalOpen, setModalOpen] = useState(false);
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [tooltipOpen, setTooltipOpen] = useState(false);

  return (
    <div className="csp-probe">
      <Button type="primary" className="csp-probe__primary">
        Primary action
      </Button>
      <Select className="csp-probe__select" defaultValue="alpha" options={selectOptions} />
      <DatePicker className="csp-probe__datepicker" />
      <Button className="csp-probe__open-modal" onClick={() => setModalOpen(true)}>
        Open modal
      </Button>
      <Button className="csp-probe__open-dropdown" onClick={() => setDropdownOpen(true)}>
        Open dropdown
      </Button>
      <Dropdown
        open={dropdownOpen}
        onOpenChange={setDropdownOpen}
        menu={{ items: dropdownItems }}
      >
        <Button className="csp-probe__dropdown-anchor">Dropdown anchor</Button>
      </Dropdown>
      <Tooltip open={tooltipOpen} onOpenChange={setTooltipOpen} title="Tooltip content">
        <Button
          className="csp-probe__open-tooltip"
          onClick={() => setTooltipOpen(true)}
        >
          Open tooltip
        </Button>
      </Tooltip>
      {/*
        AntD's default `scrollLock` appends an inline <style> that sets
        `html body { overflow-y: hidden }`; `style-src 'self'` blocks it and
        logs a violation. The baseline therefore disables the runtime lock and
        keeps the behavior in the static stylesheet (`src/styles.css`).
      */}
      <Modal
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        title="CSP modal"
        footer={null}
        closable={false}
        scrollLock={false}
        rootClassName="ui-modal-scroll-lock"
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
    <StyleProvider container={styleContainer}>
      <ConfigProvider theme={{ zeroRuntime: true, cssVar: { key: ANTD_CSS_VAR_KEY } }}>
        <OverlayProbe />
      </ConfigProvider>
    </StyleProvider>
  </StrictMode>,
);
