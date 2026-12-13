import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { StyleProvider } from '@ant-design/cssinjs';
import { Button, ConfigProvider, Dropdown, Modal, Select, Tooltip } from 'antd';
import 'antd/dist/antd.css';
import '../styles.css';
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
 * Opens every overlay class in one page so the strict-CSP test can prove that
 * Modal/Select/Dropdown/Tooltip do not inject <style> or inline styles at the
 * moment they mount. No inline `style` props are used here: the probe itself
 * must not introduce style-attribute violations.
 */
function OverlayProbe() {
  return (
    <div className="csp-probe">
      <Button type="primary" className="csp-probe__primary">
        Primary action
      </Button>
      <Select className="csp-probe__select" open defaultValue="alpha" options={selectOptions} />
      <Dropdown open menu={{ items: dropdownItems }}>
        <Button className="csp-probe__dropdown">Dropdown</Button>
      </Dropdown>
      <Tooltip open title="Tooltip content">
        <Button className="csp-probe__tooltip">Tooltip</Button>
      </Tooltip>
      {/*
        AntD's default `scrollLock` appends an inline <style> that sets
        `html body { overflow-y: hidden }`; `style-src 'self'` blocks it and
        logs a violation. The baseline therefore disables the runtime lock and
        keeps the behavior in the static stylesheet (`src/styles.css`).
      */}
      <Modal open title="CSP modal" footer={null} closable={false} scrollLock={false}>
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
