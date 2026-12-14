import { Button, Form, Input, Select, Switch } from '@arco-design/web-react';
import { forwardRef, useImperativeHandle, useRef } from 'react';
import {
  FILTER_PROTOCOLS,
  defaultEditorRule,
  defaultEditorSpec,
  formValuesToEditorSpec,
  type EditorFilterRule,
  type EditorFilterSpec,
} from '../filterSpec';

export interface FilterSpecEditorHandle {
  /** Move keyboard focus to the rules list (used by the generic 422 state). */
  focusRules: () => void;
}

export interface FilterSpecEditorProps {
  /** Current editor value. Remount the editor (React `key`) to load a new value. */
  readonly value: EditorFilterSpec;
  readonly onChange: (next: EditorFilterSpec) => void;
  readonly disabled?: boolean;
  readonly testIdPrefix?: string;
}

const PROTOCOL_OPTIONS = FILTER_PROTOCOLS.map((protocol) => ({
  value: protocol,
  label: protocol,
}));

const DIRECTION_OPTIONS = [
  { value: 'forward', label: 'forward' },
  { value: 'bidirectional', label: 'bidirectional' },
];

function RuleCard({
  field,
  index,
  canRemove,
  disabled,
  form,
  onRemove,
  testIdPrefix,
}: {
  readonly field: string;
  readonly index: number;
  readonly canRemove: boolean;
  readonly disabled: boolean;
  readonly form: ReturnType<typeof Form.useForm>[0];
  readonly onRemove: () => void;
  readonly testIdPrefix: string;
}) {
  const direction = Form.useWatch(`${field}.direction`, form) as string | undefined;
  const bidirectional = direction === 'bidirectional';

  return (
    <div className="filter-rule-card" data-testid={`${testIdPrefix}-rule-${index}`}>
      <div className="filter-rule-card__header">
        <span className="filter-rule-card__title">规则 {index + 1}</span>
        <Button
          size="small"
          htmlType="button"
          disabled={disabled || !canRemove}
          onClick={onRemove}
          data-testid={`${testIdPrefix}-rule-delete-${index}`}
        >
          删除规则
        </Button>
      </div>
      <Form.Item label="协议" field={`${field}.protocols`}>
        <Select
          mode="multiple"
          allowClear
          disabled={disabled}
          placeholder="任意"
          options={PROTOCOL_OPTIONS}
          data-testid={`${testIdPrefix}-rule-protocols-${index}`}
        />
      </Form.Item>
      <div className="filter-rule-card__grid">
        <Form.Item label="源 CIDR（逗号分隔）" field={`${field}.src_cidrs`}>
          <Input
            disabled={disabled}
            placeholder="任意"
            data-testid={`${testIdPrefix}-rule-src-cidrs-${index}`}
          />
        </Form.Item>
        <Form.Item label="目的 CIDR（逗号分隔）" field={`${field}.dst_cidrs`}>
          <Input
            disabled={disabled}
            placeholder="任意"
            data-testid={`${testIdPrefix}-rule-dst-cidrs-${index}`}
          />
        </Form.Item>
        <Form.Item label="源端口（逗号分隔）" field={`${field}.src_ports`}>
          <Input
            disabled={disabled}
            placeholder="任意"
            data-testid={`${testIdPrefix}-rule-src-ports-${index}`}
          />
        </Form.Item>
        <Form.Item label="目的端口（逗号分隔）" field={`${field}.dst_ports`}>
          <Input
            disabled={disabled}
            placeholder="任意"
            data-testid={`${testIdPrefix}-rule-dst-ports-${index}`}
          />
        </Form.Item>
        <Form.Item label="方向" field={`${field}.direction`}>
          <Select
            disabled={disabled}
            options={DIRECTION_OPTIONS}
            data-testid={`${testIdPrefix}-rule-direction-${index}`}
          />
        </Form.Item>
        <Form.Item
          label="任意端点"
          field={`${field}.any_endpoint`}
          triggerPropName="checked"
        >
          <Switch
            disabled={disabled || bidirectional}
            data-testid={`${testIdPrefix}-rule-any-endpoint-${index}`}
          />
        </Form.Item>
      </div>
    </div>
  );
}

/**
 * Reusable structured-filter editor shared by P-3 and later P-4 flows.
 * It is controlled through `value`/`onChange`; remount it (via React `key`)
 * when replacing the form from a freshly loaded server spec.
 */
export const FilterSpecEditor = forwardRef<FilterSpecEditorHandle, FilterSpecEditorProps>(
  function FilterSpecEditor(
    {
      value,
      onChange,
      disabled = false,
      testIdPrefix = 'filter',
    },
    ref,
  ) {
    const [form] = Form.useForm();
    const rulesRef = useRef<HTMLDivElement | null>(null);

    const focusRules = (): void => {
      const node = rulesRef.current;
      if (node === null) {
        return;
      }
      if (typeof node.scrollIntoView === 'function') {
        node.scrollIntoView({ block: 'center' });
      }
      node.focus();
    };

    useImperativeHandle(ref, () => ({ focusRules }));

    return (
      <Form
        form={form}
        layout="vertical"
        initialValues={value ?? defaultEditorSpec()}
        disabled={disabled}
        onValuesChange={(_changed, allValues) => {
          onChange(formValuesToEditorSpec(allValues));
        }}
        className="filter-spec-editor"
        data-testid={`${testIdPrefix}-spec-editor`}
      >
        <Form.Item label="接口（空=任意）" field="interface">
          <Input
            allowClear
            disabled={disabled}
            placeholder="任意"
            data-testid={`${testIdPrefix}-interface-input`}
          />
        </Form.Item>
        <Form.List field="rules">
          {(fields, { add, remove }) => (
            <div
              className="filter-rules-list"
              data-testid={`${testIdPrefix}-rules`}
              tabIndex={-1}
              ref={rulesRef}
            >
              {fields.map((item, index) => (
                <RuleCard
                  key={item.key}
                  field={item.field}
                  index={index}
                  canRemove={fields.length > 1}
                  disabled={disabled}
                  form={form}
                  onRemove={() => remove(index)}
                  testIdPrefix={testIdPrefix}
                />
              ))}
              <Button
                htmlType="button"
                disabled={disabled}
                onClick={() => add(defaultEditorRule())}
                data-testid={`${testIdPrefix}-add-rule`}
              >
                添加规则
              </Button>
            </div>
          )}
        </Form.List>
      </Form>
    );
  },
);

export type { EditorFilterRule, EditorFilterSpec };
