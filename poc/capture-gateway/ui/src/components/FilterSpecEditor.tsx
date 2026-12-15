import { Button, Form, Input, Select, Switch } from '@arco-design/web-react';
import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react';
import {
  FILTER_PROTOCOLS,
  defaultEditorRule,
  defaultEditorSpec,
  formValuesToEditorSpec,
  type EditorFilterRule,
  type EditorFilterSpec,
} from '../filterSpec';

export type FilterRuleField =
  | 'protocols'
  | 'src_cidrs'
  | 'dst_cidrs'
  | 'src_ports'
  | 'dst_ports'
  | 'direction'
  | 'any_endpoint';

const RULE_FIELD_TEST_IDS: Readonly<Record<FilterRuleField, string>> = {
  protocols: 'protocols',
  src_cidrs: 'src-cidrs',
  dst_cidrs: 'dst-cidrs',
  src_ports: 'src-ports',
  dst_ports: 'dst-ports',
  direction: 'direction',
  any_endpoint: 'any-endpoint',
};

function isFilterRuleField(value: string): value is FilterRuleField {
  return Object.prototype.hasOwnProperty.call(RULE_FIELD_TEST_IDS, value);
}

interface ValidationTarget {
  readonly ruleIndex: number;
  readonly field: FilterRuleField;
}

export interface FilterSpecEditorHandle {
  /** Move keyboard focus to the rules list (used by the generic 422 state). */
  focusRules: () => void;
  /**
   * Focus, scroll to and mark one editable rule field. Returns false when the
   * index or field is outside the rendered spec so the caller can fall back to
   * the generic 422 presentation.
   */
  focusField: (ruleIndex: number, field: string) => boolean;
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
  invalidField,
}: {
  readonly field: string;
  readonly index: number;
  readonly canRemove: boolean;
  readonly disabled: boolean;
  readonly form: ReturnType<typeof Form.useForm>[0];
  readonly onRemove: () => void;
  readonly testIdPrefix: string;
  readonly invalidField: FilterRuleField | null;
}) {
  const direction = Form.useWatch(`${field}.direction`, form) as string | undefined;
  const bidirectional = direction === 'bidirectional';
  const fieldClass = (name: FilterRuleField): string =>
    invalidField === name
      ? 'filter-rule-field filter-rule-field--invalid'
      : 'filter-rule-field';
  const fieldAttrs = (name: FilterRuleField) => ({
    'data-field': name,
    'data-validation-error': invalidField === name ? 'true' : undefined,
    'data-testid': `${testIdPrefix}-rule-field-${RULE_FIELD_TEST_IDS[name]}-${index}`,
  });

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
      <div className={fieldClass('protocols')} {...fieldAttrs('protocols')}>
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
      </div>
      <div className="filter-rule-card__grid">
        <div className={fieldClass('src_cidrs')} {...fieldAttrs('src_cidrs')}>
          <Form.Item label="源 CIDR（逗号分隔）" field={`${field}.src_cidrs`}>
            <Input
              disabled={disabled}
              placeholder="任意"
              data-testid={`${testIdPrefix}-rule-src-cidrs-${index}`}
            />
          </Form.Item>
        </div>
        <div className={fieldClass('dst_cidrs')} {...fieldAttrs('dst_cidrs')}>
          <Form.Item label="目的 CIDR（逗号分隔）" field={`${field}.dst_cidrs`}>
            <Input
              disabled={disabled}
              placeholder="任意"
              data-testid={`${testIdPrefix}-rule-dst-cidrs-${index}`}
            />
          </Form.Item>
        </div>
        <div className={fieldClass('src_ports')} {...fieldAttrs('src_ports')}>
          <Form.Item label="源端口（逗号分隔）" field={`${field}.src_ports`}>
            <Input
              disabled={disabled}
              placeholder="任意"
              data-testid={`${testIdPrefix}-rule-src-ports-${index}`}
            />
          </Form.Item>
        </div>
        <div className={fieldClass('dst_ports')} {...fieldAttrs('dst_ports')}>
          <Form.Item label="目的端口（逗号分隔）" field={`${field}.dst_ports`}>
            <Input
              disabled={disabled}
              placeholder="任意"
              data-testid={`${testIdPrefix}-rule-dst-ports-${index}`}
            />
          </Form.Item>
        </div>
        <div className={fieldClass('direction')} {...fieldAttrs('direction')}>
          <Form.Item label="方向" field={`${field}.direction`}>
            <Select
              disabled={disabled}
              options={DIRECTION_OPTIONS}
              data-testid={`${testIdPrefix}-rule-direction-${index}`}
            />
          </Form.Item>
        </div>
        <div className={fieldClass('any_endpoint')} {...fieldAttrs('any_endpoint')}>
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
    const [invalidTarget, setInvalidTarget] = useState<ValidationTarget | null>(
      null,
    );
    const ruleCount = value?.rules.length ?? 0;

    const focusRules = (): void => {
      setInvalidTarget(null);
      const node = rulesRef.current;
      if (node === null) {
        return;
      }
      if (typeof node.scrollIntoView === 'function') {
        node.scrollIntoView({ block: 'center' });
      }
      node.focus();
    };

    const focusField = (ruleIndex: number, field: string): boolean => {
      if (
        !Number.isSafeInteger(ruleIndex) ||
        ruleIndex < 0 ||
        ruleIndex >= ruleCount ||
        !isFilterRuleField(field)
      ) {
        return false;
      }
      const testId = `${testIdPrefix}-rule-${RULE_FIELD_TEST_IDS[field]}-${ruleIndex}`;
      const controlRoot = rulesRef.current?.querySelector<HTMLElement>(
        `[data-testid="${testId}"]`,
      );
      if (controlRoot === null || controlRoot === undefined) {
        return false;
      }
      setInvalidTarget({ ruleIndex, field });
      return true;
    };

    useEffect(() => {
      if (invalidTarget === null || disabled) {
        return;
      }
      const testId = `${testIdPrefix}-rule-${RULE_FIELD_TEST_IDS[invalidTarget.field]}-${invalidTarget.ruleIndex}`;
      const controlRoot = rulesRef.current?.querySelector<HTMLElement>(
        `[data-testid="${testId}"]`,
      );
      if (controlRoot === null || controlRoot === undefined) {
        return;
      }
      const wrapper =
        controlRoot.closest<HTMLElement>('[data-field]') ?? controlRoot;
      if (typeof wrapper.scrollIntoView === 'function') {
        wrapper.scrollIntoView({ block: 'center' });
      }
      const focusTarget = controlRoot.matches(
        'input, textarea, select, button, [tabindex]',
      )
        ? controlRoot
        : controlRoot.querySelector<HTMLElement>(
            'input, textarea, select, button, [tabindex]',
          ) ?? controlRoot;
      focusTarget.focus();
    }, [disabled, invalidTarget, testIdPrefix]);

    useImperativeHandle(ref, () => ({ focusRules, focusField }));

    return (
      <Form
        form={form}
        layout="vertical"
        initialValues={value ?? defaultEditorSpec()}
        disabled={disabled}
        onValuesChange={(_changed, allValues) => {
          setInvalidTarget(null);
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
                  onRemove={() => {
                    setInvalidTarget(null);
                    remove(index);
                  }}
                  testIdPrefix={testIdPrefix}
                  invalidField={
                    invalidTarget?.ruleIndex === index
                      ? invalidTarget.field
                      : null
                  }
                />
              ))}
              <Button
                htmlType="button"
                disabled={disabled}
                onClick={() => {
                  setInvalidTarget(null);
                  add(defaultEditorRule());
                }}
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
