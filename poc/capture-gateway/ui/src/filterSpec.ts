import type { FilterRule, FilterSpec } from './api/types';

export const FILTER_PROTOCOLS = ['tcp', 'udp', 'icmp', 'icmpv6'] as const;
export type FilterProtocol = (typeof FILTER_PROTOCOLS)[number];

const PROTOCOL_ALIASES: Readonly<Record<string, FilterProtocol>> = {
  '1': 'icmp',
  '6': 'tcp',
  '17': 'udp',
  '58': 'icmpv6',
};

export type FilterDirection = 'forward' | 'bidirectional';

export interface EditorFilterRule {
  readonly protocols: string[];
  readonly src_cidrs: string;
  readonly dst_cidrs: string;
  readonly src_ports: string;
  readonly dst_ports: string;
  readonly direction: FilterDirection;
  readonly any_endpoint: boolean;
}

export interface EditorFilterSpec {
  readonly interface: string;
  readonly rules: readonly EditorFilterRule[];
}

export function defaultEditorRule(): EditorFilterRule {
  return {
    protocols: [],
    src_cidrs: '',
    dst_cidrs: '',
    src_ports: '',
    dst_ports: '',
    direction: 'forward',
    any_endpoint: false,
  };
}

export function defaultEditorSpec(): EditorFilterSpec {
  return { interface: '', rules: [defaultEditorRule()] };
}

export function normalizeProtocol(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const normalized = value.trim().toLowerCase();
  if (normalized === '') {
    return null;
  }
  return PROTOCOL_ALIASES[normalized] ?? normalized;
}

export function normalizeProtocols(values: unknown): string[] {
  if (!Array.isArray(values)) {
    return [];
  }
  const result: string[] = [];
  for (const value of values) {
    const normalized = normalizeProtocol(value);
    if (normalized !== null && !result.includes(normalized)) {
      result.push(normalized);
    }
  }
  return result;
}

function listFromText(text: unknown): string[] {
  if (typeof text !== 'string') {
    return [];
  }
  return text
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '');
}

function textFromList(value: unknown): string {
  if (!Array.isArray(value)) {
    return '';
  }
  return value
    .filter((item): item is string => typeof item === 'string')
    .join(', ');
}

export function ruleToEditor(rule: Partial<FilterRule> | undefined): EditorFilterRule {
  const direction: FilterDirection = rule?.direction === 'bidirectional' ? 'bidirectional' : 'forward';
  return {
    protocols: normalizeProtocols(rule?.protocols),
    src_cidrs: textFromList(rule?.src_cidrs),
    dst_cidrs: textFromList(rule?.dst_cidrs),
    src_ports: textFromList(rule?.src_ports),
    dst_ports: textFromList(rule?.dst_ports),
    direction,
    any_endpoint: rule?.any_endpoint === true,
  };
}

export function specToEditor(spec: FilterSpec | undefined): EditorFilterSpec {
  if (spec === undefined || spec === null || typeof spec !== 'object') {
    throw new Error('filter detail is missing spec');
  }
  if (!Array.isArray(spec.rules)) {
    throw new Error('filter detail spec is missing rules');
  }
  const rules = spec.rules.map((rule) => ruleToEditor(rule));
  return {
    interface: typeof spec.interface === 'string' ? spec.interface : '',
    rules: rules.length > 0 ? rules : [defaultEditorRule()],
  };
}

/** Convert Arco Form values back into the editor shape without losing fields. */
export function formValuesToEditorSpec(values: unknown): EditorFilterSpec {
  const source = (values ?? {}) as { readonly interface?: unknown; readonly rules?: unknown };
  const rawRules = Array.isArray(source.rules) ? source.rules : [];
  const rules = rawRules.map((rule) => {
    const input = (rule ?? {}) as Partial<EditorFilterRule> & Record<string, unknown>;
    return {
      protocols: normalizeProtocols(input.protocols),
      src_cidrs: typeof input.src_cidrs === 'string' ? input.src_cidrs : '',
      dst_cidrs: typeof input.dst_cidrs === 'string' ? input.dst_cidrs : '',
      src_ports: typeof input.src_ports === 'string' ? input.src_ports : '',
      dst_ports: typeof input.dst_ports === 'string' ? input.dst_ports : '',
      direction: input.direction === 'bidirectional' ? 'bidirectional' : 'forward',
      any_endpoint: input.any_endpoint === true,
    } satisfies EditorFilterRule;
  });
  return {
    interface: typeof source.interface === 'string' ? source.interface : '',
    rules: rules.length > 0 ? rules : [defaultEditorRule()],
  };
}

/** Build the exact PUT body: no unknown fields and canonical protocol names. */
export function editorToSpec(editor: EditorFilterSpec): FilterSpec {
  const rules = editor.rules.map((rule) => {
    const direction: FilterDirection =
      rule.direction === 'bidirectional' ? 'bidirectional' : 'forward';
    const protocols = normalizeProtocols(rule.protocols);
    const srcCidrs = listFromText(rule.src_cidrs);
    const dstCidrs = listFromText(rule.dst_cidrs);
    const srcPorts = listFromText(rule.src_ports);
    const dstPorts = listFromText(rule.dst_ports);
    const output: FilterRule = {
      direction,
      any_endpoint: rule.any_endpoint === true,
    };
    if (protocols.length > 0) {
      output.protocols = protocols as FilterRule['protocols'];
    }
    if (srcCidrs.length > 0) {
      output.src_cidrs = srcCidrs;
    }
    if (dstCidrs.length > 0) {
      output.dst_cidrs = dstCidrs;
    }
    if (srcPorts.length > 0) {
      output.src_ports = srcPorts;
    }
    if (dstPorts.length > 0) {
      output.dst_ports = dstPorts;
    }
    return output;
  });
  const iface = editor.interface.trim();
  return iface === '' ? { rules } : { interface: iface, rules };
}

export interface FilterSpecDiffRow {
  readonly key: string;
  readonly label: string;
  readonly server: string;
  readonly local: string;
}

function displayText(value: string): string {
  return value.trim() === '' ? '任意' : value;
}

function displayProtocols(value: readonly string[]): string {
  return value.length === 0 ? '任意' : value.join(', ');
}

function ruleFieldRows(
  index: number,
  serverRule: EditorFilterRule | undefined,
  localRule: EditorFilterRule | undefined,
): FilterSpecDiffRow[] {
  const label = `规则 ${index + 1}`;
  if (serverRule === undefined) {
    return [
      {
        key: `rules.${index}`,
        label,
        server: '无',
        local: '仅本地存在',
      },
    ];
  }
  if (localRule === undefined) {
    return [
      {
        key: `rules.${index}`,
        label,
        server: '仅服务端存在',
        local: '无',
      },
    ];
  }
  const rows: FilterSpecDiffRow[] = [];
  const compare = (
    field: string,
    fieldLabel: string,
    server: string,
    local: string,
  ): void => {
    if (server !== local) {
      rows.push({
        key: `rules.${index}.${field}`,
        label: `${label} · ${fieldLabel}`,
        server,
        local,
      });
    }
  };
  compare(
    'protocols',
    'protocols',
    displayProtocols(serverRule.protocols),
    displayProtocols(localRule.protocols),
  );
  compare(
    'src_cidrs',
    'src_cidrs',
    displayText(serverRule.src_cidrs),
    displayText(localRule.src_cidrs),
  );
  compare(
    'dst_cidrs',
    'dst_cidrs',
    displayText(serverRule.dst_cidrs),
    displayText(localRule.dst_cidrs),
  );
  compare(
    'src_ports',
    'src_ports',
    displayText(serverRule.src_ports),
    displayText(localRule.src_ports),
  );
  compare(
    'dst_ports',
    'dst_ports',
    displayText(serverRule.dst_ports),
    displayText(localRule.dst_ports),
  );
  compare('direction', 'direction', serverRule.direction, localRule.direction);
  compare(
    'any_endpoint',
    'any_endpoint',
    String(serverRule.any_endpoint),
    String(localRule.any_endpoint),
  );
  return rows;
}

/** Side-by-side changed points between the latest server spec and local form. */
export function diffFilterSpecs(
  server: EditorFilterSpec,
  local: EditorFilterSpec,
): FilterSpecDiffRow[] {
  const rows: FilterSpecDiffRow[] = [];
  if (displayText(server.interface) !== displayText(local.interface)) {
    rows.push({
      key: 'interface',
      label: 'interface',
      server: displayText(server.interface),
      local: displayText(local.interface),
    });
  }
  const maxRules = Math.max(server.rules.length, local.rules.length);
  for (let index = 0; index < maxRules; index += 1) {
    rows.push(...ruleFieldRows(index, server.rules[index], local.rules[index]));
  }
  return rows;
}
