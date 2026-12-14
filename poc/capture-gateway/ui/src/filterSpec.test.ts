import { describe, expect, it } from 'vitest';
import type { FilterRule, FilterSpec } from './api/types';
import {
  defaultEditorRule,
  diffFilterSpecs,
  editorToSpec,
  normalizeProtocol,
  normalizeProtocols,
  specToEditor,
} from './filterSpec';

describe('filterSpec protocol normalization', () => {
  it('normalizes numeric aliases 1/6/17/58 to protocol names and deduplicates', () => {
    expect(normalizeProtocols(['6', '17', '1', '58', 'tcp', ' 6 '])).toEqual([
      'tcp',
      'udp',
      'icmp',
      'icmpv6',
    ]);
    expect(normalizeProtocol('TCP')).toBe('tcp');
    expect(normalizeProtocol('')).toBeNull();
    expect(normalizeProtocol(6)).toBeNull();
  });

  it('displays server aliases as names and submits canonical names without unknown fields', () => {
    const serverSpec: FilterSpec = {
      interface: 'eth0',
      rules: [
        {
          protocols: ['6', '17', '1', '58'] as FilterRule['protocols'],
          src_cidrs: ['10.0.0.0/8', '10.1.0.0/16'],
          dst_cidrs: [],
          src_ports: ['1000'],
          dst_ports: [],
          direction: 'forward',
          any_endpoint: false,
        },
      ],
    };
    const editor = specToEditor(serverSpec);
    expect(editor.interface).toBe('eth0');
    expect(editor.rules[0]?.protocols).toEqual(['tcp', 'udp', 'icmp', 'icmpv6']);
    expect(editor.rules[0]?.src_cidrs).toBe('10.0.0.0/8, 10.1.0.0/16');
    expect(editor.rules[0]?.src_ports).toBe('1000');
    expect(editor.rules[0]?.direction).toBe('forward');

    const body = editorToSpec(editor);
    expect(body).toEqual({
      interface: 'eth0',
      rules: [
        {
          protocols: ['tcp', 'udp', 'icmp', 'icmpv6'],
          src_cidrs: ['10.0.0.0/8', '10.1.0.0/16'],
          src_ports: ['1000'],
          direction: 'forward',
          any_endpoint: false,
        },
      ],
    });
    expect(Object.keys(body).sort()).toEqual(['interface', 'rules']);
    expect(Object.keys(body.rules[0] ?? {}).sort()).toEqual([
      'any_endpoint',
      'direction',
      'protocols',
      'src_cidrs',
      'src_ports',
    ]);
  });

  it('omits empty any-values and preserves the loaded any_endpoint on bidirectional rules', () => {
    const editor = specToEditor({
      rules: [
        {
          protocols: ['tcp'],
          src_cidrs: [],
          dst_cidrs: [],
          src_ports: [],
          dst_ports: [],
          direction: 'bidirectional',
          any_endpoint: true,
        },
      ],
    });
    expect(editor.interface).toBe('');
    expect(editor.rules[0]?.any_endpoint).toBe(true);
    expect(editorToSpec(editor)).toEqual({
      rules: [
        {
          protocols: ['tcp'],
          direction: 'bidirectional',
          any_endpoint: true,
        },
      ],
    });
  });

  it('provides a default forward rule with any_endpoint false and one minimum rule', () => {
    expect(defaultEditorRule()).toEqual({
      protocols: [],
      src_cidrs: '',
      dst_cidrs: '',
      src_ports: '',
      dst_ports: '',
      direction: 'forward',
      any_endpoint: false,
    });
    expect(editorToSpec({ interface: '', rules: [defaultEditorRule()] })).toEqual({
      rules: [{ direction: 'forward', any_endpoint: false }],
    });
  });

  it('builds side-by-side changed points for revision diffs', () => {
    const server = specToEditor({
      interface: 'eth0',
      rules: [
        {
          protocols: ['tcp'],
          src_cidrs: ['10.0.0.0/8'],
          dst_cidrs: [],
          src_ports: [],
          dst_ports: ['8443'],
          direction: 'forward',
          any_endpoint: false,
        },
      ],
    });
    const local = specToEditor({
      interface: 'eth2',
      rules: [
        {
          protocols: ['tcp'],
          src_cidrs: ['10.2.0.0/16'],
          dst_cidrs: [],
          src_ports: [],
          dst_ports: ['443'],
          direction: 'forward',
          any_endpoint: false,
        },
      ],
    });
    const rows = diffFilterSpecs(server, local);
    expect(rows.map((row) => row.key)).toEqual([
      'interface',
      'rules.0.src_cidrs',
      'rules.0.dst_ports',
    ]);
    expect(rows[0]).toMatchObject({ server: 'eth0', local: 'eth2' });
    expect(rows[1]).toMatchObject({ server: '10.0.0.0/8', local: '10.2.0.0/16' });
    expect(rows[2]).toMatchObject({ server: '8443', local: '443' });
  });
});
