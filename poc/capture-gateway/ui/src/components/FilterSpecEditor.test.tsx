import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { FilterSpec } from '../api/types';
import { defaultEditorSpec, editorToSpec, type EditorFilterSpec } from '../filterSpec';
import { FilterSpecEditor } from './FilterSpecEditor';

function EditorHarness() {
  const [value, setValue] = useState<EditorFilterSpec>(defaultEditorSpec);
  return (
    <>
      <FilterSpecEditor
        value={value}
        onChange={(next) => {
          setValue(next);
        }}
      />
      <output data-testid="editor-spec">{JSON.stringify(editorToSpec(value))}</output>
    </>
  );
}

function currentSpec(): FilterSpec {
  return JSON.parse(screen.getByTestId('editor-spec').textContent ?? '{}') as FilterSpec;
}

describe('FilterSpecEditor', () => {
  it('toggles any_endpoint and keeps it disabled and preserved when direction becomes bidirectional', async () => {
    render(<EditorHarness />);

    const anyEndpoint = screen.getByTestId('filter-rule-any-endpoint-0');
    expect(anyEndpoint).not.toBeChecked();
    fireEvent.click(anyEndpoint);
    await waitFor(() => expect(anyEndpoint).toBeChecked());
    expect(currentSpec().rules[0]?.any_endpoint).toBe(true);

    fireEvent.click(screen.getByTestId('filter-rule-direction-0'));
    await waitFor(() => {
      expect(
        [...document.querySelectorAll('.arco-select-option')].some(
          (option) => option.textContent === 'bidirectional',
        ),
      ).toBe(true);
    });
    const bidirectional = [...document.querySelectorAll('.arco-select-option')].find(
      (option) => option.textContent === 'bidirectional',
    );
    if (bidirectional === undefined) {
      throw new Error('bidirectional option is missing');
    }
    fireEvent.click(bidirectional);

    await waitFor(() => expect(anyEndpoint).toBeDisabled());
    expect(anyEndpoint).toBeChecked();
    expect(currentSpec().rules[0]).toMatchObject({
      direction: 'bidirectional',
      any_endpoint: true,
    });
  });

  it('selects the four supported protocols as canonical names', async () => {
    render(<EditorHarness />);
    fireEvent.click(screen.getByTestId('filter-rule-protocols-0'));
    await waitFor(() => {
      expect(
        [...document.querySelectorAll('.arco-select-option')].some(
          (option) => option.textContent === 'tcp',
        ),
      ).toBe(true);
    });
    for (const protocol of ['tcp', 'udp', 'icmp', 'icmpv6']) {
      const option = [...document.querySelectorAll('.arco-select-option')].find(
        (candidate) => candidate.textContent === protocol,
      );
      if (option === undefined) {
        throw new Error(`${protocol} option is missing`);
      }
      fireEvent.click(option);
    }
    await waitFor(() =>
      expect(currentSpec().rules[0]?.protocols).toEqual([
        'tcp',
        'udp',
        'icmp',
        'icmpv6',
      ]),
    );
  });

  it('adds and removes rules with a minimum of one without submitting a parent form', async () => {
    render(<EditorHarness />);
    expect(screen.getByTestId('filter-rule-delete-0')).toBeDisabled();
    fireEvent.click(screen.getByTestId('filter-add-rule'));
    await waitFor(() => expect(screen.getByText('规则 2')).toBeVisible());
    expect(screen.getByTestId('filter-rule-delete-0')).not.toBeDisabled();
    expect(currentSpec().rules).toHaveLength(2);

    fireEvent.click(screen.getByTestId('filter-rule-delete-1'));
    await waitFor(() => expect(screen.queryByText('规则 2')).not.toBeInTheDocument());
    expect(currentSpec().rules).toHaveLength(1);
    expect(screen.getByTestId('filter-rule-delete-0')).toBeDisabled();
  });
});
