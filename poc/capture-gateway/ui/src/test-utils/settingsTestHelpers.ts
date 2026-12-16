import { expect, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import type { UiSessionPayload } from '../auth/sessionStore';
import { sessionStore } from '../auth/session';
import type { ProbeConfigCategory, SettingsCategory } from '../api/types';
import { SESSION_TEST_DOUBLE } from './renderApp';
import type { StubRequest } from './stubApi';

export const ADMIN_SESSION: UiSessionPayload = {
  ...SESSION_TEST_DOUBLE,
  csrf_token: 'csrf-settings-admin-token-0123456789',
  principal: {
    ...SESSION_TEST_DOUBLE.principal,
    id: 'admin-1',
    display_name: 'Admin One',
    role: 'admin',
    permissions: ['settings:read', 'settings:write'],
  },
};

export function setAdminSession(): void {
  sessionStore.setSession(ADMIN_SESSION);
}

export function inputElement(testId: string): HTMLInputElement {
  const element = screen.getByTestId(testId);
  if (element instanceof HTMLInputElement) {
    return element;
  }
  const nested = element.querySelector('input');
  if (nested instanceof HTMLInputElement) {
    return nested;
  }
  throw new Error(`input for ${testId} is missing`);
}

export function changeInput(testId: string, value: string): void {
  fireEvent.change(inputElement(testId), { target: { value } });
}

export function inputValue(testId: string): string {
  return inputElement(testId).value;
}

export type FetchCall = readonly [input: string | Request | URL, init?: RequestInit];

export function fetchCalls(path: string, method: string): FetchCall[] {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input) === path && (init?.method ?? 'GET').toUpperCase() === method,
    ) as unknown as FetchCall[];
}

export function stubRequests(
  method: string,
  path: string,
): StubRequest[] {
  return vi
    .mocked(fetch)
    .mock.calls.filter(
      ([input, init]) =>
        String(input) === path && (init?.method ?? 'GET').toUpperCase() === method,
    )
    .map(([url, init]) => ({
      method,
      path,
      url: String(url),
      init,
    }));
}

export function headerOf(call: FetchCall, name: string): string | null {
  return new Headers(call[1]?.headers).get(name);
}

export function bodyOf(call: FetchCall): unknown {
  const body = call[1]?.body;
  return typeof body === 'string' ? JSON.parse(body) : undefined;
}

export async function waitForSettingsLoaded(): Promise<void> {
  await screen.findByTestId('settings-store-state');
}

export async function openSettingsDrawer(
  category: SettingsCategory,
): Promise<void> {
  await waitForSettingsLoaded();
  if (category !== 'platform') {
    fireEvent.click(screen.getByTestId(`settings-tab-${category}`));
  }
  const button = screen.getByTestId(`edit-settings-${category}`);
  await waitFor(() => expect(button).not.toBeDisabled());
  fireEvent.click(button);
  await waitFor(() => {
    expect(screen.getByTestId('settings-drawer-content')).toBeVisible();
  });
}

export async function openProbeDrawer(
  category: ProbeConfigCategory,
): Promise<void> {
  await openSettingsDrawer(category);
}

export function settingsOperationFixture(
  overrides: Partial<{
    schema_version: 1;
    operation_id: string;
    category: SettingsCategory;
    state:
      | 'PENDING'
      | 'APPLYING'
      | 'APPLIED'
      | 'FAILED'
      | 'AWAITING_RESTART'
      | 'SUPERSEDED';
    requires_restart: boolean;
    desired_revision: number;
    changed_fields: string[];
    created_at: string;
    updated_at: string;
    last_error: null | {
      code: string;
      message: string;
      retryable: boolean;
      occurred_at: string;
    };
  }> = {},
) {
  return {
    schema_version: 1 as const,
    operation_id: 'op-1',
    category: 'capture' as const,
    state: 'APPLIED' as const,
    requires_restart: false,
    desired_revision: 3,
    changed_fields: ['warn_percent'],
    created_at: '2026-12-14T10:00:00Z',
    updated_at: '2026-12-14T10:00:01Z',
    last_error: null,
    ...overrides,
  };
}
