import { describe, expect, it, vi } from 'vitest';
import { ANONYMOUS_SESSION, SessionStore, type UiSessionPayload } from './sessionStore';

const SESSION: UiSessionPayload = {
  csrf_token: 'csrf-token-value',
  principal: {
    id: 'operator-1',
    display_name: 'Operator One',
    role: 'operator',
    permissions: ['settings:read'],
  },
  idle_expires_at: '2026-12-13T18:30:00Z',
  absolute_expires_at: '2026-12-13T22:00:00Z',
  password_change_required: false,
};

describe('SessionStore', () => {
  it('starts anonymous with no CSRF token', () => {
    const store = new SessionStore();
    expect(store.getSnapshot()).toBe(ANONYMOUS_SESSION);
    expect(store.getSnapshot().csrfToken).toBeNull();
  });

  it('stores the session snapshot and notifies subscribers', () => {
    const store = new SessionStore();
    const listener = vi.fn();
    store.subscribe(listener);

    store.setSession(SESSION);

    expect(listener).toHaveBeenCalledTimes(1);
    expect(store.getSnapshot()).toMatchObject({
      status: 'authenticated',
      csrfToken: 'csrf-token-value',
      principal: { id: 'operator-1', role: 'operator' },
      idleExpiresAt: '2026-12-13T18:30:00Z',
    });
  });

  it('clears back to anonymous exactly once', () => {
    const store = new SessionStore();
    store.setSession(SESSION);
    const listener = vi.fn();
    store.subscribe(listener);

    store.clear();
    store.clear();

    expect(listener).toHaveBeenCalledTimes(1);
    expect(store.getSnapshot()).toBe(ANONYMOUS_SESSION);
  });

  it('stops notifying after unsubscribe', () => {
    const store = new SessionStore();
    const listener = vi.fn();
    const unsubscribe = store.subscribe(listener);
    unsubscribe();

    store.setSession(SESSION);

    expect(listener).not.toHaveBeenCalled();
  });

  it('rejects payloads without password_change_required and keeps the snapshot', () => {
    const store = new SessionStore();
    const { password_change_required: _flag, ...withoutFlag } = SESSION;
    expect(() =>
      store.setSession(withoutFlag as unknown as UiSessionPayload),
    ).toThrow('password_change_required');
    expect(store.getSnapshot()).toBe(ANONYMOUS_SESSION);
  });

  it('rejects a string password_change_required', () => {
    const store = new SessionStore();
    expect(() =>
      store.setSession({
        ...SESSION,
        password_change_required: 'true',
      } as unknown as UiSessionPayload),
    ).toThrow('password_change_required');
    expect(store.getSnapshot()).toBe(ANONYMOUS_SESSION);
  });

  it.each([true, false])(
    'stores the boolean password_change_required=%s',
    (required) => {
      const store = new SessionStore();
      store.setSession({ ...SESSION, password_change_required: required });
      expect(store.getSnapshot().passwordChangeRequired).toBe(required);
    },
  );

  it('rejects payloads without a CSRF token', () => {
    const store = new SessionStore();
    expect(() => store.setSession({ ...SESSION, csrf_token: '' })).toThrow('csrf_token');
    expect(store.getSnapshot()).toBe(ANONYMOUS_SESSION);
  });

  it('keeps the CSRF token out of localStorage and sessionStorage', () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    const store = new SessionStore();
    store.setSession(SESSION);

    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });
});
