import type { PrincipalRole, SettingsPermission } from '../api/types';

export interface Principal {
  readonly id: string;
  readonly display_name: string;
  readonly role: PrincipalRole;
  readonly permissions: readonly SettingsPermission[];
}

/** Shape of `POST /v1/ui/session` and `POST /v1/ui/session/renew` (UiSession). */
export interface UiSessionPayload {
  readonly csrf_token: string;
  readonly principal: Principal;
  readonly idle_expires_at: string;
  readonly absolute_expires_at: string;
  /**
   * ISO Phase 1: true when the account still uses its bootstrap password.
   * Contract 0.4.1 makes this required; a missing/non-boolean value is an
   * incomplete session response, never a silent "false".
   */
  readonly password_change_required: boolean;
}

export type SessionStatus = 'anonymous' | 'authenticated';

export interface SessionSnapshot {
  readonly status: SessionStatus;
  readonly csrfToken: string | null;
  readonly principal: Principal | null;
  readonly idleExpiresAt: string | null;
  readonly absoluteExpiresAt: string | null;
  readonly passwordChangeRequired: boolean;
}

export const ANONYMOUS_SESSION: SessionSnapshot = Object.freeze({
  status: 'anonymous',
  csrfToken: null,
  principal: null,
  idleExpiresAt: null,
  absoluteExpiresAt: null,
  passwordChangeRequired: false,
});

/**
 * In-memory session holder. The CSRF token is deliberately never written to
 * localStorage/sessionStorage; a reload requires a fresh login.
 */
export class SessionStore {
  private snapshot: SessionSnapshot = ANONYMOUS_SESSION;

  private readonly listeners = new Set<() => void>();

  readonly getSnapshot = (): SessionSnapshot => this.snapshot;

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  setSession(payload: UiSessionPayload): void {
    if (typeof payload.csrf_token !== 'string' || payload.csrf_token.length === 0) {
      throw new Error('session payload is missing csrf_token');
    }
    if (typeof payload.principal?.id !== 'string' || payload.principal.id.length === 0) {
      throw new Error('session payload is missing principal.id');
    }
    if (typeof payload.password_change_required !== 'boolean') {
      throw new Error('session payload is missing password_change_required');
    }
    this.snapshot = {
      status: 'authenticated',
      csrfToken: payload.csrf_token,
      principal: payload.principal,
      idleExpiresAt: payload.idle_expires_at,
      absoluteExpiresAt: payload.absolute_expires_at,
      passwordChangeRequired: payload.password_change_required,
    };
    this.emit();
  }

  /**
   * Keep the authenticated session but mark that the gateway requires a
   * password change before any other protected endpoint can be used.
   */
  markPasswordChangeRequired(): void {
    if (this.snapshot.status !== 'authenticated' || this.snapshot.passwordChangeRequired) {
      return;
    }
    this.snapshot = { ...this.snapshot, passwordChangeRequired: true };
    this.emit();
  }

  clear(): void {
    if (this.snapshot === ANONYMOUS_SESSION) {
      return;
    }
    this.snapshot = ANONYMOUS_SESSION;
    this.emit();
  }

  private emit(): void {
    for (const listener of [...this.listeners]) {
      listener();
    }
  }
}
