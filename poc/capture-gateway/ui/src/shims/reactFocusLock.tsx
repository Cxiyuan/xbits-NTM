import type { ReactNode } from 'react';

interface FocusLockProps {
  readonly disabled?: boolean;
  readonly children?: ReactNode;
}

/**
 * The Drawer and Modal wrappers in this UI always pass `focusLock={false}`.
 * `react-focus-lock` still ships a vendor documentation URL in its focus-fight
 * diagnostic, which the strict offline bundle scan rejects, so the dependency
 * is replaced at build time with this guard. Rendering without disabling the
 * lock fails loudly instead of silently dropping focus management.
 */
export default function DisabledFocusLock({ disabled }: FocusLockProps): ReactNode {
  if (disabled === true) {
    return null;
  }
  throw new Error('react-focus-lock is unavailable in this bundle; pass focusLock={false}');
}
