import { useSyncExternalStore } from 'react';
import { sessionStore } from './session';
import type { SessionSnapshot } from './sessionStore';

/** Subscribe a component to the in-memory session snapshot. */
export function useSession(): SessionSnapshot {
  return useSyncExternalStore(
    sessionStore.subscribe,
    sessionStore.getSnapshot,
    sessionStore.getSnapshot,
  );
}
