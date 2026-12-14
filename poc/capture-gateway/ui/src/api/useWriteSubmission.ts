import { useCallback, useRef, useState } from 'react';
import { apiClient } from '../auth/session';
import { ApiError, networkApiError } from './errors';
import {
  IdempotencyKeyManager,
  isRetryableSameKeyError,
  mapWriteError,
  sendWrite,
  type WriteErrorInfo,
  type WriteRequest,
} from './write';

export type WriteStatus = 'idle' | 'submitting' | 'success' | 'error';

export interface WriteSubmissionState<T> {
  readonly status: WriteStatus;
  readonly error: ApiError | null;
  readonly errorInfo: WriteErrorInfo | null;
  readonly data: T | undefined;
  readonly request: WriteRequest | null;
  readonly idempotencyKey: string | null;
}

const IDLE_STATE: WriteSubmissionState<never> = {
  status: 'idle',
  error: null,
  errorInfo: null,
  data: undefined,
  request: null,
  idempotencyKey: null,
};

export interface WriteSubmissionCallbacks<T> {
  readonly onSuccess?: (data: T, request: WriteRequest) => void | Promise<void>;
  readonly onError?: (error: ApiError, info: WriteErrorInfo, request: WriteRequest) => void | Promise<void>;
}

export interface WriteSubmission<T> {
  readonly state: WriteSubmissionState<T>;
  readonly submit: (request: WriteRequest, callbacks?: WriteSubmissionCallbacks<T>) => Promise<T | undefined>;
  readonly retry: (callbacks?: WriteSubmissionCallbacks<T>) => Promise<T | undefined>;
  readonly reset: () => void;
}

/**
 * Shared idle -> submitting -> success/error write state. Duplicate clicks are
 * ignored while submitting, the key manager enforces one key per intent, and
 * retry reuses the same key only when the request fingerprint is identical.
 */
export function useWriteSubmission<T>(): WriteSubmission<T> {
  const [state, setState] = useState<WriteSubmissionState<T>>(IDLE_STATE);
  const keyManagerRef = useRef<IdempotencyKeyManager | null>(null);
  const inFlightRef = useRef(false);
  const lastRequestRef = useRef<WriteRequest | null>(null);
  const callbacksRef = useRef<WriteSubmissionCallbacks<T> | undefined>(undefined);

  if (keyManagerRef.current === null) {
    keyManagerRef.current = new IdempotencyKeyManager();
  }

  const run = useCallback(
    async (request: WriteRequest, callbacks?: WriteSubmissionCallbacks<T>): Promise<T | undefined> => {
      if (inFlightRef.current) {
        return undefined;
      }
      inFlightRef.current = true;
      lastRequestRef.current = request;
      callbacksRef.current = callbacks;
      const keyManager = keyManagerRef.current as IdempotencyKeyManager;
      const idempotencyKey = keyManager.keyFor(request);
      setState({
        status: 'submitting',
        error: null,
        errorInfo: null,
        data: undefined,
        request,
        idempotencyKey,
      });
      let data: T;
      try {
        const result = await sendWrite<T>(apiClient, request, keyManager);
        data = result.data;
      } catch (cause) {
        const error = cause instanceof ApiError ? cause : networkApiError(cause);
        const info = mapWriteError(error);
        setState({
          status: 'error',
          error,
          errorInfo: info,
          data: undefined,
          request,
          idempotencyKey: isRetryableSameKeyError(error) ? idempotencyKey : null,
        });
        inFlightRef.current = false;
        await callbacks?.onError?.(error, info, request);
        return undefined;
      }
      setState({
        status: 'success',
        error: null,
        errorInfo: null,
        data,
        request,
        idempotencyKey: null,
      });
      inFlightRef.current = false;
      await callbacks?.onSuccess?.(data, request);
      return data;
    },
    [],
  );

  const submit = useCallback(
    (request: WriteRequest, callbacks?: WriteSubmissionCallbacks<T>) => run(request, callbacks),
    [run],
  );

  const retry = useCallback((callbacks?: WriteSubmissionCallbacks<T>) => {
    const request = lastRequestRef.current;
    if (request === null) {
      return Promise.resolve(undefined);
    }
    return run(request, callbacks ?? callbacksRef.current);
  }, [run]);

  const reset = useCallback(() => {
    const keyManager = keyManagerRef.current;
    keyManager?.discard();
    lastRequestRef.current = null;
    callbacksRef.current = undefined;
    setState(IDLE_STATE);
  }, []);

  return { state, submit, retry, reset };
}
