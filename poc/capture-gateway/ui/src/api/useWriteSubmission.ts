import { useCallback, useRef, useState } from 'react';
import { apiClient } from '../auth/session';
import { ApiError, networkApiError } from './errors';
import {
  IdempotencyKeyManager,
  isRetryableSameKeyError,
  mapWriteError,
  redactWriteRequest,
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
      // Keep only the redacted copy internally; `request` still carries the
      // credential for the single send below and is dropped after it returns.
      const retainedRequest = redactWriteRequest(request);
      lastRequestRef.current = retainedRequest;
      callbacksRef.current = callbacks;
      const keyManager = keyManagerRef.current as IdempotencyKeyManager;
      const idempotencyKey = keyManager.keyFor(request);
      setState({
        status: 'submitting',
        error: null,
        errorInfo: null,
        data: undefined,
        request: retainedRequest,
        idempotencyKey,
      });
      let data: T;
      try {
        const result = await sendWrite<T>(apiClient, request, keyManager);
        data = result.data;
      } catch (cause) {
        const error = cause instanceof ApiError ? cause : networkApiError(cause);
        const info = mapWriteError(error);
        const sensitive = (request.redactFields?.length ?? 0) > 0;
        // A sensitive request is never replayed automatically, so its key must
        // not survive the failure either: the next submission is a new intent.
        if (sensitive || !isRetryableSameKeyError(error)) {
          keyManager.discard();
        }
        setState({
          status: 'error',
          error,
          errorInfo: info,
          data: undefined,
          request: retainedRequest,
          idempotencyKey:
            isRetryableSameKeyError(error) && !sensitive ? idempotencyKey : null,
        });
        inFlightRef.current = false;
        await callbacks?.onError?.(error, info, retainedRequest);
        return undefined;
      }
      setState({
        status: 'success',
        error: null,
        errorInfo: null,
        data,
        request: retainedRequest,
        idempotencyKey: null,
      });
      inFlightRef.current = false;
      await callbacks?.onSuccess?.(data, retainedRequest);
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
    if ((request.redactFields?.length ?? 0) > 0) {
      // A credential was deliberately dropped from the retained copy, so it
      // cannot be replayed. Discard the key and require a fresh submission
      // (the caller reopens its confirmation and asks for the password again).
      const keyManager = keyManagerRef.current as IdempotencyKeyManager;
      keyManager.discard();
      lastRequestRef.current = null;
      setState((previous) => ({
        ...previous,
        status: 'error',
        data: undefined,
        idempotencyKey: null,
        errorInfo:
          previous.errorInfo === null
            ? null
            : {
                ...previous.errorInfo,
                title: '请重新输入管理员密码后重试',
                message: '请重新输入管理员密码后重试',
                retryableSameKey: false,
              },
      }));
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
