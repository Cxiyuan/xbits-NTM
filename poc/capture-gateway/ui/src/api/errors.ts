/**
 * A normalised API failure. Every HTTP status the UI cares about (including
 * 409/422/501/503) is mapped onto the same shape so components never branch on
 * a raw Response.
 */
/** Structured filter semantic-422 locator from the 0.3.5 ErrorEnvelope. */
export interface ValidationDetails {
  readonly rule_index: number;
  readonly field: string;
}

export interface ApiErrorInit {
  readonly status: number;
  readonly code: string;
  readonly message: string;
  readonly requestId: string | null;
  readonly details?: ValidationDetails;
}

export const UNEXPECTED_RESPONSE_CODE = 'UNEXPECTED_RESPONSE';
export const NETWORK_ERROR_CODE = 'NETWORK_ERROR';
export const SERVICE_UNAVAILABLE_CODE = 'SERVICE_UNAVAILABLE';
export const NOT_IMPLEMENTED_CODE = 'NOT_IMPLEMENTED';
export const RECORDER_UNAVAILABLE_CODE = 'recorder_unavailable';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  /** Present only when the envelope carried a valid structured locator. */
  declare readonly details?: ValidationDetails;

  constructor(init: ApiErrorInit) {
    super(init.message);
    this.name = 'ApiError';
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId;
    const details = parseValidationDetails(init.details);
    if (details !== undefined) {
      this.details = details;
    }
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }
}

interface ErrorEnvelopeShape {
  error?: {
    code?: unknown;
    message?: unknown;
    request_id?: unknown;
    details?: unknown;
  };
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/**
 * Validate the optional semantic-validation locator. Anything other than a
 * non-negative integer rule_index plus a non-empty field is dropped; the UI
 * never infers a locator from the human-readable message.
 */
export function parseValidationDetails(value: unknown): ValidationDetails | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return undefined;
  }
  const candidate = value as { readonly rule_index?: unknown; readonly field?: unknown };
  const { rule_index: ruleIndex, field } = candidate;
  if (
    typeof ruleIndex !== 'number' ||
    !Number.isSafeInteger(ruleIndex) ||
    ruleIndex < 0 ||
    typeof field !== 'string' ||
    field.trim() === ''
  ) {
    return undefined;
  }
  return { rule_index: ruleIndex, field };
}

/** Parse the contract `ErrorEnvelope` (`{error: {code, message, request_id, ...}}`). */
export function parseErrorEnvelope(payload: unknown): {
  code: string;
  message: string;
  requestId: string | null;
  details?: ValidationDetails;
} | null {
  if (typeof payload !== 'object' || payload === null) {
    return null;
  }
  const envelope = (payload as ErrorEnvelopeShape).error;
  if (typeof envelope !== 'object' || envelope === null) {
    return null;
  }
  const code = nonEmptyString(envelope.code);
  const message = nonEmptyString(envelope.message);
  if (code === null || message === null) {
    return null;
  }
  const details = parseValidationDetails(envelope.details);
  return {
    code,
    message,
    requestId: nonEmptyString(envelope.request_id),
    ...(details === undefined ? {} : { details }),
  };
}

export function apiErrorFromResponse(
  status: number,
  payload: unknown,
  fallbackRequestId: string | null = null,
): ApiError {
  const envelope = parseErrorEnvelope(payload);
  if (envelope !== null) {
    const { details, ...rest } = envelope;
    const locator =
      status === 422 && envelope.code === 'invalid_filter' ? details : undefined;
    return new ApiError({
      status,
      ...rest,
      ...(locator === undefined ? {} : { details: locator }),
    });
  }
  return new ApiError({
    status,
    code: UNEXPECTED_RESPONSE_CODE,
    message: `HTTP ${status}`,
    requestId: fallbackRequestId,
  });
}

export function networkApiError(cause: unknown): ApiError {
  const message = cause instanceof Error && cause.message.length > 0 ? cause.message : '网络请求失败';
  return new ApiError({ status: 0, code: NETWORK_ERROR_CODE, message, requestId: null });
}

/**
 * 501 and the recording capability gap are not red failures: the contract
 * explicitly classifies them as unimplemented capabilities.
 */
export function isCapabilityUnavailable(error: ApiError): boolean {
  return (
    error.status === 501 ||
    error.code === NOT_IMPLEMENTED_CODE ||
    error.code === RECORDER_UNAVAILABLE_CODE
  );
}

export function isRecorderUnavailable(error: ApiError): boolean {
  return (
    error.code === RECORDER_UNAVAILABLE_CODE ||
    (error.status === 501 && /recorder/i.test(error.message))
  );
}

/** Stable Chinese feature label for an unimplemented capability response. */
export function capabilityUnavailableFeature(error: ApiError): string {
  return isRecorderUnavailable(error) ? '录制未实现（P1）' : '能力未实现（HTTP 501）';
}

/** Detail line keeps the contract code/message and request_id for support. */
export function formatApiErrorDetail(error: ApiError): string {
  const request = error.requestId === null ? '' : `（request_id: ${error.requestId}）`;
  return `${error.code}: ${error.message}${request}`;
}

/**
 * Inline error text: 503 is always labelled 服务不可用 and still carries the
 * request_id; other errors keep the stable `CODE: message` shape.
 */
export function formatApiError(error: ApiError): string {
  const detail = formatApiErrorDetail(error);
  if (error.status === 503 || error.code === SERVICE_UNAVAILABLE_CODE) {
    return `服务不可用：${detail}`;
  }
  return detail;
}

/** `/v1/logs?component=` over 64 characters is a terminal 400 validation error. */
export function isInvalidComponentError(error: unknown): error is ApiError {
  return (
    error instanceof ApiError &&
    error.status === 400 &&
    error.code === 'invalid_component'
  );
}
