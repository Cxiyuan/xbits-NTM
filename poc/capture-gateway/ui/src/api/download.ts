import { apiClient } from '../auth/session';
import { ApiError, apiErrorFromResponse, networkApiError, parseErrorEnvelope } from './errors';
import {
  recordingArtifactPath,
  recordingDownloadTicketPath,
  type ArtifactDownloadTicket,
} from './types';
import {
  IdempotencyKeyManager,
  mapWriteError,
  sendWrite,
  type WriteErrorInfo,
} from './write';

/**
 * P-4 artifact retrieval. The single-use ticket lives only in local variables
 * and the Artifact-Ticket request header; it is never written to the URL, DOM,
 * console, persistent storage, or error messages.
 *
 * Availability is gated by the caller on artifact.available === true &&
 * manifest.complete === true; the 0.3.x gateway omits `upload` and has no
 * upload/segment endpoints.
 */

function downloadErrorInfo(
  error: ApiError,
  titleOverride?: string,
): WriteErrorInfo {
  const mapped = mapWriteError(error);
  if (titleOverride !== undefined) {
    return {
      ...mapped,
      title: titleOverride,
      neutral: false,
    };
  }
  if (error.status === 403) {
    return {
      ...mapped,
      title: '无权限下载产物',
      message: '无权限下载产物',
      neutral: false,
    };
  }
  if (error.status === 404) {
    return {
      ...mapped,
      title: '下载失败：资源不存在',
      refresh: true,
      neutral: false,
    };
  }
  if (error.status === 410) {
    return {
      ...mapped,
      kind: 'error',
      title: '下载凭据已过期，请重试',
      retryableSameKey: false,
      refresh: false,
      neutral: false,
    };
  }
  return mapped;
}

function redactSecret(value: string, secret: string | null): string {
  if (secret === null || secret === '' || !value.includes(secret)) {
    return value;
  }
  return value.split(secret).join('[redacted]');
}

async function parseResponseError(
  response: Response,
  secret: string | null,
): Promise<ApiError> {
  let payload: unknown;
  try {
    const text = await response.text();
    if (text.length > 0) {
      try {
        payload = JSON.parse(text) as unknown;
      } catch {
        payload = undefined;
      }
    }
  } catch {
    payload = undefined;
  }
  const envelope = parseErrorEnvelope(payload);
  if (envelope !== null) {
    return new ApiError({
      status: response.status,
      code: envelope.code,
      message: redactSecret(envelope.message, secret),
      requestId: envelope.requestId,
      ...(envelope.details === undefined ? {} : { details: envelope.details }),
    });
  }
  const fallback = apiErrorFromResponse(
    response.status,
    payload,
    response.headers.get('x-request-id'),
  );
  return new ApiError({
    status: fallback.status,
    code: redactSecret(fallback.code, secret),
    message: redactSecret(fallback.message, secret),
    requestId: fallback.requestId,
    ...(fallback.details === undefined ? {} : { details: fallback.details }),
  });
}

async function createTicket(recordingId: string): Promise<ArtifactDownloadTicket> {
  // A fresh key manager per ticket request gives every new ticket intent a new
  // Idempotency-Key. sendWrite adds Idempotency-Key and ApiClient adds CSRF.
  const keyManager = new IdempotencyKeyManager();
  const { data } = await sendWrite<ArtifactDownloadTicket>(
    apiClient,
    {
      method: 'POST',
      path: recordingDownloadTicketPath(recordingId),
    },
    keyManager,
  );
  return data;
}

async function requestArtifact(
  recordingId: string,
  ticket: string,
): Promise<Response> {
  // Raw same-origin fetch: no JSON Accept header, no API client wrapper, no
  // query string, and the ticket only in the Artifact-Ticket header.
  return globalThis.fetch(recordingArtifactPath(recordingId), {
    headers: { 'Artifact-Ticket': ticket },
    credentials: 'same-origin',
  });
}

function triggerBlobDownload(blob: Blob, recordingId: string): void {
  const objectUrl = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = `recording-${recordingId}.pcapng`;
    anchor.className = 'download-anchor';
    try {
      document.body.appendChild(anchor);
      anchor.click();
    } finally {
      anchor.remove();
    }
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export interface ArtifactDownloadOutcome {
  readonly error: WriteErrorInfo | null;
  readonly notFound: boolean;
}

export async function downloadRecordingArtifact(
  recordingId: string,
): Promise<ArtifactDownloadOutcome> {
  const ticketHolder: { value: string | null } = { value: null };
  try {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const issued = await createTicket(recordingId);
        if (typeof issued?.ticket !== 'string' || issued.ticket.length === 0) {
          throw new ApiError({
            status: 502,
            code: 'UNEXPECTED_RESPONSE',
            message: 'download ticket response is missing ticket',
            requestId: null,
          });
        }
        ticketHolder.value = issued.ticket;
      } catch (cause) {
        const error = cause instanceof ApiError ? cause : networkApiError(cause);
        return { error: downloadErrorInfo(error), notFound: error.status === 404 };
      }

      let response: Response;
      try {
        response = await requestArtifact(recordingId, ticketHolder.value);
      } catch (cause) {
        ticketHolder.value = null;
        const error = cause instanceof ApiError ? cause : networkApiError(cause);
        return { error: downloadErrorInfo(error), notFound: false };
      }

      if (response.status === 410 && attempt === 0) {
        ticketHolder.value = null;
        continue;
      }

      if (!response.ok) {
        const error = await parseResponseError(response, ticketHolder.value);
        ticketHolder.value = null;
        if (error.status === 410) {
          return {
            error: downloadErrorInfo(error, '下载凭据已过期，请重试'),
            notFound: false,
          };
        }
        return {
          error: downloadErrorInfo(error),
          notFound: error.status === 404,
        };
      }

      ticketHolder.value = null;
      try {
        const blob = await response.blob();
        triggerBlobDownload(blob, recordingId);
      } catch (cause) {
        const error = cause instanceof ApiError ? cause : networkApiError(cause);
        return { error: downloadErrorInfo(error), notFound: false };
      }
      return { error: null, notFound: false };
    }
    return {
      error: downloadErrorInfo(
        new ApiError({
          status: 410,
          code: 'artifact_ticket_expired',
          message: '下载凭据已过期，请重试',
          requestId: null,
        }),
        '下载凭据已过期，请重试',
      ),
      notFound: false,
    };
  } finally {
    ticketHolder.value = null;
  }
}
