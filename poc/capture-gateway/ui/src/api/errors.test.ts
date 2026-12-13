import { describe, expect, it } from 'vitest';
import {
  ApiError,
  apiErrorFromResponse,
  networkApiError,
  parseErrorEnvelope,
} from './errors';

const ENVELOPE = {
  error: {
    code: 'SERVICE_UNAVAILABLE',
    message: 'capture component is not ready',
    request_id: 'req-123',
    timestamp: '2026-12-13T18:00:00Z',
  },
};

describe('parseErrorEnvelope', () => {
  it('extracts code, message, and request id', () => {
    expect(parseErrorEnvelope(ENVELOPE)).toEqual({
      code: 'SERVICE_UNAVAILABLE',
      message: 'capture component is not ready',
      requestId: 'req-123',
    });
  });

  it('returns null for payloads that are not an ErrorEnvelope', () => {
    expect(parseErrorEnvelope(null)).toBeNull();
    expect(parseErrorEnvelope('boom')).toBeNull();
    expect(parseErrorEnvelope({ error: { code: 'X' } })).toBeNull();
  });
});

describe('apiErrorFromResponse', () => {
  it('builds an ApiError from the contract envelope', () => {
    const error = apiErrorFromResponse(503, ENVELOPE);
    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(503);
    expect(error.code).toBe('SERVICE_UNAVAILABLE');
    expect(error.message).toBe('capture component is not ready');
    expect(error.requestId).toBe('req-123');
  });

  it('falls back to a synthetic code and the header request id', () => {
    const error = apiErrorFromResponse(502, '<html>bad gateway</html>', 'hdr-7');
    expect(error.code).toBe('UNEXPECTED_RESPONSE');
    expect(error.message).toBe('HTTP 502');
    expect(error.requestId).toBe('hdr-7');
  });
});

describe('networkApiError', () => {
  it('wraps transport failures with status 0', () => {
    const error = networkApiError(new TypeError('fetch failed'));
    expect(error.status).toBe(0);
    expect(error.code).toBe('NETWORK_ERROR');
    expect(error.message).toBe('fetch failed');
    expect(error.requestId).toBeNull();
  });
});
