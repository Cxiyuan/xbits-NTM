import { describe, expect, it } from 'vitest';
import {
  ApiError,
  apiErrorFromResponse,
  isInvalidComponentError,
  networkApiError,
  parseErrorEnvelope,
  parseValidationDetails,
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


describe('validator details and invalid_component', () => {
  const FILTER_422 = {
    error: {
      code: 'invalid_filter',
      message: 'rule 0 src_cidrs is invalid',
      request_id: 'req-filter-422',
      timestamp: '2026-12-13T18:00:00Z',
      details: { rule_index: 0, field: 'src_cidrs' },
    },
  };

  it('retains valid rule-level filter details only on 422 invalid_filter', () => {
    expect(parseErrorEnvelope(FILTER_422)).toEqual({
      code: 'invalid_filter',
      message: 'rule 0 src_cidrs is invalid',
      requestId: 'req-filter-422',
      details: { rule_index: 0, field: 'src_cidrs' },
    });
    const error = apiErrorFromResponse(422, FILTER_422);
    expect(error.details).toEqual({ rule_index: 0, field: 'src_cidrs' });
    expect(error.message).toBe('rule 0 src_cidrs is invalid');
  });

  it('drops details for non-filter 422, other statuses and malformed shapes', () => {
    const nonFilter = {
      error: {
        ...FILTER_422.error,
        code: 'validation_failed',
      },
    };
    expect(apiErrorFromResponse(422, nonFilter)).not.toHaveProperty('details');
    expect(apiErrorFromResponse(400, FILTER_422)).not.toHaveProperty('details');
    expect(apiErrorFromResponse(503, FILTER_422)).not.toHaveProperty('details');
    for (const details of [
      null,
      [],
      'src_cidrs',
      { rule_index: -1, field: 'src_cidrs' },
      { rule_index: 1.5, field: 'src_cidrs' },
      { rule_index: '0', field: 'src_cidrs' },
      { rule_index: 0, field: '' },
      { rule_index: 0, field: 12 },
      { field: 'src_cidrs' },
      { rule_index: 0 },
    ]) {
      expect(parseValidationDetails(details)).toBeUndefined();
      const malformed = {
        error: {
          ...FILTER_422.error,
          details,
        },
      };
      expect(parseErrorEnvelope(malformed)).not.toHaveProperty('details');
      expect(apiErrorFromResponse(422, malformed)).not.toHaveProperty('details');
    }
  });

  it('never infers a locator from the human-readable message', () => {
    const error = apiErrorFromResponse(422, {
      error: {
        code: 'invalid_filter',
        message: 'rule 0 src_cidrs is invalid (field=dst_ports)',
        request_id: 'req-no-details',
      },
    });
    expect(error.details).toBeUndefined();
    expect(new ApiError({ status: 422, code: 'invalid_filter', message: 'x', requestId: null }).details).toBeUndefined();
  });

  it('detects terminal 400 invalid_component responses only', () => {
    const error = apiErrorFromResponse(
      400,
      {
        error: {
          code: 'invalid_component',
          message: 'component exceeds 64 characters',
          request_id: 'req-component',
        },
      },
    );
    expect(isInvalidComponentError(error)).toBe(true);
    expect(
      isInvalidComponentError(
        apiErrorFromResponse(503, {
          error: { code: 'invalid_component', message: 'busy', request_id: null },
        }),
      ),
    ).toBe(false);
    expect(isInvalidComponentError(new Error('invalid_component'))).toBe(false);
  });
});
