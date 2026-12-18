import { describe, expect, it } from 'vitest';
import {
  ApiError,
  LOGS_UNAVAILABLE_CODE,
  RECORDER_UNAVAILABLE_CODE,
  apiErrorFromResponse,
  capabilityUnavailableFeature,
  formatSettingsValidationPath,
  isCapabilityUnavailable,
  isFilterValidationDetails,
  isInvalidComponentError,
  isLogsUnavailable,
  isRecorderUnavailable,
  isSettingsValidationDetails,
  networkApiError,
  parseErrorEnvelope,
  parseValidationDetails,
  settingsValidationDetailsFor,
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

  it('retains a field-only password locator without misusing the details union', () => {
    const error = apiErrorFromResponse(422, {
      error: {
        code: 'invalid_password',
        message: 'new password is not allowed',
        request_id: 'req-password-field',
        timestamp: '2026-12-18T10:00:00Z',
        details: { field: 'new_password' },
      },
    });
    expect(error.field).toBe('new_password');
    expect(error).not.toHaveProperty('details');
    expect(
      apiErrorFromResponse(422, {
        error: {
          code: 'invalid_password',
          message: 'unknown field',
          request_id: 'req-password-unknown',
          timestamp: '2026-12-18T10:00:00Z',
          details: { field: 'other' },
        },
      }).field,
    ).toBe('other');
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

  it('treats logs_unavailable 404 as capability unavailable without swallowing 503', () => {
    const logs = apiErrorFromResponse(404, {
      error: {
        code: LOGS_UNAVAILABLE_CODE,
        message: 'bounded diagnostic logs are not available in v0.3.3',
        request_id: 'req-logs',
      },
    });
    expect(isCapabilityUnavailable(logs)).toBe(true);
    expect(isLogsUnavailable(logs)).toBe(true);
    expect(isRecorderUnavailable(logs)).toBe(false);
    expect(capabilityUnavailableFeature(logs)).toBe('诊断日志能力不可用');

    const recorder = apiErrorFromResponse(501, {
      error: {
        code: RECORDER_UNAVAILABLE_CODE,
        message: 'temporary recording is not implemented in P0',
        request_id: 'req-rec',
      },
    });
    expect(isCapabilityUnavailable(recorder)).toBe(true);
    expect(isRecorderUnavailable(recorder)).toBe(true);
    expect(isLogsUnavailable(recorder)).toBe(false);
    expect(capabilityUnavailableFeature(recorder)).toBe('录制未实现（P1）');

    const unavailable = apiErrorFromResponse(503, {
      error: {
        code: 'service_unavailable',
        message: 'capture gateway is temporarily unavailable',
        request_id: 'req-503',
      },
    });
    expect(isCapabilityUnavailable(unavailable)).toBe(false);
    expect(isLogsUnavailable(unavailable)).toBe(false);
    expect(isRecorderUnavailable(unavailable)).toBe(false);
  });
});


describe('settings validation details (0.4.0)', () => {
  const SETTINGS_422 = {
    error: {
      code: 'invalid_settings',
      message: 'capture.ring_mib is invalid',
      request_id: 'req-settings-422',
      timestamp: '2026-12-14T10:00:00Z',
      details: { category: 'capture', field: 'ring_mib' },
    },
  };

  it('parses and retains settings locator only on 422 invalid_settings', () => {
    expect(parseValidationDetails({ category: 'platform', field: 'kafka_brokers[2]' })).toEqual({
      category: 'platform',
      field: 'kafka_brokers[2]',
    });
    expect(parseValidationDetails({ category: 'normalization', field: 'ndpi.tls_max_blocks' })).toEqual({
      category: 'normalization',
      field: 'ndpi.tls_max_blocks',
    });
    const error = apiErrorFromResponse(422, SETTINGS_422);
    expect(error.code).toBe('invalid_settings');
    expect(error.details).toEqual({ category: 'capture', field: 'ring_mib' });
    expect(isSettingsValidationDetails(error.details)).toBe(true);
    expect(isFilterValidationDetails(error.details)).toBe(false);
    expect(settingsValidationDetailsFor(error)).toEqual({
      category: 'capture',
      field: 'ring_mib',
    });
    expect(formatSettingsValidationPath(error.details as never)).toBe('capture.ring_mib');
    expect(
      formatSettingsValidationPath({
        category: 'platform',
        field: 'kafka_brokers[0]',
      }),
    ).toBe('platform.kafka_brokers[0]');
  });

  it('distinguishes filter vs settings shapes by key presence and validates category enum', () => {
    const filterShape = { rule_index: 2, field: 'dst_ports' };
    const settingsShape = { category: 'platform', field: 'kafka_brokers' } as const;
    expect(parseValidationDetails(filterShape)).toEqual(filterShape);
    expect(parseValidationDetails(settingsShape)).toEqual(settingsShape);
    expect(isFilterValidationDetails(filterShape)).toBe(true);
    expect(isFilterValidationDetails(settingsShape)).toBe(false);
    expect(isSettingsValidationDetails(settingsShape)).toBe(true);
    expect(isSettingsValidationDetails(filterShape)).toBe(false);
    for (const details of [
      { category: 'unknown', field: 'ring_mib' },
      { category: null, field: 'ring_mib' },
      { category: 'capture', field: '' },
      { category: 'capture', field: 3 },
      { category: 'capture' },
      { rule_index: 0, category: 'capture', field: 'ring_mib' },
    ]) {
      expect(parseValidationDetails(details)).toBeUndefined();
    }
  });

  it('attaches settings details only for matching 422 code/shape and never for other statuses/codes', () => {
    for (const code of ['invalid_filter', 'validation_failed', 'other_error']) {
      const error = apiErrorFromResponse(422, {
        error: { ...SETTINGS_422.error, code },
      });
      expect(error).not.toHaveProperty('details');
    }
    for (const status of [400, 409, 412, 503]) {
      expect(apiErrorFromResponse(status, SETTINGS_422)).not.toHaveProperty('details');
    }
    const mismatch = apiErrorFromResponse(422, {
      error: {
        ...SETTINGS_422.error,
        details: { rule_index: 0, field: 'src_cidrs' },
      },
    });
    expect(mismatch).not.toHaveProperty('details');
    const filterMismatch = apiErrorFromResponse(422, {
      error: {
        ...SETTINGS_422.error,
        code: 'invalid_filter',
        details: { category: 'capture', field: 'ring_mib' },
      },
    });
    expect(filterMismatch).not.toHaveProperty('details');
  });
});
