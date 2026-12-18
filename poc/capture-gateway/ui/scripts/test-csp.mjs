#!/usr/bin/env node
/* global window, document, getComputedStyle, location, HTMLElement, HTMLInputElement, HTMLButtonElement, requestAnimationFrame */
/**
 * Verify the built UI under the production CSP.
 *
 * The capture gateway will serve /ui/ with:
 *   default-src 'none'; script-src 'self'; style-src 'self';
 *   style-src-attr 'none'; img-src 'self' data:; font-src 'self';
 *   connect-src 'self'
 *
 * This test serves dist/ from a 127.0.0.1-only static server with exactly that
 * header, drives the real production bundle with puppeteer-core against the
 * runner-installed Chrome, and asserts:
 *   - zero CSP violations, judged only by the event count and by each
 *     `directive` / `blockedURI` pair against an allowlist that is currently
 *     empty. The event's optional `sample` is written to `ui-csp-report.json`
 *     for humans but never asserted on (browsers may omit it),
 *   - zero <style> elements (all styles come from <link rel=stylesheet>),
 *   - Arco button styles are actually applied (computed values, not browser
 *     defaults),
 *   - Modal/Select/DatePicker/Tooltip/Dropdown/Popconfirm/Message/Notification
 *     are located by ARIA role (`[role="dialog"]`, `[role="listbox"]`,
 *     `[role="tooltip"]`, `[role="menu"]`, `[role="alert"]`) with a documented
 *     geometric fallback for DatePicker; triggers are located by `data-testid`.
 *     Application code and the test never depend on a component class name,
 *   - those overlays open with real, in-viewport, trigger-anchored geometry
 *     and stay style-free; the expected offset and its tolerance come from
 *     `overlay-contract.json` (single source, no per-overlay duplication),
 *   - CSSOM style writes are allowed while string style-attribute writes are
 *     blocked by `style-src-attr 'none'` (positive and negative directions).
 */
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import puppeteer from 'puppeteer-core';

const UI_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.join(UI_ROOT, 'dist');
const PROBE_DIST_DIR = path.join(UI_ROOT, 'dist-csp');
const PROBE_CONFIG = path.join(UI_ROOT, 'vite.csp-probe.config.ts');
const CHROME_BIN = process.env.CHROME_BIN ?? '/usr/bin/google-chrome';
const SIZE_LIMIT_BYTES = 3_145_728;
const VIEWPORT_WIDTH = 1280;
const VIEWPORT_HEIGHT = 800;

/**
 * Single source for the per-overlay geometry contract. `anchor` names what the
 * locating node is measured against (its trigger, or a viewport edge for global
 * notices); `expectedOffsetPx` is the default gap; `designOffset` is only
 * non-null where the component's own default configuration produces a larger
 * gap and the locating node has measured it. See the JSON `$comment`.
 */
const OVERLAY_CONTRACT = JSON.parse(
  readFileSync(path.join(UI_ROOT, 'overlay-contract.json'), 'utf8'),
);
const TABLE_PROBE = OVERLAY_CONTRACT.tableProbe;
const OFFSET_TOLERANCE = OVERLAY_CONTRACT.tolerancePx;
// The shared table value also bounds the viewport containment check.
const RECT_TOLERANCE = OFFSET_TOLERANCE;
const VALID_ANCHORS = new Set(['trigger', 'viewport-top', 'viewport-right']);
const contractFor = (component) => {
  const entry = OVERLAY_CONTRACT.overlays.find((item) => item.component === component);
  if (entry === undefined) {
    throw new Error(`overlay-contract.json has no entry for ${component}`);
  }
  if (!VALID_ANCHORS.has(entry.anchor)) {
    throw new Error(`overlay-contract.json has an unknown anchor for ${component}: ${entry.anchor}`);
  }
  return entry;
};

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "style-src-attr 'none'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "worker-src 'none'",
  "base-uri 'none'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');

const CONTENT_TYPES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.mjs', 'text/javascript; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.ico', 'image/x-icon'],
  ['.woff2', 'font/woff2'],
]);

const SESSION_PAYLOAD = {
  csrf_token: 'csp-test-csrf-token-0123456789abcdef',
  principal: {
    id: 'operator-csp',
    display_name: 'CSP Operator',
    role: 'operator',
    permissions: ['settings:read'],
  },
  idle_expires_at: '2026-12-13T18:30:00Z',
  absolute_expires_at: '2026-12-13T22:00:00Z',
  password_change_required: false,
};

/**
 * Deterministic page payloads for the read-only table gate. The pages must
 * render real rows under the production CSP so the table geometry (explicit
 * widths, fixed column, virtualization, no selection) is measured on the
 * shipped bundle instead of the isolated probe.
 */
function feedsPayload() {
  return {
    items: Array.from({ length: 40 }, (_value, index) => {
      const number = index + 1;
      const id = String(number).padStart(2, '0');
      return {
        feed_id: `feed-${id}`,
        engine: index % 3 === 0 ? 'suricata' : index % 3 === 1 ? 'zeek' : 'ndpi',
        interface: 'eth0',
        queue_capacity: 1024,
        configured_fanout_id: number,
        fanout_id: number,
        fanout_status: index === 1 ? 'duplicate' : 'frozen',
        state: index === 1 ? 'DEGRADED' : index === 2 ? 'FAILED' : 'READY',
        queue_depth: index,
        drops: index === 3 ? 2 : 0,
        restart_count: 0,
        gap_count: index === 3 ? 1 : 0,
        last_packet_at: '2026-12-14T10:00:00Z',
        ...(index === 1
          ? {
              failure: {
                code: 'FANOUT_CONFLICT',
                message: 'fanout id conflict',
                conflicts: ['feed-02', 'feed-04'],
              },
            }
          : {}),
      };
    }),
  };
}

function metricsPayload() {
  return {
    schema_version: 2,
    generated_at: '2026-12-14T10:00:00Z',
    monotonic_ns: 100,
    snapshot_seq: 1,
    sample_kind: 'snapshot',
    capture: {
      run_marker: 'csp-run',
      offered_source: 'unavailable',
      counter_epoch: 1,
      window_started_at: '2026-12-14T10:00:00Z',
      source_total_frames: null,
      n_sent: 100,
      n_received: 200,
      n_ingested: 199,
      n_written: 198,
      ring_drops: 1,
      feed_queue_drops: 2,
      recorder_drops: 3,
      filtered_out: null,
      expected_advanced_by_filter: null,
      missing_frames: 6,
      missing_seq: 4,
      dup_seq: 0,
      truncated_by_snaplen: null,
      malformed_decode: null,
      truncated_frames: 1,
      malformed_packets: 0,
      reconciliation: {
        state: 'unknown',
        unexplained: null,
        run_state: 'partial',
        counter_reset: false,
      },
    },
    component_drops: { ring: 1, feed: 2, recorder: 3, filter: 0 },
    rule_revision: 1,
    config_revision: 1,
    desired_config_revision: 2,
    applied_config_revision: 1,
    capture_continuity: 'GAPS_DETECTED',
    resources: [
      {
        kind: 'memory_bytes',
        component: 'gateway',
        current: 512,
        limit: 1024,
        ratio: 0.5,
        state: 'NORMAL',
        sampled_at: '2026-12-14T10:00:00Z',
        source: 'proc',
      },
      {
        kind: 'cpu',
        component: 'gateway',
        current: 12,
        limit: 100,
        ratio: 0.12,
        state: 'NORMAL',
        sampled_at: '2026-12-14T10:00:00Z',
        source: 'proc',
      },
    ],
    clock: {
      state: 'SYNCED',
      source_type: 'chrony',
      stratum: 2,
      offset_ms: 0.5,
      max_error_ms: 1.5,
      last_sync_at: '2026-12-14T10:00:00Z',
      sampled_at: '2026-12-14T10:00:00Z',
    },
    feeds: Array.from({ length: 40 }, (_value, index) => ({
      feed_id: `feed-${String(index + 1).padStart(2, '0')}`,
      role: 'capture',
      state: index === 1 ? 'DEGRADED' : 'READY',
      counter_epoch: 1,
      n_received: 200,
      n_ingested: 199,
      ring_drops: 0,
      feed_queue_drops: 0,
      reconciliation: {
        state: 'unknown',
        unexplained: null,
        counter_reset: false,
        sent_sampled_at: '2026-12-14T10:00:00Z',
        ingested_sampled_at: '2026-12-14T10:00:00Z',
        sample_interval_ms: 1_000,
        tick_send_rate_fps: 1_000,
      },
      queue_depth: index,
      queue_capacity: 1024,
      drops: 0,
      last_packet_at: '2026-12-14T10:00:00Z',
      restart_count: 0,
      gap_count: 0,
    })),
  };
}

function filtersPayload() {
  const hashA = `sha256:${'a'.repeat(64)}`;
  const hashB = `sha256:${'b'.repeat(64)}`;
  return {
    items: Array.from({ length: 40 }, (_value, index) => {
      const number = index + 1;
      const id = String(number).padStart(2, '0');
      const pending = index % 5 === 1;
      return {
        id: `filter-${id}`,
        revision: number,
        desired_revision: pending ? number + 1 : number,
        applied_revision: number,
        version: 'filter/v1',
        hash: pending ? hashB : hashA,
        desired_hash: pending ? hashB : hashA,
        applied_hash: hashA,
        apply_state: pending ? 'PENDING' : 'APPLIED',
        interface: index % 7 === 0 ? '' : 'eth0',
        rules: index % 11 === 0 ? null : 2,
        updated_at: '2026-12-14T10:00:00Z',
        applied_at: pending ? null : '2026-12-14T10:00:00Z',
        ...(index === 2 ? { last_error: 'plugin rejected rule 3' } : {}),
      };
    }),
  };
}

function recordingsPayload() {
  const states = [
    'REQUESTED',
    'ARMING',
    'ACTIVE',
    'FINALIZING',
    'COMPLETED',
    'FAILED',
    'EXPIRED',
    'CANCELLED',
  ];
  const uploadStates = [
    'PENDING',
    'UPLOADING',
    'VERIFYING',
    'CONFIRMED',
    'RETRY_WAIT',
    'FAILED',
    'NOT_CONFIGURED',
  ];
  return {
    items: Array.from({ length: 40 }, (_value, index) => {
      const number = index + 1;
      const id = `rec-${String(number).padStart(2, '0')}`;
      const state = states[index % states.length];
      const withManifest = index % 3 !== 0;
      const uploadState = uploadStates[index % uploadStates.length];
      const detail = id === 'rec-05';
      const bytesTotal = detail ? 2048 : index % 5 === 0 ? 0 : 1024 * number;
      const bytesConfirmed = detail ? 1024 : Math.floor(bytesTotal / 2);
      const rate = detail ? 512 : index % 2 === 0 ? 0 : null;
      return {
        id,
        state,
        revision: number,
        updated_at: '2026-12-14T10:00:00Z',
        ...(withManifest
          ? {
              manifest: {
                recording_id: id,
                artifact: `${id}.pcapng`,
                format: 'pcapng',
                bytes: index % 6 === 0 ? 0 : 1024 * number,
                packets: index % 6 === 0 ? 0 : 12 * number,
                first_packet: '2026-12-14T09:59:00Z',
                last_packet: '2026-12-14T10:00:00Z',
                checksum: { algorithm: 'sha256', value: 'a'.repeat(64) },
                complete: true,
              },
            }
          : {}),
        artifact: {
          available: detail,
          size_bytes: detail ? 4096 : null,
          sha256: detail ? 'd'.repeat(64) : null,
          remote_state: uploadState,
        },
        upload: {
          state: uploadState,
          bytes_total: bytesTotal,
          bytes_confirmed: bytesConfirmed,
          backlog_bytes: Math.max(0, bytesTotal - bytesConfirmed),
          current_rate_bytes_per_second: rate,
          attempts: detail ? 2 : 1,
          next_retry_at: null,
          last_error_code: null,
          segments: detail
            ? [
                {
                  segment_seq: 0,
                  state: 'UPLOADING',
                  bytes_total: 1024,
                  bytes_confirmed: 512,
                  current_rate_bytes_per_second: 512,
                  client_sha256: 'b'.repeat(64),
                  remote_checksum: null,
                  remote_object_id: null,
                  attempts: 1,
                  next_retry_at: null,
                  last_error_code: null,
                },
                {
                  segment_seq: 1,
                  state: 'CONFIRMED',
                  bytes_total: 1024,
                  bytes_confirmed: 1024,
                  current_rate_bytes_per_second: 0,
                  client_sha256: 'c'.repeat(64),
                  remote_checksum: 'd'.repeat(64),
                  remote_object_id: 'obj-csp-1',
                  attempts: 1,
                  next_retry_at: null,
                  last_error_code: null,
                },
              ]
            : [],
        },
        ...(index % 4 === 0 ? { error: 'recording error' } : {}),
      };
    }),
  };
}

function logsPayload(searchParams) {
  const severities = ['DEBUG', 'INFO', 'WARN', 'ERROR', 'CRITICAL'];
  const components = ['gateway', 'recorder', 'uploader', 'filter'];
  const sinceRaw = searchParams.get('since_seq');
  const since = sinceRaw !== null && /^\d+$/.test(sinceRaw) ? Number(sinceRaw) : 0;
  const limitRaw = Number(searchParams.get('limit') ?? '200');
  const limit = Number.isInteger(limitRaw) && limitRaw > 0 ? limitRaw : 200;
  const items = Array.from({ length: 40 }, (_value, index) => {
    const seq = index + 1;
    return {
      seq,
      timestamp: '2026-12-14T10:00:00Z',
      component: components[index % components.length],
      severity: severities[index % severities.length],
      code: `csp_log_${seq}`,
      message:
        index === 5
          ? 'long diagnostic message '.repeat(12).trim()
          : `capture diagnostic message ${seq}`,
      request_id: `req-csp-log-${seq}`,
      feed_id: index % 3 === 0 ? null : `feed-${String((index % 40) + 1).padStart(2, '0')}`,
      recording_id: index % 4 === 0 ? `rec-${String((index % 40) + 1).padStart(2, '0')}` : null,
    };
  }).filter((entry) => entry.seq > since).slice(0, limit);
  const lastSeq = items.length > 0 ? items[items.length - 1].seq : since;
  return {
    items,
    next_since_seq: items.length > 0 || since > 0 ? lastSeq : null,
  };
}

function capturePayload() {
  return {
    schema_version: 1,
    generated_at: '2026-12-14T10:00:00Z',
    service: {
      version: '0.3.4',
      commit: 'abcdef0123456789',
      state: 'RUNNING',
      ready: true,
    },
    capture: {
      source: 'af_packet',
      state: 'RUNNING',
      offered_source: 'unavailable',
      interface: 'eth0',
      ring_mib: 256,
      fanout_profile: 'real',
      requested_profile: '16p',
      effective_profile: '16p',
      started_at: '2026-12-14T09:00:00Z',
    },
    config_revision: 1,
  };
}

function capabilitiesPayload() {
  return {
    schema_version: 1,
    sources: [
      {
        name: 'af_packet',
        kind: 'live',
        available: true,
        packet_format: 'raw',
      },
      {
        name: 'pcap',
        kind: 'replay',
        available: true,
        packet_format: 'pcap',
      },
    ],
    fanout: {
      mechanism: 'Linux PACKET_FANOUT',
      per_engine_socket: true,
      cross_engine_fanout: false,
    },
    filter: {
      version: 'filter/v1',
      raw_bpf_external_api: false,
      protocols: ['tcp', 'udp'],
      directions: ['forward', 'bidirectional'],
    },
    recording: {
      format: 'pcapng',
      available: true,
    },
    metrics: {
      unknown_representation: 'null',
    },
    kafka: {
      capture_metrics_only: true,
      raw_packets: false,
      business_events: false,
    },
    ui: {
      embedded: true,
      static_base_path: '/ui/',
      session_auth: true,
      csrf: true,
      strict_csp: true,
    },
    bounded_logs: true,
  };
}

function appliedConfigPayload() {
  const hash = `sha256:${'a'.repeat(64)}`;
  return {
    schema_version: 1,
    config_revision: 1,
    desired_revision: 1,
    applied_revision: 1,
    desired_hash: hash,
    applied_hash: hash,
    revision_state: 'APPLIED',
    fanout_profile: 'real',
    requested_profile: '16p',
    effective_profile: '16p',
    effective_profile_source: 'explicit-config',
    applied_at: '2026-12-14T10:00:00Z',
    feeds: [
      {
        feed_id: 'feed-01',
        engine: 'suricata',
        interface: 'eth0',
        queue_capacity: 1024,
        configured_fanout_id: 1,
        fanout_id: 1,
        fanout_status: 'in_use',
      },
    ],
  };
}

function desiredConfigPayload() {
  const hash = `sha256:${'a'.repeat(64)}`;
  return {
    schema_version: 1,
    desired_revision: 1,
    applied_revision: 1,
    desired_hash: hash,
    applied_hash: hash,
    revision_state: 'APPLIED',
    updated_at: '2026-12-14T10:00:00Z',
    config: {
      fanout_profile: 'real',
      feeds: [{ feed_id: 'feed-01', engine: 'suricata' }],
    },
  };
}

function filterStatus(id, overrides = {}) {
  const hash = `sha256:${'a'.repeat(64)}`;
  return {
    id,
    revision: 1,
    desired_revision: 1,
    applied_revision: 1,
    version: 'filter/v1',
    hash,
    desired_hash: hash,
    applied_hash: hash,
    apply_state: 'APPLIED',
    interface: 'eth0',
    rules: 1,
    updated_at: '2026-12-14T10:00:00Z',
    applied_at: '2026-12-14T10:00:00Z',
    ...overrides,
  };
}

function filterDetailPayload(id) {
  return {
    ...filterStatus(id),
    spec: {
      interface: 'eth0',
      rules: [
        {
          protocols: ['6', '17'],
          src_cidrs: ['10.0.0.0/8'],
          dst_cidrs: [],
          src_ports: [],
          dst_ports: ['443'],
          direction: 'forward',
          any_endpoint: false,
        },
      ],
    },
  };
}

function feedRestartPayload(feedId) {
  return {
    feed_id: feedId,
    engine: 'suricata',
    interface: 'eth0',
    queue_capacity: 1024,
    configured_fanout_id: 1,
    fanout_id: 1,
    fanout_status: 'frozen',
    state: 'STARTING',
    queue_depth: 0,
    drops: 0,
    restart_count: 1,
    gap_count: 0,
    last_packet_at: '2026-12-14T10:00:00Z',
  };
}

function errorEnvelopePayload(code, message, extra = {}) {
  return {
    error: {
      code,
      message,
      request_id: 'csp-req-0001',
      timestamp: '2026-12-14T10:00:00Z',
      ...extra,
    },
  };
}

const failures = [];
let passCount = 0;

/**
 * Nothing is allowed to violate the policy: `style-src-attr 'none'`,
 * `worker-src 'none'`, `default-src 'none'` etc. are the contract. Keep the
 * list explicit so a future intentional exception has to name both its
 * directive and blocked URI instead of loosening the count check.
 *
 * Pass/fail uses only the event count and this list. `sample` is not part of
 * the judgement because browsers may omit it; see `ui-csp-report.json`.
 */
const ALLOWED_VIOLATIONS = [];

const cspReport = {
  generated_at: null,
  policy: CSP,
  viewport: { width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT },
  pages: {},
  table_pages: [],
  overlays: [],
  style_attr_probe: null,
  assertions: { passed: 0, failed: 0 },
  failures,
};

function unexpectedViolations(violations) {
  return violations.filter((violation) => {
    const directive = violation.effectiveDirective ?? violation.violatedDirective ?? '';
    const blockedURI = violation.blockedURI ?? '';
    return !ALLOWED_VIOLATIONS.some(
      (allowed) =>
        allowed.directive.test(directive) && allowed.blockedURI.test(blockedURI),
    );
  });
}

function assertNoViolations(label, violations) {
  const unexpected = unexpectedViolations(violations);
  if (unexpected.length > 0) {
    fail(
      `${label}: ${unexpected.length} unexpected CSP violation(s): ` +
        JSON.stringify(unexpected, null, 2),
    );
  } else {
    pass(`${label}: zero CSP violations`);
  }
}

async function writeCspReport() {
  cspReport.generated_at = new Date().toISOString();
  cspReport.assertions = { passed: passCount, failed: failures.length };
  cspReport.failures = failures.slice();
  // Evidence path: dist/ui-csp-report.json, uploaded with ui-size-report.json.
  const reportPath = path.join(DIST_DIR, 'ui-csp-report.json');
  await writeFile(reportPath, `${JSON.stringify(cspReport, null, 2)}\n`, 'utf8');
  console.log(`test:csp: wrote ${reportPath}`);
}

function fail(message) {
  failures.push(message);
  console.error(`test:csp: FAIL ${message}`);
}

function pass(message) {
  passCount += 1;
  console.log(`test:csp: PASS ${message}`);
}

/**
 * Attribute a runtime <style> element to whatever inserted it. Under the Arco
 * baseline nothing is expected to insert one: Arco ships a static stylesheet
 * and positions overlays through CSSOM writes, so this only makes a failure
 * actionable.
 */
function describeRuntimeStyle(styleElement) {
  if (/overflow/.test(styleElement)) {
    return 'runtime scroll-lock stylesheet (static CSS should own this)';
  }
  return 'unknown runtime stylesheet';
}

function send(response, status, body, contentType) {
  response.writeHead(status, {
    'Content-Type': contentType,
    'Content-Security-Policy': CSP,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  response.end(body);
}

function resolveDistPath(distDir, urlPath) {
  if (urlPath === '/' || urlPath === '' || urlPath === '/ui/') {
    return path.join(distDir, 'index.html');
  }
  const stripped = urlPath.startsWith('/ui/') ? urlPath.slice('/ui/'.length) : urlPath.slice(1);
  const absolutePath = path.join(distDir, stripped);
  if (!absolutePath.startsWith(`${distDir}${path.sep}`)) {
    return null;
  }
  return absolutePath;
}

let filterPutAttempts = 0;
let recordingPostAttempts = 0;
const INVALID_COMPONENT_SENTINEL = 'invalid-component-'.padEnd(64, 'x');
let invalidComponentAttempts = 0;
let stopRequests = 0;
let lastStopHeaders = null;
const stoppedRecordings = new Map();

async function startServer(distDir) {
  const server = createServer(async (request, response) => {
    const requestUrl = new URL(request.url ?? '/', 'http://127.0.0.1');
    if (process.env.CSP_DEBUG === '1') {
      console.log(`test:csp: request ${request.method} ${requestUrl.pathname}`);
    }
    if (request.method === 'POST' && requestUrl.pathname === '/v1/ui/session') {
      send(response, 200, JSON.stringify(SESSION_PAYLOAD), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/settings/summary') {
      send(
        response,
        200,
        JSON.stringify({
          schema_version: 1,
          generated_at: '2026-12-14T10:00:00Z',
          store_state: 'READY',
          apply_state: 'APPLIED',
          pending_sections: [],
          pending_restart_sections: [],
          failed_sections: [],
        }),
        'application/json; charset=utf-8',
      );
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/capture') {
      send(response, 200, JSON.stringify(capturePayload()), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/capture/capabilities') {
      send(response, 200, JSON.stringify(capabilitiesPayload()), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/config/applied') {
      send(response, 200, JSON.stringify(appliedConfigPayload()), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/config/desired') {
      send(response, 200, JSON.stringify(desiredConfigPayload()), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/feeds') {
      send(response, 200, JSON.stringify(feedsPayload()), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'POST' && /^\/v1\/feeds\/[^/]+\/restart$/.test(requestUrl.pathname)) {
      const feedId = decodeURIComponent(requestUrl.pathname.split('/')[3] ?? 'feed-01');
      send(
        response,
        202,
        JSON.stringify(feedRestartPayload(feedId)),
        'application/json; charset=utf-8',
      );
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/metrics') {
      send(response, 200, JSON.stringify(metricsPayload()), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/filters') {
      send(response, 200, JSON.stringify(filtersPayload()), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'GET' && /^\/v1\/filters\/[^/]+$/.test(requestUrl.pathname)) {
      const filterId = decodeURIComponent(requestUrl.pathname.split('/')[3] ?? 'filter-01');
      send(
        response,
        200,
        JSON.stringify(filterDetailPayload(filterId)),
        'application/json; charset=utf-8',
      );
      return;
    }
    if (request.method === 'PUT' && /^\/v1\/filters\/[^/]+$/.test(requestUrl.pathname)) {
      // First save exercises the inline Arco Alert on 422 without details; the
      // second fails with structured rule details to focus/mark the field; the
      // third succeeds so Message + Drawer close are also exercised under CSP.
      filterPutAttempts += 1;
      if (filterPutAttempts === 1) {
        send(
          response,
          422,
          JSON.stringify(errorEnvelopePayload('invalid_filter', 'rule 1 rejected')),
          'application/json; charset=utf-8',
        );
      } else if (filterPutAttempts === 2) {
        send(
          response,
          422,
          JSON.stringify(
            errorEnvelopePayload('invalid_filter', 'rule 1 src_cidrs rejected', {
              request_id: 'csp-filter-details',
              details: { rule_index: 0, field: 'src_cidrs' },
            }),
          ),
          'application/json; charset=utf-8',
        );
      } else {
        const filterId = decodeURIComponent(requestUrl.pathname.split('/')[3] ?? 'filter-01');
        send(
          response,
          200,
          JSON.stringify(filterStatus(filterId, { desired_revision: 2, revision: 2 })),
          'application/json; charset=utf-8',
        );
      }
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/logs') {
      const component = requestUrl.searchParams.get('component') ?? '';
      if (component.length > 64 || component === INVALID_COMPONENT_SENTINEL) {
        invalidComponentAttempts += 1;
        send(
          response,
          400,
          JSON.stringify(
            errorEnvelopePayload('invalid_component', 'component exceeds 64 characters', {
              request_id: 'csp-invalid-component',
            }),
          ),
          'application/json; charset=utf-8',
        );
      } else {
        send(
          response,
          200,
          JSON.stringify(logsPayload(requestUrl.searchParams)),
          'application/json; charset=utf-8',
        );
      }
      return;
    }
    if (request.method === 'GET' && requestUrl.pathname === '/v1/recordings') {
      const items = recordingsPayload().items.map(
        (item) => stoppedRecordings.get(item.id) ?? item,
      );
      send(response, 200, JSON.stringify({ items }), 'application/json; charset=utf-8');
      return;
    }
    if (request.method === 'POST' && requestUrl.pathname === '/v1/recordings') {
      request.resume();
      recordingPostAttempts += 1;
      if (recordingPostAttempts === 1) {
        send(
          response,
          422,
          JSON.stringify(errorEnvelopePayload('validation_failed', 'limits.trigger is invalid')),
          'application/json; charset=utf-8',
        );
      } else {
        const created = recordingsPayload().items.find((item) => item.id === 'rec-05');
        send(
          response,
          202,
          JSON.stringify({
            ...created,
            id: 'rec-csp-new',
            state: 'REQUESTED',
            manifest: undefined,
            artifact: undefined,
            upload: undefined,
          }),
          'application/json; charset=utf-8',
        );
      }
      return;
    }
    if (
      request.method === 'POST' &&
      /^\/v1\/recordings\/[^/]+\/stop$/.test(requestUrl.pathname)
    ) {
      request.resume();
      stopRequests += 1;
      lastStopHeaders = { ...request.headers };
      const recordingId = decodeURIComponent(requestUrl.pathname.split('/')[3] ?? '');
      const base = recordingsPayload().items.find((entry) => entry.id === recordingId);
      if (base === undefined) {
        send(
          response,
          404,
          JSON.stringify(errorEnvelopePayload('NOT_FOUND', 'recording not found')),
          'application/json; charset=utf-8',
        );
      } else {
        const stopped = {
          ...base,
          state: 'COMPLETED',
          revision: base.revision + 1,
          updated_at: '2026-12-14T10:05:00Z',
        };
        delete stopped.error;
        stoppedRecordings.set(recordingId, stopped);
        send(response, 200, JSON.stringify(stopped), 'application/json; charset=utf-8');
      }
      return;
    }
    if (
      request.method === 'GET' &&
      /^\/v1\/recordings\/[^/]+$/.test(requestUrl.pathname)
    ) {
      const recordingId = decodeURIComponent(requestUrl.pathname.split('/')[3] ?? 'rec-05');
      const item =
        stoppedRecordings.get(recordingId) ??
        recordingsPayload().items.find((entry) => entry.id === recordingId);
      if (item === undefined) {
        send(
          response,
          404,
          JSON.stringify(errorEnvelopePayload('NOT_FOUND', 'recording not found')),
          'application/json; charset=utf-8',
        );
      } else {
        send(response, 200, JSON.stringify(item), 'application/json; charset=utf-8');
      }
      return;
    }
    if (
      request.method === 'POST' &&
      /^\/v1\/recordings\/[^/]+\/download-ticket$/.test(requestUrl.pathname)
    ) {
      request.resume();
      send(
        response,
        201,
        JSON.stringify({
          ticket: 'csp-artifact-ticket-0123456789abcdef',
          expires_at: '2026-12-14T10:01:00Z',
          single_use: true,
          max_ranges: 1,
        }),
        'application/json; charset=utf-8',
      );
      return;
    }
    if (
      request.method === 'GET' &&
      /^\/v1\/recordings\/[^/]+\/artifact$/.test(requestUrl.pathname)
    ) {
      send(
        response,
        200,
        Buffer.from('pcapng-csp-artifact'),
        'application/octet-stream',
      );
      return;
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      send(response, 405, 'method not allowed', 'text/plain; charset=utf-8');
      return;
    }

    if (request.method === 'GET' && requestUrl.pathname === '/') {
      response.writeHead(302, {
        Location: '/ui/',
        'Content-Security-Policy': CSP,
        'Cache-Control': 'no-store',
      });
      response.end();
      return;
    }

    let filePath = resolveDistPath(distDir, decodeURIComponent(requestUrl.pathname));
    if (filePath === null) {
      send(response, 403, 'forbidden', 'text/plain; charset=utf-8');
      return;
    }
    const info = await stat(filePath).catch(() => null);
    if (info === null || !info.isFile()) {
      // SPA fallback for client-side routes such as /ui/login and /ui/capture.
      if (path.extname(requestUrl.pathname) === '') {
        filePath = path.join(distDir, 'index.html');
      } else {
        send(response, 404, 'not found', 'text/plain; charset=utf-8');
        return;
      }
    }
    const body = await readFile(filePath);
    send(
      response,
      200,
      body,
      CONTENT_TYPES.get(path.extname(filePath)) ?? 'application/octet-stream',
    );
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  return { server, origin: `http://127.0.0.1:${address.port}` };
}

async function readCspState(page) {
  return page.evaluate(() => {
    const violations = Array.isArray(window.__cspViolations) ? window.__cspViolations : [];
    // cssinjs style tags carry data-rc-order / data-css-hash / data-token-hash;
    // include those attributes so a failure proves they were counted too.
    const styleElements = [...document.querySelectorAll('style')].map((element) => {
      const attributes = ['data-rc-order', 'data-css-hash', 'data-token-hash']
        .map((name) => `${name}=${element.getAttribute(name) ?? ''}`)
        .join(',');
      return `${attributes} :: ${(element.textContent ?? '').slice(0, 100)}`;
    });
    const stylesheetLinks = [...document.querySelectorAll('link[rel="stylesheet"]')].map(
      (element) => element.getAttribute('href'),
    );
    const button =
      document.querySelector('button[type="submit"]') ?? document.querySelector('button');
    const buttonStyle =
      button === null
        ? null
        : (() => {
            const computed = getComputedStyle(button);
            return {
              backgroundColor: computed.backgroundColor,
              borderTopWidth: computed.borderTopWidth,
              borderTopStyle: computed.borderTopStyle,
              borderTopLeftRadius: computed.borderTopLeftRadius,
              color: computed.color,
            };
          })();
    return {
      violations,
      styleElements,
      stylesheetLinks,
      styleSheetCount: document.styleSheets.length,
      bodyOverflowY: getComputedStyle(document.body).overflowY,
      buttonClass: button?.className ?? null,
      buttonStyle,
    };
  });
}

function sleep(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function rectSummary(rect) {
  return (
    `left=${rect.left.toFixed(1)}, top=${rect.top.toFixed(1)}, ` +
    `right=${rect.right.toFixed(1)}, bottom=${rect.bottom.toFixed(1)}, ` +
    `width=${rect.width.toFixed(1)}, height=${rect.height.toFixed(1)}`
  );
}

function describeOverlay(name, info) {
  if (info === null) {
    return `${name}: not mounted`;
  }
  return (
    `${name}: rect(${rectSummary(info.rect)}), position=${info.position}, ` +
    `display=${info.display}, visibility=${info.visibility}, opacity=${info.opacity}`
  );
}

function overlayIsVisible(info) {
  return (
    info !== null &&
    info.rect.width > 0 &&
    info.rect.height > 0 &&
    info.display !== 'none' &&
    info.visibility !== 'hidden' &&
    Number(info.opacity) > 0
  );
}

function assertOverlayVisible(name, info) {
  if (!overlayIsVisible(info)) {
    fail(`${describeOverlay(name, info)} — expected a visible, nonzero box`);
    return false;
  }
  pass(`${name} is visible: ${describeOverlay(name, info)}`);
  return true;
}

function assertOverlayInViewport(name, info) {
  const { rect } = info;
  const overflow = {
    left: -RECT_TOLERANCE - rect.left,
    top: -RECT_TOLERANCE - rect.top,
    right: rect.right - (VIEWPORT_WIDTH + RECT_TOLERANCE),
    bottom: rect.bottom - (VIEWPORT_HEIGHT + RECT_TOLERANCE),
  };
  const outside = Object.entries(overflow).filter(([, amount]) => amount > 0);
  if (outside.length > 0) {
    fail(
      `${name} leaves the ${VIEWPORT_WIDTH}x${VIEWPORT_HEIGHT} viewport ` +
        `(tolerance ${RECT_TOLERANCE}px): ` +
        outside.map(([edge, amount]) => `${edge} by ${amount.toFixed(1)}px`).join(', ') +
        `; ${describeOverlay(name, info)}`,
    );
  } else {
    pass(
      `${name} is fully inside the ${VIEWPORT_WIDTH}x${VIEWPORT_HEIGHT} viewport ` +
        `(tolerance ${RECT_TOLERANCE}px)`,
    );
  }
}

function edgeDistance(a, b) {
  const dx = Math.max(0, Math.max(a.left - b.right, b.left - a.right));
  const dy = Math.max(0, Math.max(a.top - b.bottom, b.top - a.bottom));
  return Math.hypot(dx, dy);
}

/**
 * Distance between the locating node and the anchor named by the contract.
 * `trigger`: shortest gap between the two rectangles (0 when they overlap or
 * one contains the other). `viewport-top` / `viewport-right`: the node's
 * distance to that viewport edge, because a global notice is anchored to the
 * viewport and not to the button that pushed it.
 */
function gapToAnchor(rect, triggerRect, anchor) {
  switch (anchor) {
    case 'trigger':
      if (triggerRect === null) {
        throw new Error('trigger-anchored overlay has no trigger rectangle');
      }
      return edgeDistance(rect, triggerRect);
    case 'viewport-top':
      return Math.max(0, rect.top);
    case 'viewport-right':
      return Math.max(0, VIEWPORT_WIDTH - rect.right);
    default:
      throw new Error(`overlay-contract.json has unknown anchor ${anchor}`);
  }
}

function roundedRect(rect) {
  return {
    x: Number(rect.left.toFixed(2)),
    y: Number(rect.top.toFixed(2)),
    width: Number(rect.width.toFixed(2)),
    height: Number(rect.height.toFixed(2)),
    right: Number(rect.right.toFixed(2)),
    bottom: Number(rect.bottom.toFixed(2)),
  };
}

function recordOverlayReport(component, info, triggerInfo, state, locator, extra = {}) {
  const contract = contractFor(component);
  const expected = contract.designOffset ?? contract.expectedOffsetPx;
  const gap =
    info === null
      ? null
      : gapToAnchor(info.rect, triggerInfo?.rect ?? null, contract.anchor);
  cspReport.overlays.push({
    component,
    locator: locator ?? null,
    locating_node: contract.locatingNode,
    anchor: contract.anchor,
    trigger_selector: `[data-testid="${contract.triggerTestId}"]`,
    trigger_rect: triggerInfo === null ? null : roundedRect(triggerInfo.rect),
    mounted: info !== null,
    rect: info === null ? null : roundedRect(info.rect),
    position: info?.position ?? null,
    gap_px: gap === null ? null : Number(gap.toFixed(2)),
    trigger_distance_px:
      info === null || triggerInfo === null
        ? null
        : Number(edgeDistance(info.rect, triggerInfo.rect).toFixed(2)),
    expected_offset_px: expected,
    tolerance_px: OFFSET_TOLERANCE,
    design_offset_note: contract.designOffsetNote ?? null,
    style_count: state?.styleElements.length ?? null,
    violations: state?.violations.length ?? null,
    ...extra,
  });
}

/**
 * Contract §8.5: the locating node must sit next to its anchor. The allowed
 * gap comes from the table: 0 by default, or a `designOffset` that the
 * component's own default configuration explains and the locating node has
 * measured. Never tune this per call site.
 */
function assertOverlayGap(name, info, triggerInfo, contract) {
  const gap = gapToAnchor(info.rect, triggerInfo?.rect ?? null, contract.anchor);
  const expected = contract.designOffset ?? contract.expectedOffsetPx;
  if (Math.abs(gap - expected) > OFFSET_TOLERANCE) {
    fail(
      `${name} is not anchored to its ${contract.anchor}: gap=${gap.toFixed(1)}px vs ` +
        `expected ${expected}px ± ${OFFSET_TOLERANCE}px; ${describeOverlay(name, info)}; ` +
        `trigger rect(${triggerInfo === null ? 'missing' : rectSummary(triggerInfo.rect)})`,
    );
  } else {
    pass(
      `${name} is anchored to its ${contract.anchor}: gap=${gap.toFixed(1)}px ` +
        `(expected ${expected}px ± ${OFFSET_TOLERANCE}px)`,
    );
  }
  return gap;
}

function assertOverlayPosition(name, info, allowed) {
  if (!allowed.includes(info.position)) {
    fail(
      `${name} computed position is ${info.position}, expected one of ` +
        `${allowed.join('/')}; ${describeOverlay(name, info)}`,
    );
  } else {
    pass(`${name} computed position is ${info.position}`);
  }
}

/**
 * The contract only requires the dialog itself to be positioned (non-static).
 * The fixed positioning layer belongs to the wrapper element (the dialog's
 * parent, e.g. the dialog wrapper of the component library); asserting `fixed`/`absolute` on the
 * dialog would fail a correct implementation and misjudge the component.
 */
function assertOverlayPositionNotStatic(name, info) {
  if (info.position === 'static' || info.position === '') {
    fail(
      `${name} computed position is ${info.position || '(empty)'}, expected ` +
        `non-static; ${describeOverlay(name, info)}`,
    );
  } else {
    pass(`${name} computed position is ${info.position} (non-static)`);
  }
}

async function readOverlay(page, selector, usePositionedAncestor = false) {
  return page.evaluate(
    (target, climb) => {
      const elements = [...document.querySelectorAll(target)];
      const describe = (element) => {
        const rect = element.getBoundingClientRect();
        const computed = getComputedStyle(element);
        return {
          rect: {
            left: rect.left,
            top: rect.top,
            right: rect.right,
            bottom: rect.bottom,
            width: rect.width,
            height: rect.height,
          },
          position: computed.position,
          display: computed.display,
          visibility: computed.visibility,
          opacity: computed.opacity,
        };
      };
      // Several mounted surfaces can share a role (e.g. a hidden tooltip that
      // is still in the DOM while a Popconfirm is open); the open one is the
      // last visible match, so prefer that and fall back to the first node.
      const visible = elements.filter((element) => {
        const rect = element.getBoundingClientRect();
        const computed = getComputedStyle(element);
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          computed.display !== 'none' &&
          computed.visibility !== 'hidden' &&
          Number(computed.opacity) > 0
        );
      });
      const element = visible.at(-1) ?? elements[0];
      if (element === undefined) {
        return null;
      }
      if (!climb) {
        return describe(element);
      }
      // Arco keeps the ARIA-role node (tooltip content) static and positions
      // its wrapper; assert the real layer without naming component classes.
      let node = element;
      while (node !== null && node !== document.body) {
        const rect = node.getBoundingClientRect();
        if (
          rect.width > 0 &&
          rect.height > 0 &&
          getComputedStyle(node).position !== 'static'
        ) {
          return {
            ...describe(node),
            strategy: `aria: ${target} positioned ancestor`,
          };
        }
        node = node.parentElement;
      }
      return { ...describe(element), strategy: `aria: ${target}` };
    },
    selector,
    usePositionedAncestor,
  );
}

/**
 * Locate the Select popup through its ARIA listbox, never through a class name.
 * Arco renders `[role="listbox"]` inside the visual popup; walk up to the
 * first visible, positioned ancestor: that is the real dropdown panel whose
 * geometry matters.
 */
async function readSelectPopup(page) {
  return page.evaluate(() => {
    const listbox = document.querySelector('[role="listbox"]');
    if (listbox === null) {
      return null;
    }
    const describe = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        rect: {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        },
        position: computed.position,
        display: computed.display,
        visibility: computed.visibility,
        opacity: computed.opacity,
      };
    };
    let node = listbox;
    while (node !== null && node !== document.body) {
      const rect = node.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0 && getComputedStyle(node).position !== 'static') {
        window.__cspSelectPopup = node;
        return {
          ...describe(node),
          strategy: 'aria: [role="listbox"] positioned ancestor',
        };
      }
      node = node.parentElement;
    }
    const fallback = listbox.parentElement;
    window.__cspSelectPopup = fallback;
    return fallback === null
      ? null
      : { ...describe(fallback), strategy: 'aria: [role="listbox"] nearest ancestor' };
  });
}

/**
 * DatePicker exposes no visible ARIA dialog/panel role in Arco 2.66.19, so
 * fall back to the documented geometric locator: after the click, take the
 * outermost newly inserted visible element that is within 8px of the input
 * control and has a nonzero area. If a visible `[role="dialog"]` appears,
 * prefer it.
 */
async function prepareDatePickerSearch(page) {
  await page.evaluate(() => {
    window.__cspPickerBaseline = new Set(document.querySelectorAll('body *'));
  });
}

async function readDatePickerPanel(page, triggerSelector) {
  return page.evaluate((selector) => {
    const describe = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        rect: {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        },
        position: computed.position,
        display: computed.display,
        visibility: computed.visibility,
        opacity: computed.opacity,
      };
    };
    const isVisible = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return (
        rect.width > 0 &&
        rect.height > 0 &&
        computed.display !== 'none' &&
        computed.visibility !== 'hidden' &&
        Number(computed.opacity) > 0
      );
    };

    const visibleDialogs = [...document.querySelectorAll('[role="dialog"]')].filter(isVisible);
    if (visibleDialogs.length > 0) {
      window.__cspPickerPanel = visibleDialogs[0];
      return {
        ...describe(visibleDialogs[0]),
        strategy: 'aria: visible [role="dialog"]',
      };
    }

    const trigger = document.querySelector(selector);
    if (trigger === null) {
      return null;
    }
    const triggerRect = trigger.getBoundingClientRect();
    const baseline = window.__cspPickerBaseline ?? new Set();
    const candidates = [...document.querySelectorAll('body *')]
      .filter((element) => !baseline.has(element))
      .map((element) => {
        let depth = 0;
        let node = element;
        while (node !== null) {
          depth += 1;
          node = node.parentElement;
        }
        return { element, depth, ...describe(element) };
      })
      .filter(({ rect }) => rect.width > 0 && rect.height > 0)
      .map((candidate) => {
        const { rect } = candidate;
        const dx = Math.max(
          0,
          Math.max(rect.left - triggerRect.right, triggerRect.left - rect.right),
        );
        const dy = Math.max(
          0,
          Math.max(rect.top - triggerRect.bottom, triggerRect.top - rect.bottom),
        );
        return { ...candidate, distance: Math.hypot(dx, dy) };
      })
      .filter(
        ({ display, visibility, opacity, distance }) =>
          display !== 'none' &&
          visibility !== 'hidden' &&
          Number(opacity) > 0 &&
          distance <= 8,
      )
      .sort((a, b) => a.depth - b.depth || b.rect.width * b.rect.height - a.rect.width * a.rect.height);
    if (candidates.length === 0) {
      return null;
    }
    window.__cspPickerPanel = candidates[0].element;
    return {
      rect: candidates[0].rect,
      position: candidates[0].position,
      display: candidates[0].display,
      visibility: candidates[0].visibility,
      opacity: candidates[0].opacity,
      strategy: `geometry: new visible element ${candidates[0].distance.toFixed(1)}px from trigger`,
    };
  }, triggerSelector);
}

/**
 * Modal: `[role="dialog"]` is the dialog element; its parent is the fixed
 * positioning wrapper and the wrapper's sibling is the mask. No component
 * class names are needed for any of the three.
 */
async function readModalParts(page) {
  return page.evaluate(() => {
    const describe = (element) => {
      if (element === null) {
        return null;
      }
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        rect: {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        },
        position: computed.position,
        display: computed.display,
        visibility: computed.visibility,
        opacity: computed.opacity,
      };
    };
    const dialogs = [...document.querySelectorAll('[role="dialog"]')];
    const dialog =
      dialogs.find((element) => {
        const rect = element.getBoundingClientRect();
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          getComputedStyle(element).display !== 'none'
        );
      }) ??
      dialogs[0] ??
      null;
    if (dialog === null) {
      return null;
    }
    const wrapper = dialog.parentElement;
    const root = wrapper?.parentElement ?? null;
    const mask =
      root === null ? null : [...root.children].find((element) => element !== wrapper) ?? null;
    return {
      dialog: describe(dialog),
      wrapper: describe(wrapper),
      mask: describe(mask),
    };
  });
}

/**
 * Message and Notification are global notices: their DOM has `[role="alert"]`
 * but no trigger relationship. The locating node is the fixed wrapper that the
 * notice is rendered into, found by walking up from the alert with the expected
 * content (both surfaces can be on screen at once). No class name is used.
 */
async function waitForNotice(page, text) {
  await page.waitForFunction(
    (needle) =>
      [...document.querySelectorAll('[role="alert"]')].some((element) =>
        (element.textContent ?? '').includes(needle),
      ),
    { timeout: 15_000 },
    text,
  );
}

async function readNoticeLayer(page, text) {
  return page.evaluate((needle) => {
    const describe = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        rect: {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        },
        position: computed.position,
        display: computed.display,
        visibility: computed.visibility,
        opacity: computed.opacity,
      };
    };
    const alert = [...document.querySelectorAll('[role="alert"]')].find(
      (element) => (element.textContent ?? '').includes(needle),
    );
    if (alert === undefined) {
      return null;
    }
    let node = alert;
    while (node !== null && node !== document.body) {
      const rect = node.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0 && getComputedStyle(node).position === 'fixed') {
        return {
          ...describe(node),
          strategy: 'aria: fixed ancestor of the [role="alert"] notice',
        };
      }
      node = node.parentElement;
    }
    return { ...describe(alert), strategy: 'aria: [role="alert"]' };
  }, text);
}

function recordPageState(label, state) {
  cspReport.pages[label] = {
    style_elements: state.styleElements,
    stylesheet_links: state.stylesheetLinks,
    body_overflow_y: state.bodyOverflowY,
    violations: state.violations,
  };
}

async function assertNoRuntimeStyles(page, label) {
  const state = await readCspState(page);
  recordPageState(label, state);
  if (state.styleElements.length !== 0) {
    const attributed = state.styleElements.map(
      (styleElement) => `${describeRuntimeStyle(styleElement)} :: ${styleElement}`,
    );
    fail(
      `${label}: ${state.styleElements.length} <style> element(s): ` +
        JSON.stringify(attributed, null, 2),
    );
  } else {
    pass(`${label}: zero <style> elements`);
  }
  assertNoViolations(label, state.violations);
  return state;
}

function buildOverlayProbe() {
  const viteBin = path.join(UI_ROOT, 'node_modules', 'vite', 'bin', 'vite.js');
  console.log('test:csp: building overlay probe into dist-csp/');
  execFileSync(process.execPath, [viteBin, 'build', '--config', PROBE_CONFIG], {
    cwd: UI_ROOT,
    stdio: 'inherit',
  });
}

async function installCspRecorder(page, consoleErrors, label = null) {
  if (label !== null) {
    page.on('console', (message) => {
      const text = message.text();
      if (process.env.CSP_DEBUG === '1') {
        console.log(`test:csp: [${label}] console[${message.type()}] ${text}`);
      }
      if (
        message.type() === 'error' &&
        (/content security policy/i.test(text) || /refused to/i.test(text))
      ) {
        consoleErrors.push(`[${label}] ${text}`);
      }
    });
    page.on('pageerror', (error) => {
      consoleErrors.push(`[${label}] pageerror: ${error.message}`);
      if (process.env.CSP_DEBUG === '1') {
        console.log(`test:csp: [${label}] pageerror ${error.message}`);
      }
    });
  }
  await page.evaluateOnNewDocument(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (event) => {
      window.__cspViolations.push({
        violatedDirective: event.violatedDirective,
        effectiveDirective: event.effectiveDirective,
        blockedURI: event.blockedURI,
        // Informational only: `sample` is optional and never asserted on.
        sample: event.sample,
        sourceFile: event.sourceFile,
        lineNumber: event.lineNumber,
      });
    });
  });
}

/**
 * Empirically prove both halves of `style-src-attr 'none'` on a real page:
 *  - CSSOM property writes are allowed and raise no violation,
 *  - writing the whole `style` attribute raises a style-src-attr violation and
 *    does not take effect.
 * If the negative direction does not violate, the header is not being enforced
 * and every "zero violations" assertion in this run is meaningless.
 */
async function runStyleAttrProbe(browser, origin) {
  const result = { positive: null, negative: null };
  const page = await browser.newPage();
  try {
    await page.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
    await installCspRecorder(page, [], null);
    await page.goto(`${origin}/ui/login`, { waitUntil: 'networkidle0' });
    await page.waitForSelector('.login-page', { timeout: 15_000 });

    const positive = await page.evaluate(() => {
      const element = document.createElement('div');
      element.id = 'csp-style-attr-probe';
      document.body.appendChild(element);
      element.style.position = 'absolute';
      element.style.left = '13px';
      return {
        computedLeft: getComputedStyle(element).left,
        inlineStyle: element.getAttribute('style'),
      };
    });
    await sleep(200);
    const positiveViolations = await page.evaluate(() => window.__cspViolations.slice());
    result.positive = {
      computed_left: positive.computedLeft,
      inline_style: positive.inlineStyle,
      violation_triggered: positiveViolations.length > 0,
      violated_directive: positiveViolations[0]?.violatedDirective ?? null,
      violations: positiveViolations,
    };
    if (positive.computedLeft !== '13px') {
      fail(
        `style-src-attr positive probe: CSSOM write did not apply ` +
          `(computed left=${positive.computedLeft})`,
      );
    } else if (positiveViolations.length !== 0) {
      fail(
        `style-src-attr positive probe: CSSOM write raised ` +
          `${positiveViolations.length} violation(s): ` +
          JSON.stringify(positiveViolations, null, 2),
      );
    } else {
      pass(
        'style-src-attr positive probe: element.style.left=13px applied with zero violations',
      );
    }

    const negative = await page.evaluate(() => {
      const element = document.getElementById('csp-style-attr-probe');
      element.setAttribute('style', 'left: 17px');
      return {
        inlineStyle: element.getAttribute('style'),
        computedLeft: getComputedStyle(element).left,
      };
    });
    await page
      .waitForFunction(
        () => window.__cspViolations.some((violation) => /style-src-attr/.test(violation.violatedDirective)),
        { timeout: 5_000 },
      )
      .catch(() => null);
    const negativeViolations = await page.evaluate(() =>
      window.__cspViolations.filter((violation) => /style-src-attr/.test(violation.violatedDirective)),
    );
    result.negative = {
      computed_left: negative.computedLeft,
      inline_style: negative.inlineStyle,
      violation_triggered: negativeViolations.length > 0,
      violated_directive: negativeViolations[0]?.violatedDirective ?? null,
      violations: negativeViolations,
    };
    if (negativeViolations.length === 0) {
      fail(
        `style-src-attr negative probe: setAttribute('style') raised no ` +
          `style-src-attr violation (attribute=${JSON.stringify(negative.inlineStyle)}, ` +
          `computed left=${negative.computedLeft}); the CSP header is not enforced, ` +
          'so this run is invalid',
      );
    } else if (negative.computedLeft !== '13px') {
      fail(
        `style-src-attr negative probe: setAttribute('style') changed computed ` +
          `left to ${negative.computedLeft} despite ` +
          `${negativeViolations.length} style-src-attr violation(s)`,
      );
    } else {
      pass(
        'style-src-attr negative probe: setAttribute(\'style\') blocked with ' +
          `${negativeViolations.length} style-src-attr violation(s); ` +
          'computed left stays 13px',
      );
    }
  } finally {
    await page.close().catch(() => undefined);
  }
  return result;
}

const TABLE_TOLERANCE = TABLE_PROBE.widthTolerancePx;
const EVIDENCE_DIR = path.join(UI_ROOT, 'csp-probe-evidence');

function tableTokenFor(rowId, columnKey) {
  return `${rowId}${TABLE_PROBE.tokenSeparator}C${columnKey.slice(1)}`;
}

function resolveOffset(spec, maximum) {
  if (spec === 'max') {
    return maximum;
  }
  if (spec === 'max/2') {
    return Math.floor(maximum / 2);
  }
  return spec;
}

async function measureReadOnlyTable(page) {
  return page.evaluate(async () => {
    const table = document.querySelector('.arco-table.arco-table-virtualized');
    if (!(table instanceof HTMLElement)) {
      return null;
    }
    const headers = [...table.querySelectorAll('thead th')];
    const firstColgroup = table.querySelector('colgroup');
    const columns = firstColgroup === null
      ? []
      : [...firstColgroup.querySelectorAll('col')].map((column) => ({
          width: column.getAttribute('style') ?? '',
          rendered: column.getBoundingClientRect().width,
        }));
    // Locate the scrolling viewport by behaviour, not by an internal class.
    const scrollable = [...table.querySelectorAll('div')].find((element) => {
      const style = getComputedStyle(element);
      const scrollsX =
        (style.overflowX === 'auto' || style.overflowX === 'scroll') &&
        element.scrollWidth > element.clientWidth;
      const scrollsY =
        (style.overflowY === 'auto' || style.overflowY === 'scroll') &&
        element.scrollHeight > element.clientHeight;
      return scrollsX && scrollsY;
    });
    if (scrollable === undefined) {
      return null;
    }
    const firstHeader = headers[0];
    const secondHeader = headers[1];
    if (!(firstHeader instanceof HTMLElement) || !(secondHeader instanceof HTMLElement)) {
      return null;
    }
    const initialFirstLeft = firstHeader.getBoundingClientRect().left;
    const initialSecondLeft = secondHeader.getBoundingClientRect().left;
    scrollable.scrollLeft = scrollable.scrollWidth;
    await new Promise((resolve) => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve(undefined)));
    });
    const scrolledFirstLeft = firstHeader.getBoundingClientRect().left;
    const scrolledSecondLeft = secondHeader.getBoundingClientRect().left;
    const maxScrollLeft = scrollable.scrollWidth - scrollable.clientWidth;
    scrollable.scrollLeft = 0;

    return {
      header_count: headers.length,
      columns,
      column_count: columns.length,
      virtualized: table.classList.contains('arco-table-virtualized'),
      fixed_left_class: table.classList.contains('arco-table-has-fixed-col-left'),
      first_header_position: getComputedStyle(firstHeader).position,
      first_header_class: firstHeader.className,
      row_count: table.querySelectorAll('[data-testid="dt-row"]').length,
      checkbox_count: table.querySelectorAll('input[type="checkbox"]').length,
      scroll_width: scrollable.scrollWidth,
      client_width: scrollable.clientWidth,
      scroll_height: scrollable.scrollHeight,
      client_height: scrollable.clientHeight,
      max_scroll_left: maxScrollLeft,
      fixed_left_delta: Math.abs(scrolledFirstLeft - initialFirstLeft),
      unfixed_left_delta: initialSecondLeft - scrolledSecondLeft,
    };
  });
}

function assertReadOnlyTable(label, expectedColumns, state) {
  if (state === null) {
    fail(`${label}: read-only virtualized table did not mount`);
    return;
  }
  const report = {
    label,
    expected_columns: expectedColumns,
    ...state,
  };
  cspReport.table_pages.push(report);

  if (state.virtualized) {
    pass(`${label}: table mounts with virtualized rendering`);
  } else {
    fail(`${label}: table is missing the virtualized flag`);
  }
  if (
    state.fixed_left_class &&
    state.first_header_position === 'sticky' &&
    state.first_header_class.includes('fixed-left')
  ) {
    pass(`${label}: feed_id column is pinned to the left edge`);
  } else {
    fail(
      `${label}: first column is not fixed (class=${state.first_header_class}, ` +
        `position=${state.first_header_position})`,
    );
  }
  if (state.header_count === expectedColumns && state.column_count === expectedColumns) {
    pass(`${label}: ${expectedColumns} headers carry ${expectedColumns} explicit <col> widths`);
  } else {
    fail(
      `${label}: expected ${expectedColumns} columns, got headers=${state.header_count}, ` +
        `cols=${state.column_count}`,
    );
  }
  const widthIssues = state.columns.filter(
    (column) => column.rendered <= 0 || !/width:\s*\d+(\.\d+)?px/.test(column.width),
  );
  if (widthIssues.length === 0) {
    pass(`${label}: every column declares an explicit positive pixel width`);
  } else {
    fail(`${label}: columns without explicit widths: ${JSON.stringify(widthIssues)}`);
  }
  if (
    state.scroll_width > state.client_width &&
    state.scroll_height > state.client_height
  ) {
    pass(
      `${label}: table scrolls in both axes (scrollWidth ${state.scroll_width} > ` +
        `clientWidth ${state.client_width}; scrollHeight ${state.scroll_height} > ` +
        `clientHeight ${state.client_height})`,
    );
  } else {
    fail(
      `${label}: table does not scroll in both axes (${state.scroll_width}x` +
        `${state.scroll_height} content, ${state.client_width}x${state.client_height} viewport)`,
    );
  }
  if (state.row_count > 0) {
    pass(`${label}: ${state.row_count} rendered row(s) carry the data-row test id`);
  } else {
    fail(`${label}: no rendered rows were found`);
  }
  if (state.checkbox_count === 0) {
    pass(`${label}: read-only table exposes no row selection checkbox`);
  } else {
    fail(`${label}: read-only table exposes ${state.checkbox_count} checkbox(es)`);
  }
  if (state.fixed_left_delta <= RECT_TOLERANCE && state.unfixed_left_delta > RECT_TOLERANCE) {
    pass(
      `${label}: fixed column stays at the left edge after scrolling ` +
        `${state.max_scroll_left}px (delta ${state.fixed_left_delta.toFixed(2)}px)`,
    );
  } else {
    fail(
      `${label}: fixed column did not stay pinned (fixed delta ` +
        `${state.fixed_left_delta.toFixed(2)}px, unfixed delta ` +
        `${state.unfixed_left_delta.toFixed(2)}px)`,
    );
  }
}

async function twoAnimationFrames(page) {
  await page.evaluate(
    () =>
      new Promise((resolve) => {
        requestAnimationFrame(() => requestAnimationFrame(() => resolve(undefined)));
      }),
  );
}

async function tableScrollTargets(page) {
  return page.evaluate(() => {
    const body = document.querySelector('[data-testid="table-body-scroll"]');
    if (!(body instanceof HTMLElement)) {
      return null;
    }
    return {
      maxLeft: body.scrollWidth - body.clientWidth,
      maxTop: body.scrollHeight - body.clientHeight,
    };
  });
}

async function setTableScroll(page, left, top) {
  await page.evaluate(
    ({ nextLeft, nextTop }) => {
      const body = document.querySelector('[data-testid="table-body-scroll"]');
      if (!(body instanceof HTMLElement)) {
        throw new Error('table body scroll container is missing');
      }
      body.scrollLeft = nextLeft;
      body.scrollTop = nextTop;
    },
    { nextLeft: left, nextTop: top },
  );
  await page.waitForFunction(
    ({ nextLeft, nextTop }) => {
      const body = document.querySelector('[data-testid="table-body-scroll"]');
      const header = document.querySelector('[data-testid="table-header-scroll"]');
      if (!(body instanceof HTMLElement) || !(header instanceof HTMLElement)) {
        return false;
      }
      return (
        Math.abs(body.scrollLeft - nextLeft) <= 1 &&
        Math.abs(body.scrollTop - nextTop) <= 1 &&
        Math.abs(header.scrollLeft - body.scrollLeft) <= 1
      );
    },
    { timeout: 15_000 },
    { nextLeft: left, nextTop: top },
  );
  await twoAnimationFrames(page);
  await sleep(150);
}

async function waitForFirstMountedRowChange(page, previousRowId) {
  if (previousRowId === null) {
    return;
  }
  await page
    .waitForFunction(
      (previousId) => {
        const row = document.querySelector('[data-testid="dt-row"]');
        return row !== null && row.getAttribute('data-row-key') !== previousId;
      },
      { timeout: 15_000 },
      previousRowId,
    )
    .catch(() => null);
  await twoAnimationFrames(page);
  await sleep(100);
}

/**
 * Read the table probe's real geometry without depending on a component class
 * name: header cells and rows carry test ids, and each row's children are in
 * column order (selection cell first, then the 12 declared columns).
 */
async function readTableProbe(page) {
  return page.evaluate(
    ({ columns }) => {
      const rectOf = (element) => {
        const rect = element.getBoundingClientRect();
        return {
          left: rect.left,
          top: rect.top,
          right: rect.right,
          bottom: rect.bottom,
          width: rect.width,
          height: rect.height,
        };
      };
      const root = document.querySelector('[data-testid="table-probe"]');
      const body = document.querySelector('[data-testid="table-body-scroll"]');
      if (!(root instanceof HTMLElement) || !(body instanceof HTMLElement)) {
        return null;
      }
      const headerScroll = document.querySelector('[data-testid="table-header-scroll"]');
      const headers = columns.map((column) => {
        const element = document.querySelector(`[data-testid="dt-header-${column.key}"]`);
        return element === null ? null : { key: column.key, ...rectOf(element) };
      });
      const rows = [...document.querySelectorAll('[data-testid="dt-row"]')].map((row) => {
        const cells = [...row.children].map((cell) => ({
          ...rectOf(cell),
          text: (cell.textContent ?? '').trim(),
          style: cell.getAttribute('style'),
        }));
        const dataCells = cells.slice(1);
        return {
          id: row.getAttribute('data-row-key'),
          ...rectOf(row),
          cells,
          dataCells,
          tokens: dataCells.map((cell) => cell.text),
        };
      });
      const selectedKeys = document.querySelector('[data-testid="selected-keys"]');
      const selectedCount = document.querySelector('[data-testid="selected-count"]');
      return {
        styleCount: document.querySelectorAll('style').length,
        styleAttrCount: document.querySelectorAll('[style]').length,
        violations: Array.isArray(window.__cspViolations) ? window.__cspViolations : [],
        root: rectOf(root),
        body: {
          ...rectOf(body),
          scrollLeft: body.scrollLeft,
          scrollTop: body.scrollTop,
          scrollWidth: body.scrollWidth,
          scrollHeight: body.scrollHeight,
          clientWidth: body.clientWidth,
          clientHeight: body.clientHeight,
        },
        headerScrollLeft: headerScroll === null ? null : headerScroll.scrollLeft,
        headers,
        rows,
        selectedKeys: selectedKeys === null ? null : (selectedKeys.textContent ?? '').trim(),
        selectedCount: selectedCount === null ? null : (selectedCount.textContent ?? '').trim(),
      };
    },
    { columns: TABLE_PROBE.columns },
  );
}

function assertTableCheckpoint(label, state) {
  const headerWidthIssues = [];
  const cellWidthIssues = [];
  const alignmentIssues = [];
  for (const [columnIndex, column] of TABLE_PROBE.columns.entries()) {
    const header = state.headers[columnIndex];
    if (header === null || header === undefined) {
      headerWidthIssues.push({ column: column.key, missing: true });
      continue;
    }
    if (Math.abs(header.width - column.width) > TABLE_TOLERANCE) {
      headerWidthIssues.push({
        column: column.key,
        declared: column.width,
        header: header.width,
      });
    }
    for (const row of state.rows) {
      const cell = row.dataCells[columnIndex];
      if (cell === undefined) {
        cellWidthIssues.push({ row: row.id, column: column.key, missing: true });
        continue;
      }
      if (Math.abs(cell.width - column.width) > TABLE_TOLERANCE) {
        cellWidthIssues.push({
          row: row.id,
          column: column.key,
          declared: column.width,
          body: cell.width,
        });
      }
      if (
        Math.abs(cell.left - header.left) > TABLE_TOLERANCE ||
        Math.abs(cell.right - header.right) > TABLE_TOLERANCE
      ) {
        alignmentIssues.push({
          row: row.id,
          column: column.key,
          header: [header.left, header.right],
          body: [cell.left, cell.right],
        });
      }
    }
  }

  const fixedIndex = TABLE_PROBE.columns.findIndex(
    (column) => column.key === TABLE_PROBE.fixedRightColumnKey,
  );
  const fixedHeader = state.headers[fixedIndex];
  const fixedPinIssues = [];
  if (fixedHeader === null || fixedHeader === undefined) {
    fixedPinIssues.push({ missing: 'header' });
  } else if (Math.abs(fixedHeader.right - state.root.right) > TABLE_TOLERANCE) {
    fixedPinIssues.push({ target: 'header', right: fixedHeader.right, viewport: state.root.right });
  }
  for (const row of state.rows) {
    const cell = row.dataCells[fixedIndex];
    if (cell === undefined) {
      fixedPinIssues.push({ row: row.id, missing: true });
    } else if (Math.abs(cell.right - state.root.right) > TABLE_TOLERANCE) {
      fixedPinIssues.push({ row: row.id, right: cell.right, viewport: state.root.right });
    }
  }

  const tokenIssues = [];
  for (const row of state.rows) {
    const expected = TABLE_PROBE.columns.map((column) => tableTokenFor(row.id, column.key));
    if (row.tokens.length !== expected.length) {
      tokenIssues.push({ row: row.id, count: row.tokens.length, tokens: row.tokens });
      continue;
    }
    if (
      new Set(row.tokens).size !== expected.length ||
      !expected.every((token) => row.tokens.includes(token))
    ) {
      tokenIssues.push({ row: row.id, tokens: row.tokens, expected });
    }
  }
  const rowIds = state.rows.map((row) => row.id);
  if (new Set(rowIds).size !== rowIds.length) {
    tokenIssues.push({ duplicateRows: rowIds });
  }

  const firstRow = state.rows[0]?.id ?? null;
  const lastRow = state.rows.at(-1)?.id ?? null;
  const report = {
    label,
    scroll_left: state.body.scrollLeft,
    scroll_top: state.body.scrollTop,
    header_scroll_left: state.headerScrollLeft,
    viewport_width: TABLE_PROBE.viewportWidth,
    root: state.root,
    body: state.body,
    mounted_rows: state.rows.length,
    first_row: firstRow,
    last_row: lastRow,
    rows: state.rows.map((row) => ({
      id: row.id,
      rect: {
        left: row.left,
        top: row.top,
        right: row.right,
        bottom: row.bottom,
        width: row.width,
        height: row.height,
      },
      tokens: row.tokens,
      cells: row.dataCells.map((cell) => ({
        left: cell.left,
        top: cell.top,
        right: cell.right,
        bottom: cell.bottom,
        width: cell.width,
        height: cell.height,
        text: cell.text,
      })),
    })),
    headers: state.headers,
    c12: {
      header: fixedHeader ?? null,
      bodies: state.rows.map((row) => row.dataCells[fixedIndex] ?? null),
    },
    style_count: state.styleCount,
    style_attr_count: state.styleAttrCount,
    violations: state.violations,
  };

  if (headerWidthIssues.length === 0 && cellWidthIssues.length === 0) {
    pass(
      `${label}: all ${TABLE_PROBE.columns.length} declared widths match header and body ` +
        `within ${TABLE_TOLERANCE}px`,
    );
  } else {
    fail(
      `${label}: declared-width mismatch: header=${JSON.stringify(headerWidthIssues)} ` +
        `body=${JSON.stringify(cellWidthIssues)}`,
    );
  }
  if (alignmentIssues.length === 0) {
    pass(
      `${label}: ${TABLE_PROBE.columns.length}/${TABLE_PROBE.columns.length} header/body ` +
        `boundary pairs align within ${TABLE_TOLERANCE}px across ${state.rows.length} row(s)`,
    );
  } else {
    fail(`${label}: header/body misalignment: ${JSON.stringify(alignmentIssues)}`);
  }
  if (fixedPinIssues.length === 0) {
    pass(
      `${label}: ${TABLE_PROBE.fixedRightColumnKey.toUpperCase()} stays at the table viewport ` +
        `right edge (viewport right ${state.root.right.toFixed(2)}px, tolerance ${TABLE_TOLERANCE}px)`,
    );
  } else {
    fail(
      `${label}: ${TABLE_PROBE.fixedRightColumnKey.toUpperCase()} left the viewport right edge: ` +
        JSON.stringify(fixedPinIssues),
    );
  }
  if (state.rows.length > 0 && state.rows.length < TABLE_PROBE.pageSize) {
    pass(
      `${label}: mounted rows ${state.rows.length} < page size ${TABLE_PROBE.pageSize}`,
    );
  } else {
    fail(
      `${label}: mounted rows ${state.rows.length} are not fewer than the page size ` +
        `${TABLE_PROBE.pageSize}`,
    );
  }
  if (tokenIssues.length === 0) {
    pass(
      `${label}: ${state.rows.length} mounted row(s) carry 12 unique ` +
        `${TABLE_PROBE.rowIdPrefix}xxxx-C01..C12 tokens bound to their own row id`,
    );
  } else {
    fail(`${label}: row token defects: ${JSON.stringify(tokenIssues)}`);
  }
  return report;
}

async function readSelectionState(page) {
  return page.evaluate(() => {
    const checkedRows = [...document.querySelectorAll('[data-testid="dt-row"]')]
      .filter((row) => row.querySelector('input[type="checkbox"]')?.checked)
      .map((row) => row.getAttribute('data-row-key'));
    const keysText =
      document.querySelector('[data-testid="selected-keys"]')?.textContent ?? '[]';
    const countText =
      document.querySelector('[data-testid="selected-count"]')?.textContent ?? '';
    let keys;
    try {
      keys = JSON.parse(keysText);
    } catch {
      keys = null;
    }
    return { keys, keysText, count: Number(countText), checkedRows };
  });
}

async function clickRowCheckbox(page, rowId) {
  const clicked = await page.evaluate((targetRowId) => {
    const row = document.querySelector(
      `[data-testid="dt-row"][data-row-key="${targetRowId}"]`,
    );
    const checkbox = row?.querySelector('input[type="checkbox"]');
    if (!(checkbox instanceof HTMLInputElement)) {
      return false;
    }
    checkbox.click();
    return true;
  }, rowId);
  if (!clicked) {
    fail(`table row ${rowId} has no checkbox to select`);
    return false;
  }
  return true;
}

async function waitForSelection(page, expectedKeys) {
  await page
    .waitForFunction(
      (expected) =>
        document.querySelector('[data-testid="selected-keys"]')?.textContent === expected,
      { timeout: 15_000 },
      JSON.stringify(expectedKeys),
    )
    .catch(() => null);
  await twoAnimationFrames(page);
  await sleep(120);
}

function sameKeys(left, right) {
  return (
    Array.isArray(left) &&
    left.length === right.length &&
    left.every((key, index) => key === right[index])
  );
}

async function readFormListState(page) {
  return page.evaluate(() => {
    const rectOf = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        width: rect.width,
        height: rect.height,
        visible:
          rect.width > 0 &&
          rect.height > 0 &&
          computed.display !== 'none' &&
          computed.visibility !== 'hidden' &&
          computed.opacity !== '0',
      };
    };
    const inputs = [...document.querySelectorAll('.csp-probe__form input')];
    const valuesText =
      document.querySelector('[data-testid="form-list-values"]')?.textContent ?? '';
    let values;
    try {
      values = JSON.parse(valuesText);
    } catch {
      values = null;
    }
    const alerts = [...document.querySelectorAll('[role="alert"]')]
      .map((element) => ({
        text: (element.textContent ?? '').trim(),
        ...rectOf(element),
      }))
      .filter((alert) => alert.text === 'Row name is required');
    return {
      inputValues: inputs.map((input) => input.value),
      values,
      valuesText,
      alerts,
    };
  });
}

async function readSubmitHarnessState(page) {
  return page.evaluate(() => {
    const rectOf = (element) => {
      const rect = element.getBoundingClientRect();
      const computed = getComputedStyle(element);
      return {
        width: rect.width,
        height: rect.height,
        visible:
          rect.width > 0 &&
          rect.height > 0 &&
          computed.display !== 'none' &&
          computed.visibility !== 'hidden' &&
          computed.opacity !== '0',
      };
    };
    const input = document.querySelector('[data-testid="submit-name"]');
    const error = document.querySelector('[data-testid="submit-name-error"]');
    const describedBy = input?.getAttribute('aria-describedby') ?? null;
    const referenced = describedBy === null ? null : document.getElementById(describedBy);
    const callbackCount = Number(
      document.querySelector('[data-testid="submit-callback-count"]')?.textContent ?? 'NaN',
    );
    const callbackValue =
      document.querySelector('[data-testid="submit-callback-value"]')?.textContent ?? '';
    const alerts = [...document.querySelectorAll('[role="alert"]')].filter(
      (element) => (element.textContent ?? '').trim() === 'Name is required',
    );
    return {
      inputValue: input instanceof HTMLInputElement ? input.value : null,
      callbackCount,
      callbackValue,
      error:
        error instanceof HTMLElement
          ? {
              text: (error.textContent ?? '').trim(),
              role: error.getAttribute('role'),
              ...rectOf(error),
            }
          : null,
      describedBy,
      referenceMatches: referenced === error,
      alertCount: alerts.length,
      visibleAlertCount: alerts.filter((element) => {
        const box = rectOf(element);
        return box.visible;
      }).length,
    };
  });
}

async function captureElement(page, selector, name) {
  const element = await page.$(selector);
  if (element === null) {
    return null;
  }
  const target = path.join(EVIDENCE_DIR, name);
  await mkdir(path.dirname(target), { recursive: true });
  await element.screenshot({ path: target });
  const data = await readFile(target);
  return {
    path: path.relative(UI_ROOT, target),
    bytes: data.length,
    sha256: createHash('sha256').update(data).digest('hex'),
  };
}

async function writeEvidenceFile(relativeName, content) {
  const target = path.join(EVIDENCE_DIR, relativeName);
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, content);
  return {
    path: path.relative(UI_ROOT, target),
    bytes: Buffer.byteLength(content),
    sha256: createHash('sha256').update(content).digest('hex'),
  };
}

async function collectHarnessSources() {
  const sources = [
    'src/csp-probe/main.tsx',
    'src/components/DataTable.tsx',
    'src/csp-probe/probe.css',
    'overlay-contract.json',
    'scripts/test-csp.mjs',
  ];
  const collected = [];
  for (const source of sources) {
    const content = await readFile(path.join(UI_ROOT, source));
    const target = path.join(EVIDENCE_DIR, 'source', source);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content);
    collected.push({
      source,
      evidence_path: path.relative(UI_ROOT, target),
      bytes: content.length,
      sha256: createHash('sha256').update(content).digest('hex'),
    });
  }
  return collected;
}


async function waitForNoVisible(page, selector) {
  await page.waitForFunction(
    (target) =>
      ![...document.querySelectorAll(target)].some((element) => {
        const rect = element.getBoundingClientRect();
        const computed = getComputedStyle(element);
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          computed.display !== 'none' &&
          computed.visibility !== 'hidden' &&
          Number(computed.opacity) > 0
        );
      }),
    { timeout: 15_000 },
    selector,
  );
}

async function exerciseShellMenus(page, interactionViolations) {
  const shell = await page.evaluate(() => {
    const sider = document.querySelector('.app-shell__sider');
    const header = document.querySelector('.app-shell__header');
    const groups = [...document.querySelectorAll('.arco-menu-group-title span')].map((node) =>
      (node.textContent ?? '').trim(),
    );
    const links = [...document.querySelectorAll('.app-shell__sider a')].map((node) => ({
      text: (node.textContent ?? '').trim(),
      href: node.getAttribute('href'),
    }));
    return {
      siderWidth: sider instanceof HTMLElement ? sider.getBoundingClientRect().width : null,
      headerHeight: header instanceof HTMLElement ? header.getBoundingClientRect().height : null,
      groups,
      links,
      text: document.querySelector('.app-shell__sider')?.textContent ?? '',
    };
  });
  if (shell.siderWidth === 216) {
    pass('shell sider width is 216px');
  } else {
    fail(`shell sider width is ${shell.siderWidth}, expected 216px`);
  }
  if (shell.headerHeight === 56) {
    pass('shell topbar height is 56px');
  } else {
    fail(`shell topbar height is ${shell.headerHeight}, expected 56px`);
  }
  const expectedGroups = ['运行', '采集', '录制与引擎', '诊断', '系统'];
  if (JSON.stringify(shell.groups) === JSON.stringify(expectedGroups)) {
    pass('shell menu shows the four text groups without icons');
  } else {
    fail(`shell menu groups are ${JSON.stringify(shell.groups)}`);
  }
  const expectedLinks = [
    ['总览', '/ui/'],
    ['采集', '/ui/capture'],
    ['过滤器', '/ui/filters'],
    ['临时录制', '/ui/recordings'],
    ['引擎与 Feed', '/ui/feeds'],
    ['指标诊断', '/ui/metrics'],
    ['诊断日志', '/ui/logs'],
    ['系统设置', '/ui/settings'],
  ];
  const actualLinks = shell.links.map((link) => [
    link.text,
    link.text === '总览' && link.href === '/ui' ? '/ui/' : link.href,
  ]);
  if (JSON.stringify(actualLinks) === JSON.stringify(expectedLinks)) {
    pass('shell menu links match the grouped routes');
  } else {
    fail(`shell menu links are ${JSON.stringify(actualLinks)}`);
  }
  if (shell.text.includes('诊断日志')) {
    pass('shell menu includes the P-7 诊断日志 entry');
  } else {
    fail('shell menu is missing the P-7 诊断日志 entry');
  }
  const state = await assertNoRuntimeStyles(page, 'shell grouped menu');
  interactionViolations.push(...state.violations);
}

async function exerciseFeedsAction(page, interactionViolations) {
  await page.waitForSelector('[data-testid="restart-feed-feed-01"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.click('[data-testid="restart-feed-feed-01"]');
  await page.waitForSelector('[role="tooltip"]', { visible: true, timeout: 15_000 });
  await page.waitForFunction(
    () =>
      [...document.querySelectorAll('[role="tooltip"]')].some(
        (element) =>
          (element.textContent ?? '').includes('重启 feed-01？') &&
          element.getBoundingClientRect().width > 0,
      ),
    { timeout: 15_000 },
  );
  let state = await assertNoRuntimeStyles(page, 'Feeds restart Popconfirm open');
  interactionViolations.push(...state.violations);
  const clicked = await page.evaluate(() => {
    const tooltip = [...document.querySelectorAll('[role="tooltip"]')].find(
      (element) =>
        (element.textContent ?? '').includes('重启 feed-01？') &&
        element.getBoundingClientRect().width > 0,
    );
    if (!tooltip) {
      return false;
    }
    const button = [...tooltip.querySelectorAll('button')].find((node) =>
      /^\s*重\s*启\s*$/.test(node.textContent ?? ''),
    );
    if (!button) {
      return false;
    }
    button.click();
    return true;
  });
  if (!clicked) {
    fail('Feeds restart Popconfirm confirm button was not found');
  }
  await waitForNotice(page, '已受理重启 feed-01');
  state = await assertNoRuntimeStyles(page, 'Feeds restart Message open');
  interactionViolations.push(...state.violations);
  await page.waitForFunction(
    () =>
      ![...document.querySelectorAll('[role="alert"]')].some((element) =>
        (element.textContent ?? '').includes('已受理重启 feed-01'),
      ),
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Feeds restart Message closed');
  interactionViolations.push(...state.violations);
  await waitForNoVisible(page, '[role="tooltip"]');
}

async function exerciseFilterEditor(page, interactionViolations) {
  await page.waitForSelector('[data-testid="edit-filter-filter-01"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.click('[data-testid="edit-filter-filter-01"]');
  await page.waitForSelector('[data-testid="filter-spec-editor"]', {
    visible: true,
    timeout: 15_000,
  });
  // Wait for the Drawer slide-in transform to settle so interactions are not
  // measured while the panel is still moving (which makes clicks flaky).
  await page.waitForFunction(
    () => {
      const drawer = document.querySelector('.arco-drawer');
      if (!(drawer instanceof HTMLElement)) {
        return false;
      }
      const rect = drawer.getBoundingClientRect();
      return (
        Math.abs(rect.width - 720) <= 1 &&
        Math.abs(rect.right - window.innerWidth) <= 1
      );
    },
    { timeout: 15_000 },
  );
  const clickInDrawer = async (selector) => {
    const handle = await page.waitForSelector(selector, {
      visible: true,
      timeout: 15_000,
    });
    await handle.evaluate((element) => {
      if (element instanceof HTMLElement) {
        element.scrollIntoView({ block: 'center', inline: 'center' });
      }
    });
    await handle.click();
  };
  const drawerWidth = await page.evaluate(() => {
    const drawer = document.querySelector('.arco-drawer');
    return drawer instanceof HTMLElement ? drawer.getBoundingClientRect().width : null;
  });
  if (typeof drawerWidth === 'number' && Math.abs(drawerWidth - 720) <= 1) {
    pass('Filter Drawer width is 720px');
  } else {
    fail(`Filter Drawer width is ${drawerWidth}, expected 720px`);
  }
  let state = await assertNoRuntimeStyles(page, 'Filter Drawer open');
  interactionViolations.push(...state.violations);

  await clickInDrawer('[data-testid="filter-add-rule"]');
  await page.waitForSelector('[data-testid="filter-rule-delete-1"]', {
    visible: true,
    timeout: 15_000,
  });
  await clickInDrawer('[data-testid="filter-rule-delete-1"]');
  await page.waitForSelector('[data-testid="filter-rule-delete-1"]', {
    hidden: true,
    timeout: 15_000,
  });
  state = await assertNoRuntimeStyles(page, 'Filter Form.List add/remove');
  interactionViolations.push(...state.violations);

  await clickInDrawer('[data-testid="filter-rule-protocols-0"]');
  await page.waitForSelector('[role="listbox"]', { visible: true, timeout: 15_000 });
  state = await assertNoRuntimeStyles(page, 'Filter protocols Select open');
  interactionViolations.push(...state.violations);
  await page.mouse.click(5, 5);
  await waitForNoVisible(page, '[role="listbox"]');

  const switchBefore = await page.$eval(
    '[data-testid="filter-rule-any-endpoint-0"]',
    (element) => element.getAttribute('aria-checked'),
  );
  await clickInDrawer('[data-testid="filter-rule-any-endpoint-0"]');
  await page.waitForFunction(
    (before) => {
      const element = document.querySelector('[data-testid="filter-rule-any-endpoint-0"]');
      return element !== null && element.getAttribute('aria-checked') !== before;
    },
    { timeout: 15_000 },
    switchBefore,
  );
  state = await assertNoRuntimeStyles(page, 'Filter any_endpoint Switch toggled');
  interactionViolations.push(...state.violations);

  await clickInDrawer('[data-testid="filter-save"]');
  await page.waitForSelector('[data-testid="filter-write-error"]', {
    visible: true,
    timeout: 15_000,
  });
  state = await assertNoRuntimeStyles(page, 'Filter 422 Alert open');
  interactionViolations.push(...state.violations);

  await clickInDrawer('[data-testid="filter-save"]');
  await page.waitForFunction(
    () => {
      const banner = document.querySelector('[data-testid="filter-write-error"]');
      if (!(banner instanceof HTMLElement) || !(banner.textContent ?? '').includes('csp-filter-details')) {
        return false;
      }
      const wrapper = document.querySelector(
        '[data-testid="filter-rule-field-src-cidrs-0"]',
      );
      if (!(wrapper instanceof HTMLElement)) {
        return false;
      }
      const active = document.activeElement;
      return (
        wrapper.getAttribute('data-validation-error') === 'true' &&
        wrapper.classList.contains('filter-rule-field--invalid') &&
        active !== null &&
        wrapper.contains(active)
      );
    },
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Filter 422 details field focused');
  interactionViolations.push(...state.violations);
  pass('Filter 422 details focuses, marks and shows the located rule field');

  await clickInDrawer('[data-testid="filter-save"]');
  await waitForNotice(page, '已应用');
  state = await assertNoRuntimeStyles(page, 'Filter save Message open');
  interactionViolations.push(...state.violations);
  await page.waitForFunction(
    () => document.querySelector('[data-testid="filter-spec-editor"]') === null,
    { timeout: 15_000 },
  );
  await page.waitForFunction(
    () =>
      ![...document.querySelectorAll('[role="alert"]')].some((element) =>
        (element.textContent ?? '').includes('已应用'),
      ),
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Filter save Message and Drawer closed');
  interactionViolations.push(...state.violations);
}


async function chooseSelectOption(page, testId, optionText) {
  const trigger = await page.waitForSelector(`[data-testid="${testId}"]`, {
    visible: true,
    timeout: 15_000,
  });
  await trigger.scrollIntoView();
  await trigger.click();
  await page.waitForSelector('[role="listbox"]', { visible: true, timeout: 15_000 });
  const optionHandle = await page.waitForFunction(
    (text) => {
      const option = [...document.querySelectorAll('[role="option"]')].find(
        (node) => (node.textContent ?? '').trim() === text,
      );
      return option instanceof HTMLElement ? option : null;
    },
    { timeout: 15_000 },
    optionText,
  );
  const optionElement = optionHandle.asElement();
  if (optionElement === null) {
    fail(`Select option ${optionText} for ${testId} was not found`);
    return;
  }
  await optionElement.evaluate((element) => {
    if (element instanceof HTMLElement) {
      element.click();
    }
  });
  await waitForNoVisible(page, '[role="listbox"]');
}

async function exerciseLogsToolbar(page, interactionViolations) {
  await page.waitForSelector('[data-testid="logs-toolbar"]', {
    visible: true,
    timeout: 15_000,
  });
  const severityTrigger = await page.waitForSelector('[data-testid="logs-severity"]', {
    visible: true,
    timeout: 15_000,
  });
  await severityTrigger.click();
  await page.waitForSelector('[role="listbox"]', { visible: true, timeout: 15_000 });
  let state = await assertNoRuntimeStyles(page, 'Logs severity Select open');
  interactionViolations.push(...state.violations);
  await page.mouse.click(5, 5);
  await waitForNoVisible(page, '[role="listbox"]');

  const component = await page.waitForSelector('[data-testid="logs-component"]', {
    visible: true,
    timeout: 15_000,
  });
  await component.click();
  await page.keyboard.type('gateway');
  await page.waitForFunction(
    () =>
      document.querySelectorAll('.arco-table-virtualized [data-testid="dt-row"]').length > 0,
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Logs component filter');
  interactionViolations.push(...state.violations);

  // The real input caps typing at 64 characters, so the test server rejects a
  // 64-character sentinel component to exercise the terminal 400
  // invalid_component validation path under CSP.
  await component.click();
  await page.keyboard.down('Control');
  await page.keyboard.press('KeyA');
  await page.keyboard.up('Control');
  await page.keyboard.press('Backspace');
  await page.keyboard.type(INVALID_COMPONENT_SENTINEL);
  await page.waitForSelector('[data-testid="logs-validation-error"]', {
    visible: true,
    timeout: 15_000,
  });
  const validation = await page.evaluate(() => {
    const banner = document.querySelector('[data-testid="logs-validation-error"]');
    return {
      text: banner instanceof HTMLElement ? banner.textContent ?? '' : '',
      rows: document.querySelectorAll('.arco-table-virtualized [data-testid="dt-row"]').length,
      empty: document.querySelector('[data-testid="data-table-empty"]')?.textContent ?? '',
      queryError: document.querySelector('.query-error') !== null,
      staleText: document.body.textContent?.includes('数据过期') ?? false,
    };
  });
  if (
    !validation.text.includes('invalid_component') ||
    !validation.text.includes('csp-invalid-component') ||
    validation.rows !== 0 ||
    validation.empty !== '—' ||
    validation.queryError ||
    validation.staleText
  ) {
    fail(`Logs invalid_component validation state drifted: ${JSON.stringify(validation)}`);
  } else {
    pass('Logs 400 invalid_component shows validation banner without fake rows or stale/query error');
  }
  await new Promise((resolve) => setTimeout(resolve, 350));
  if (invalidComponentAttempts !== 1) {
    fail(`Logs invalid_component retried automatically (${invalidComponentAttempts} requests)`);
  } else {
    pass('Logs invalid_component did not retry automatically');
  }
  state = await assertNoRuntimeStyles(page, 'Logs invalid_component validation');
  interactionViolations.push(...state.violations);
}

async function exerciseRecordingFlows(page, interactionViolations) {
  const clickInDrawer = async (selector) => {
    const handle = await page.waitForSelector(selector, {
      visible: true,
      timeout: 15_000,
    });
    await handle.evaluate((element) => {
      if (element instanceof HTMLElement) {
        element.scrollIntoView({ block: 'center', inline: 'center' });
      }
    });
    await handle.click();
  };
  const typeInto = async (testId, text) => {
    const handle = await page.waitForSelector(`[data-testid="${testId}"]`, {
      visible: true,
      timeout: 15_000,
    });
    await handle.evaluate((element) => {
      if (element instanceof HTMLElement) {
        element.scrollIntoView({ block: 'center', inline: 'center' });
      }
    });
    await handle.click();
    await page.keyboard.type(text);
  };

  await page.waitForSelector('[data-testid="recording-start-open"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.click('[data-testid="recording-start-open"]');
  await page.waitForSelector('[data-testid="recording-start-content"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.waitForFunction(
    () => {
      const drawer = document.querySelector('.arco-drawer');
      if (!(drawer instanceof HTMLElement)) {
        return false;
      }
      const rect = drawer.getBoundingClientRect();
      return (
        Math.abs(rect.width - 720) <= 1 &&
        Math.abs(rect.right - window.innerWidth) <= 1
      );
    },
    { timeout: 15_000 },
  );
  const drawerWidth = await page.evaluate(() => {
    const drawer = document.querySelector('.arco-drawer');
    return drawer instanceof HTMLElement ? drawer.getBoundingClientRect().width : null;
  });
  if (typeof drawerWidth === 'number' && Math.abs(drawerWidth - 720) <= 1) {
    pass('Recording Start Drawer width is 720px');
  } else {
    fail(`Recording Start Drawer width is ${drawerWidth}, expected 720px`);
  }
  let state = await assertNoRuntimeStyles(page, 'Recording start Drawer open');
  interactionViolations.push(...state.violations);

  await chooseSelectOption(page, 'recording-load-filter-select', 'filter-01');
  await page.waitForFunction(
    () => {
      const root = document.querySelector(
        '[data-testid="recording-filter-interface-input"]',
      );
      const input =
        root instanceof HTMLInputElement ? root : root?.querySelector('input') ?? null;
      return input instanceof HTMLInputElement && input.value === 'eth0';
    },
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Recording start existing filter loaded');
  interactionViolations.push(...state.violations);

  await typeInto('recording-trigger', 'csp-trigger');
  await chooseSelectOption(page, 'recording-end-mode', 'ends_at');
  await page.waitForSelector('[data-testid="recording-ends-at"]', {
    visible: true,
    timeout: 15_000,
  });
  await clickInDrawer('[data-testid="recording-ends-at"] input');
  await page.waitForFunction(
    () => {
      const container = document.querySelector('.arco-picker-container');
      if (!(container instanceof HTMLElement)) {
        return false;
      }
      const rect = container.getBoundingClientRect();
      const computed = getComputedStyle(container);
      return (
        rect.width > 0 &&
        rect.height > 0 &&
        computed.display !== 'none' &&
        computed.visibility !== 'hidden' &&
        Number(computed.opacity) > 0
      );
    },
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Recording start DatePicker open');
  interactionViolations.push(...state.violations);
  const dateCell = await page.waitForSelector(
    '.arco-picker-container .arco-picker-cell-in-view .arco-picker-date',
    { visible: true, timeout: 15_000 },
  );
  await dateCell.evaluate((element) => {
    if (element instanceof HTMLElement) {
      element.click();
    }
  });
  const confirmEnabled = await page
    .waitForFunction(
      () => {
        const button = document.querySelector(
          '.arco-picker-container .arco-picker-btn-confirm',
        );
        return button instanceof HTMLButtonElement && !button.disabled;
      },
      { timeout: 5_000 },
    )
    .then(() => true)
    .catch(() => false);
  if (!confirmEnabled) {
    const shortcut = await page.$('.arco-picker-container .arco-picker-shortcuts button');
    if (shortcut !== null) {
      await shortcut.evaluate((element) => {
        if (element instanceof HTMLElement) {
          element.click();
        }
      });
    }
  }
  await page.waitForFunction(
    () => {
      const button = document.querySelector(
        '.arco-picker-container .arco-picker-btn-confirm',
      );
      return button instanceof HTMLButtonElement && !button.disabled;
    },
    { timeout: 15_000 },
  );
  const confirmButton = await page.$('.arco-picker-container .arco-picker-btn-confirm');
  if (confirmButton === null) {
    fail('Recording DatePicker confirm button was not found');
  } else {
    await confirmButton.evaluate((element) => {
      if (element instanceof HTMLElement) {
        element.click();
      }
    });
  }
  await waitForNoVisible(page, '.arco-picker-container');
  state = await assertNoRuntimeStyles(page, 'Recording start DatePicker confirmed');
  interactionViolations.push(...state.violations);

  await typeInto('recording-ttl-seconds', '60');
  await clickInDrawer('[data-testid="recording-start-submit"]');
  await page.waitForSelector('[data-testid="recording-write-error"]', {
    visible: true,
    timeout: 15_000,
  });
  state = await assertNoRuntimeStyles(page, 'Recording start 422 Alert open');
  interactionViolations.push(...state.violations);
  await clickInDrawer('[data-testid="recording-start-submit"]');
  await waitForNotice(page, '已受理');
  state = await assertNoRuntimeStyles(page, 'Recording start Message open');
  interactionViolations.push(...state.violations);
  await page.waitForFunction(
    () => document.querySelector('[data-testid="recording-start-content"]') === null,
    { timeout: 15_000 },
  );
  await page.waitForFunction(
    () =>
      ![...document.querySelectorAll('[role="alert"]')].some((element) =>
        (element.textContent ?? '').includes('已受理'),
      ),
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Recording start Message and Drawer closed');
  interactionViolations.push(...state.violations);

  await page.waitForSelector('[data-testid="recording-detail-rec-05"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.click('[data-testid="recording-detail-rec-05"]');
  await page.waitForFunction(
    () => {
      const element = document.querySelector('[data-testid="recording-detail-id"]');
      return element !== null && (element.textContent ?? '').includes('rec-05');
    },
    { timeout: 15_000 },
  );
  await page.waitForSelector('[data-testid="recording-steps"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.waitForSelector('[data-testid="recording-upload-progress"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.waitForSelector(
    '[data-testid="recording-detail-content"] .arco-table-virtualized [data-testid="dt-row"]',
    { visible: true, timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Recording detail Drawer open');
  interactionViolations.push(...state.violations);
  await new Promise((resolve) => setTimeout(resolve, 400));
  await page.click('[data-testid="recording-detail-close"]');
  await page.waitForFunction(
    () => document.querySelector('[data-testid="recording-detail-content"]') === null,
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Recording detail Drawer closed');
  interactionViolations.push(...state.violations);

  // Open a non-terminal recording and stop it through the real UI.
  await page.waitForSelector('[data-testid="recording-detail-rec-01"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.click('[data-testid="recording-detail-rec-01"]');
  await page.waitForFunction(
    () => {
      const element = document.querySelector('[data-testid="recording-detail-id"]');
      return element !== null && (element.textContent ?? '').includes('rec-01');
    },
    { timeout: 15_000 },
  );
  await page.waitForSelector('[data-testid="recording-stop-submit"]', {
    visible: true,
    timeout: 15_000,
  });
  await page.waitForFunction(
    () => {
      const drawer = document.querySelector('.arco-drawer');
      if (!(drawer instanceof HTMLElement)) {
        return false;
      }
      const rect = drawer.getBoundingClientRect();
      return (
        Math.abs(rect.width - 720) <= 1 &&
        Math.abs(rect.right - window.innerWidth) <= 1
      );
    },
    { timeout: 15_000 },
  );
  const stopText = await page.$eval(
    '[data-testid="recording-stop-submit"]',
    (element) => (element.textContent ?? '').trim(),
  );
  if (stopText !== '停止录制') {
    fail(`Recording stop button label is ${stopText}, expected 停止录制`);
  } else {
    pass('Recording detail shows 停止录制 for a non-terminal recording');
  }
  await clickInDrawer('[data-testid="recording-stop-submit"]');
  await waitForNotice(page, '已停止录制');
  await page.waitForFunction(
    () => {
      const stateBadge = document.querySelector(
        '[data-testid="recording-detail-state"] .state-badge',
      );
      return (
        stateBadge instanceof HTMLElement &&
        stateBadge.getAttribute('data-state') === 'COMPLETED' &&
        document.querySelector('[data-testid="recording-stop-submit"]') === null
      );
    },
    { timeout: 15_000 },
  );
  if (
    stopRequests !== 1 ||
    lastStopHeaders === null ||
    typeof lastStopHeaders['idempotency-key'] !== 'string' ||
    lastStopHeaders['idempotency-key'].length === 0 ||
    typeof lastStopHeaders['x-csrf-token'] !== 'string' ||
    lastStopHeaders['x-csrf-token'].length === 0 ||
    lastStopHeaders['if-match'] !== undefined
  ) {
    fail(
      `Recording stop request headers drifted: requests=${stopRequests}, ` +
        `headers=${JSON.stringify(lastStopHeaders)}`,
    );
  } else {
    pass('Recording stop uses POST /stop with Idempotency-Key and CSRF, without If-Match');
  }
  state = await assertNoRuntimeStyles(page, 'Recording stop completed');
  interactionViolations.push(...state.violations);
  await page.waitForFunction(
    () =>
      ![...document.querySelectorAll('[role="alert"]')].some((element) =>
        (element.textContent ?? '').includes('已停止录制'),
      ),
    { timeout: 15_000 },
  );
  await clickInDrawer('[data-testid="recording-detail-close"]');
  await page.waitForFunction(
    () => document.querySelector('[data-testid="recording-detail-content"]') === null,
    { timeout: 15_000 },
  );
  state = await assertNoRuntimeStyles(page, 'Stopped recording detail Drawer closed');
  interactionViolations.push(...state.violations);
}


async function main() {
  const distInfo = await stat(path.join(DIST_DIR, 'index.html')).catch(() => null);
  if (distInfo === null) {
    console.error('test:csp: dist/index.html is missing; run `npm run build` first');
    process.exit(1);
  }

  const { server, origin } = await startServer(DIST_DIR);
  let browser;
  try {
    browser = await puppeteer.launch({
      executablePath: CHROME_BIN,
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
    });
    const page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });

    const consoleCspErrors = [];
    await installCspRecorder(page, consoleCspErrors, 'app');

    // 1. Load the site root; an anonymous session must land on the login page.
    await page.goto(`${origin}/`, { waitUntil: 'networkidle0' });
    await page.waitForSelector('.login-page', { timeout: 15_000 });
    const rootUrl = page.url();
    if (new URL(rootUrl).pathname !== '/ui/login') {
      fail(`/ did not redirect to /ui/login (got ${rootUrl})`);
    } else {
      pass('/ redirects anonymous visitors to /ui/login');
    }

    const loginState = await readCspState(page);
    recordPageState('login page', loginState);
    if (loginState.styleElements.length !== 0) {
      fail(
        `login page contains ${loginState.styleElements.length} <style> element(s): ` +
          JSON.stringify(loginState.styleElements),
      );
    } else {
      pass('login page has zero <style> elements');
    }
    if (loginState.styleSheetCount === 0 || loginState.stylesheetLinks.length === 0) {
      fail('no static stylesheet <link> was loaded on the login page');
    } else {
      pass(
        `login page loaded ${loginState.stylesheetLinks.length} static stylesheet ` +
          `file(s) and ${loginState.styleSheetCount} CSSStyleSheet(s)`,
      );
    }
    const cssHref = loginState.stylesheetLinks.find((href) => href?.endsWith('.css'));
    if (cssHref === undefined) {
      fail('login page has no static CSS <link> to verify');
    } else {
      const cssResponse = await fetch(`${origin}${cssHref}`);
      const cssBody = await cssResponse.arrayBuffer();
      const contentType = cssResponse.headers.get('content-type') ?? '';
      if (!cssResponse.ok) {
        fail(`static CSS asset ${cssHref} returned HTTP ${cssResponse.status}`);
      } else if (!contentType.includes('text/css')) {
        fail(`static CSS asset ${cssHref} has content-type ${contentType}`);
      } else if (cssBody.byteLength > SIZE_LIMIT_BYTES) {
        fail(
          `static CSS asset ${cssHref} is ${cssBody.byteLength} bytes ` +
            `(> ${SIZE_LIMIT_BYTES})`,
        );
      } else {
        pass(
          `static CSS asset ${cssHref} is ${cssBody.byteLength} bytes, ` +
            `${contentType} (<= ${SIZE_LIMIT_BYTES})`,
        );
      }
      if (
        cssResponse.ok &&
        contentType.includes('text/css') &&
        cssBody.byteLength <= SIZE_LIMIT_BYTES
      ) {
        const cssText = new TextDecoder().decode(cssBody);
        // Locate the bundled stylesheet by our own class and Arco's design
        // tokens (custom properties), never by a component class selector.
        const requiredTokens = ['.login-page', '--primary-6', '--color-text-1'];
        const missing = requiredTokens.filter((token) => !cssText.includes(token));
        if (missing.length > 0) {
          fail(
            `static CSS asset is missing token(s): ${missing.join(', ')} ` +
              '(arco.css was not bundled or the token names drifted)',
          );
        } else {
          pass('static CSS asset carries the application rules and Arco design tokens');
        }
      }
    }
    if (loginState.buttonStyle === null) {
      fail('login page has no Arco button to measure');
    } else {
      const { backgroundColor, borderTopWidth, borderTopStyle, borderTopLeftRadius, color } =
        loginState.buttonStyle;
      if (
        backgroundColor === 'rgba(0, 0, 0, 0)' ||
        backgroundColor === 'transparent' ||
        backgroundColor === ''
      ) {
        fail(`primary button background is a browser default (${backgroundColor})`);
      } else if (borderTopWidth === '0px' || borderTopStyle === 'none') {
        fail(
          `primary button border is a browser default ` +
            `(${borderTopWidth} ${borderTopStyle})`,
        );
      } else if (borderTopLeftRadius === '0px' || borderTopLeftRadius === '') {
        fail(`primary button border-radius is a browser default (${borderTopLeftRadius})`);
      } else {
        pass(
          `primary button styles applied: background=${backgroundColor}, ` +
            `color=${color}, border=${borderTopWidth} ${borderTopStyle}, ` +
            `radius=${borderTopLeftRadius}`,
        );
      }
    }

    // 2. Log in through the real form, then exercise an authenticated page.
    await page.type('input[autocomplete="username"]', 'csp-test-user');
    await page.type('input[type="password"]', 'csp-test-password');
    await page.keyboard.press('Enter');
    await page.waitForSelector('.app-shell', { timeout: 15_000 });
    pass('login submits and the authenticated layout renders');

    const interactionViolations = [];
    await exerciseShellMenus(page, interactionViolations);

    await page.evaluate(() => {
      const link = document.querySelector('a[href="/ui/capture"]');
      if (!(link instanceof HTMLElement)) {
        throw new Error('capture nav link is missing');
      }
      link.click();
    });
    await page.waitForFunction(
      () => location.pathname === '/ui/capture' && document.querySelector('.page-layout'),
      { timeout: 15_000 },
    );
    pass('/ui/capture renders the Arco layout shell');

    // Give the browser a turn to report any late violation.
    await new Promise((resolve) => setTimeout(resolve, 250));

    const shellState = await readCspState(page);
    recordPageState('authenticated page', shellState);
    if (shellState.styleElements.length !== 0) {
      fail(
        `authenticated page contains ${shellState.styleElements.length} <style> element(s): ` +
          JSON.stringify(shellState.styleElements),
      );
    } else {
      pass('authenticated page has zero <style> elements');
    }
    if (shellState.buttonStyle === null) {
      fail('authenticated page has no Arco button to measure');
    } else {
      const { backgroundColor, borderTopWidth, borderTopLeftRadius } = shellState.buttonStyle;
      if (backgroundColor === 'rgba(0, 0, 0, 0)' || backgroundColor === 'transparent') {
        fail(`authenticated button background is a browser default (${backgroundColor})`);
      } else if (borderTopWidth === '0px') {
        fail('authenticated button border is a browser default (0px)');
      } else if (borderTopLeftRadius === '0px' || borderTopLeftRadius === '') {
        fail(`authenticated button border-radius is a browser default (${borderTopLeftRadius})`);
      } else {
        pass(
          `authenticated button styles applied: background=${backgroundColor}, ` +
            `border=${borderTopWidth}, radius=${borderTopLeftRadius}`,
        );
      }
    }

    // 3. Read-only P-5/P-6 tables in the shipped bundle: explicit widths,
    //    fixed first column, both-axis scroll, virtualization and no row
    //    selection, all under the production CSP.
    const visitReadOnlyTablePage = async (targetPath, label, expectedColumns) => {
      await page.evaluate((href) => {
        const link = document.querySelector(`a[href="${href}"]`);
        if (!(link instanceof HTMLElement)) {
          throw new Error(`navigation link ${href} is missing`);
        }
        link.click();
      }, targetPath);
      await page.waitForFunction(
        (path) => {
          if (location.pathname !== path) {
            return false;
          }
          return (
            document.querySelectorAll(
              '.arco-table-virtualized [data-testid="dt-row"]',
            ).length > 0
          );
        },
        { timeout: 15_000 },
        targetPath,
      );
      await twoAnimationFrames(page);
      const pageState = await readCspState(page);
      recordPageState(label, pageState);
      if (pageState.styleElements.length !== 0) {
        fail(
          `${label}: ${pageState.styleElements.length} <style> element(s): ` +
            JSON.stringify(pageState.styleElements),
        );
      } else {
        pass(`${label}: zero <style> elements`);
      }
      assertNoViolations(label, pageState.violations);
      const tableState = await measureReadOnlyTable(page);
      assertReadOnlyTable(label, expectedColumns, tableState);
    };

    await visitReadOnlyTablePage('/ui/feeds', 'feeds page table', 15);
    await exerciseFeedsAction(page, interactionViolations);
    await visitReadOnlyTablePage('/ui/metrics', 'metrics page table', 16);
    await visitReadOnlyTablePage('/ui/filters', 'filters page table', 15);
    await exerciseFilterEditor(page, interactionViolations);
    await visitReadOnlyTablePage('/ui/recordings', 'recordings page table', 9);
    await exerciseRecordingFlows(page, interactionViolations);
    await visitReadOnlyTablePage('/ui/logs', 'logs page table', 9);
    await exerciseLogsToolbar(page, interactionViolations);

    // 4. Mount the overlay probe in an isolated bundle. Overlays often inject
    //    styles or position themselves only when opened, so every assertion is
    //    made in the open state, in order, with the real geometry measured.
    let probeState = null;
    buildOverlayProbe();
    const probeIndex = await stat(path.join(PROBE_DIST_DIR, 'index.html')).catch(() => null);
    if (probeIndex === null) {
      fail('overlay probe build did not emit dist-csp/index.html');
    } else {
      const probe = await startServer(PROBE_DIST_DIR);
      let probePage;
      try {
        probePage = await browser.newPage();
        await probePage.setViewport({ width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT });
        await installCspRecorder(probePage, consoleCspErrors, 'overlay-probe');
        await probePage.goto(`${probe.origin}/ui/`, { waitUntil: 'networkidle0' });
        await probePage.waitForSelector('.csp-probe', { timeout: 15_000 });
        probeState = await assertNoRuntimeStyles(probePage, 'overlay probe initial load');
        cspReport.environment = {
          browser_version: await browser.version(),
          user_agent: await probePage.evaluate(() => navigator.userAgent),
          platform: await probePage.evaluate(() => navigator.platform ?? ''),
          viewport: { width: VIEWPORT_WIDTH, height: VIEWPORT_HEIGHT },
          tested_at: new Date().toISOString(),
          run_id: process.env.GITHUB_RUN_ID ?? null,
          commit: process.env.BUILD_SHA ?? process.env.GITHUB_SHA ?? null,
          workflow: process.env.GITHUB_WORKFLOW ?? null,
          job: process.env.GITHUB_JOB ?? null,
        };
        const harnessSources = await collectHarnessSources();

        // 3a. Select: open through the test-id trigger, locate the popup via
        //     `[role="listbox"]`'s positioned ancestor, and prove the panel is
        //     real, in-viewport and anchored to the trigger.
        const selectContract = contractFor('Select');
        const selectTrigger = await readOverlay(probePage, '[data-testid="open-select"]');
        if (selectTrigger === null) {
          fail('overlay probe did not render the Select trigger');
        }
        await probePage.click('[data-testid="open-select"]');
        await probePage.waitForSelector('[role="listbox"]', { timeout: 15_000 });
        await sleep(350);
        const selectInfo = await readSelectPopup(probePage);
        if (assertOverlayVisible('Select dropdown', selectInfo)) {
          assertOverlayInViewport('Select dropdown', selectInfo);
          if (selectTrigger !== null) {
            assertOverlayGap(
              'Select dropdown',
              selectInfo,
              selectTrigger,
              selectContract,
            );
          }
          assertOverlayPosition(
            'Select dropdown',
            selectInfo,
            selectContract.allowedPositions,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Select dropdown open');
        recordOverlayReport(
          'Select',
          selectInfo,
          selectTrigger,
          probeState,
          selectInfo?.strategy,
        );

        await probePage.keyboard.press('Escape');
        await probePage.waitForFunction(
          () => {
            const element = window.__cspSelectPopup;
            if (!element || !document.body.contains(element)) {
              return true;
            }
            const rect = element.getBoundingClientRect();
            return (
              rect.width === 0 ||
              rect.height === 0 ||
              getComputedStyle(element).display === 'none'
            );
          },
          { timeout: 15_000 },
        );

        // 3b. DatePicker: no visible ARIA panel role, so use the geometric
        //     fallback: the outermost new visible element within 8px of the
        //     input control (area > 0).
        const pickerContract = contractFor('DatePicker');
        const dateTrigger = await readOverlay(probePage, '[data-testid="open-datepicker"]');
        if (dateTrigger === null) {
          fail('overlay probe did not render the DatePicker trigger');
        }
        await prepareDatePickerSearch(probePage);
        await probePage.click('[data-testid="open-datepicker"] input');
        await probePage.waitForFunction(
          () => {
            const baseline = window.__cspPickerBaseline;
            if (!baseline) {
              return false;
            }
            return [...document.querySelectorAll('body *')].some((element) => {
              if (baseline.has(element)) {
                return false;
              }
              const rect = element.getBoundingClientRect();
              return (
                rect.width > 0 &&
                rect.height > 0 &&
                getComputedStyle(element).display !== 'none'
              );
            });
          },
          { timeout: 15_000 },
        );
        await sleep(350);
        const pickerInfo = await readDatePickerPanel(
          probePage,
          '[data-testid="open-datepicker"]',
        );
        if (assertOverlayVisible('DatePicker dropdown', pickerInfo)) {
          assertOverlayInViewport('DatePicker dropdown', pickerInfo);
          if (dateTrigger !== null) {
            assertOverlayGap(
              'DatePicker dropdown',
              pickerInfo,
              dateTrigger,
              pickerContract,
            );
          }
          assertOverlayPosition(
            'DatePicker dropdown',
            pickerInfo,
            pickerContract.allowedPositions,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'DatePicker dropdown open');
        recordOverlayReport(
          'DatePicker',
          pickerInfo,
          dateTrigger,
          probeState,
          pickerInfo?.strategy,
        );

        await probePage.keyboard.press('Escape');
        // Arco's DatePicker closes on outside click; Escape alone leaves the
        // panel mounted, so click a corner that holds no trigger.
        await probePage.mouse.click(1240, 40);
        await sleep(250);
        await probePage.waitForFunction(
          () => {
            const element = window.__cspPickerPanel;
            if (!element || !document.body.contains(element)) {
              return true;
            }
            const rect = element.getBoundingClientRect();
            return (
              rect.width === 0 ||
              rect.height === 0 ||
              getComputedStyle(element).display === 'none'
            );
          },
          { timeout: 15_000 },
        );

        // 3c. Modal: `[role="dialog"]` is the dialog. Its parent is the fixed
        //     positioning wrapper and the wrapper's sibling is the mask. The
        //     dialog itself only has to be non-static; the wrapper is the
        //     locating node and carries the fixed/absolute layer (contract §8.5 ③).
        const modalContract = contractFor('Modal');
        const modalTrigger = await readOverlay(probePage, '[data-testid="open-modal"]');
        await probePage.click('[data-testid="open-modal"]');
        await probePage.waitForSelector('[role="dialog"]', { visible: true, timeout: 15_000 });
        await sleep(400);
        const modal = await readModalParts(probePage);
        const modalLayer =
          modal?.wrapper == null
            ? null
            : { ...modal.wrapper, strategy: 'aria: [role="dialog"] parent wrapper' };
        if (modal === null) {
          fail('Modal did not mount a [role="dialog"] element');
        } else {
          if (assertOverlayVisible('Modal', modal.dialog)) {
            assertOverlayInViewport('Modal', modal.dialog);
            assertOverlayPositionNotStatic('Modal', modal.dialog);
          }
          if (modalLayer === null) {
            fail('Modal dialog has no positioning wrapper to measure');
          } else if (assertOverlayVisible('Modal wrapper', modalLayer)) {
            assertOverlayInViewport('Modal wrapper', modalLayer);
            assertOverlayPosition(
              'Modal wrapper',
              modalLayer,
              modalContract.allowedPositions,
            );
            if (modalTrigger !== null) {
              assertOverlayGap('Modal wrapper', modalLayer, modalTrigger, modalContract);
            }
          }
          if (modal.mask === null) {
            fail('Modal mask (the dialog wrapper sibling) did not mount');
          } else if (modal.mask.display === 'none' || Number(modal.mask.opacity) <= 0) {
            fail(`Modal mask is not visible: ${describeOverlay('Modal mask', modal.mask)}`);
          } else {
            pass(`Modal mask is visible: ${describeOverlay('Modal mask', modal.mask)}`);
            assertOverlayPosition(
              'Modal mask',
              modal.mask,
              modalContract.maskAllowedPositions,
            );
          }
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Modal open');
        recordOverlayReport(
          'Modal',
          modalLayer,
          modalTrigger,
          probeState,
          'aria: [role="dialog"] parent wrapper',
          {
            dialog:
              modal?.dialog == null
                ? null
                : { rect: roundedRect(modal.dialog.rect), position: modal.dialog.position },
          },
        );

        // The runtime scroll lock is disabled, so the static stylesheet rule
        // must still keep the document from scrolling behind the open modal.
        if (probeState.bodyOverflowY !== 'hidden') {
          fail(`static scroll lock did not apply: body overflow-y=${probeState.bodyOverflowY}`);
        } else {
          pass('static stylesheet applies the modal scroll lock (body overflow-y=hidden)');
        }
        await probePage.keyboard.press('Escape');
        await probePage.waitForSelector('[role="dialog"]', { hidden: true, timeout: 15_000 });

        // 3d. Tooltip: open state must also stay style-free and anchored. The
        //     expected gap (12px) is the table's documented design offset.
        const tooltipContract = contractFor('Tooltip');
        const tooltipTrigger = await readOverlay(probePage, '[data-testid="open-tooltip"]');
        await probePage.click('[data-testid="open-tooltip"]');
        await probePage.waitForSelector('[role="tooltip"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const tooltipInfo = await readOverlay(probePage, '[role="tooltip"]', true);
        if (assertOverlayVisible('Tooltip', tooltipInfo)) {
          assertOverlayInViewport('Tooltip', tooltipInfo);
          if (tooltipTrigger !== null) {
            assertOverlayGap(
              'Tooltip',
              tooltipInfo,
              tooltipTrigger,
              tooltipContract,
            );
          }
          assertOverlayPosition('Tooltip', tooltipInfo, tooltipContract.allowedPositions);
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Tooltip open');
        recordOverlayReport(
          'Tooltip',
          tooltipInfo,
          tooltipTrigger,
          probeState,
          tooltipInfo?.strategy,
        );
        await probePage.mouse.click(1240, 40);
        await probePage.waitForSelector('[role="tooltip"]', { hidden: true, timeout: 15_000 });

        // 3e. Dropdown: same open-state check, located by `[role="menu"]`.
        const dropdownContract = contractFor('Dropdown');
        const dropdownTrigger = await readOverlay(probePage, '[data-testid="open-dropdown"]');
        await probePage.click('[data-testid="open-dropdown"]');
        await probePage.waitForSelector('[role="menu"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const dropdownInfo = await readOverlay(probePage, '[role="menu"]');
        if (assertOverlayVisible('Dropdown', dropdownInfo)) {
          assertOverlayInViewport('Dropdown', dropdownInfo);
          if (dropdownTrigger !== null) {
            assertOverlayGap(
              'Dropdown',
              dropdownInfo,
              dropdownTrigger,
              dropdownContract,
            );
          }
          assertOverlayPosition(
            'Dropdown',
            dropdownInfo,
            dropdownContract.allowedPositions,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Dropdown open');
        recordOverlayReport(
          'Dropdown',
          dropdownInfo,
          dropdownTrigger,
          probeState,
          'aria: [role="menu"]',
        );
        await probePage.mouse.click(1240, 40);
        await probePage.waitForSelector('[role="menu"]', { hidden: true, timeout: 15_000 });

        // 3f. Popconfirm: located by `[role="tooltip"]` (its content role).
        const popconfirmContract = contractFor('Popconfirm');
        const popconfirmTrigger = await readOverlay(
          probePage,
          '[data-testid="open-popconfirm"]',
        );
        await probePage.click('[data-testid="open-popconfirm"]');
        await probePage.waitForSelector('[role="tooltip"]', { visible: true, timeout: 15_000 });
        await sleep(300);
        const popconfirmInfo = await readOverlay(probePage, '[role="tooltip"]', true);
        if (assertOverlayVisible('Popconfirm', popconfirmInfo)) {
          assertOverlayInViewport('Popconfirm', popconfirmInfo);
          if (popconfirmTrigger !== null) {
            assertOverlayGap(
              'Popconfirm',
              popconfirmInfo,
              popconfirmTrigger,
              popconfirmContract,
            );
          }
          assertOverlayPosition(
            'Popconfirm',
            popconfirmInfo,
            popconfirmContract.allowedPositions,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Popconfirm open');
        recordOverlayReport(
          'Popconfirm',
          popconfirmInfo,
          popconfirmTrigger,
          probeState,
          popconfirmInfo?.strategy,
        );
        await probePage.keyboard.press('Escape');
        await probePage.waitForSelector('[role="tooltip"]', { hidden: true, timeout: 15_000 });

        // 3g. Imperative Message/Notification: the adapter path that calls
        //     CopyReactDOM.render. They are global notices, so the anchor is a
        //     viewport edge from the table; both position and gap are measured
        //     like every other overlay, and both surfaces must stay style-free.
        for (const component of ['Message', 'Notification']) {
          const noticeContract = contractFor(component);
          const triggerSelector = `[data-testid="${noticeContract.triggerTestId}"]`;
          const noticeTrigger = await readOverlay(probePage, triggerSelector);
          if (noticeTrigger === null) {
            fail(`overlay probe did not render the ${component} trigger`);
          }
          await probePage.click(triggerSelector);
          let noticeInfo = null;
          try {
            await waitForNotice(probePage, noticeContract.expectsText);
            await sleep(250);
            noticeInfo = await readNoticeLayer(probePage, noticeContract.expectsText);
          } catch (error) {
            fail(
              `${component} did not render its notice containing ` +
                `${JSON.stringify(noticeContract.expectsText)}: ${error?.message ?? error}`,
            );
          }
          if (noticeInfo !== null && assertOverlayVisible(component, noticeInfo)) {
            assertOverlayInViewport(component, noticeInfo);
            assertOverlayPosition(
              component,
              noticeInfo,
              noticeContract.allowedPositions,
            );
            if (noticeTrigger !== null) {
              assertOverlayGap(component, noticeInfo, noticeTrigger, noticeContract);
            }
          }
          probeState = await assertNoRuntimeStyles(probePage, `${component} open`);
          recordOverlayReport(
            component,
            noticeInfo,
            noticeTrigger,
            probeState,
            noticeInfo?.strategy,
          );
        }

        // 3h. Form.List: add and remove a row without runtime style writes.
        const formSelector = '.csp-probe__form input';
        const initialRows = await probePage.$$eval(formSelector, (elements) => elements.length);
        await probePage.click('[data-testid="add-row"]');
        await probePage.waitForFunction(
          (selector, count) => document.querySelectorAll(selector).length === count + 1,
          { timeout: 15_000 },
          formSelector,
          initialRows,
        );
        const rowsAfterAdd = await probePage.$$eval(formSelector, (elements) => elements.length);
        await probePage.click('[data-testid="remove-row"]');
        await probePage.waitForFunction(
          (selector, count) => document.querySelectorAll(selector).length === count,
          { timeout: 15_000 },
          formSelector,
          initialRows,
        );
        const rowsAfterRemove = await probePage.$$eval(
          formSelector,
          (elements) => elements.length,
        );
        if (rowsAfterAdd !== initialRows + 1 || rowsAfterRemove !== initialRows) {
          fail(
            `Form.List row count drifted: initial=${initialRows}, after add=${rowsAfterAdd}, ` +
              `after remove=${rowsAfterRemove}`,
          );
        } else {
          pass(
            `Form.List adds and removes rows: ${initialRows} -> ${rowsAfterAdd} -> ` +
              `${rowsAfterRemove}`,
          );
        }
        probeState = await assertNoRuntimeStyles(probePage, 'Form.List add/remove');

        // 3i. The probe's primary button must keep its Arco styling while all
        //     of the above overlays are exercised.
        if (probeState.buttonStyle === null) {
          fail('overlay probe has no Arco button to measure');
        } else {
          const { backgroundColor, borderTopLeftRadius } = probeState.buttonStyle;
          if (
            backgroundColor === 'rgba(0, 0, 0, 0)' ||
            backgroundColor === 'transparent' ||
            borderTopLeftRadius === '0px'
          ) {
            fail(
              `overlay probe button is unstyled: background=${backgroundColor}, ` +
                `radius=${borderTopLeftRadius}`,
            );
          } else {
            pass(
              `overlay probe button styles applied: background=${backgroundColor}, ` +
                `radius=${borderTopLeftRadius}`,
            );
          }
        }

        // 3j. UI-POC-02: 250 deterministic rows, 12 explicit widths,
        //     C12 pinned right, pagination, virtualization and controlled
        //     row selection through the P1 shared DataTable component. Every
        //     checkpoint waits two animation frames before it is read.
        const tableInterface = {
          component: 'DataTable',
          stability: 'P1 shared DataTable, formal API (10 props, 7 column fields)',
          props: [
            {
              name: 'columns',
              type: "DataTableProps<T>['columns']",
              default: '—',
              required: true,
            },
            {
              name: 'data',
              type: "DataTableProps<T>['data']",
              default: '—',
              required: true,
            },
            {
              name: 'rowKey',
              type: "DataTableProps<T>['rowKey']",
              default: "'key'",
              required: false,
            },
            { name: 'loading', type: 'boolean', default: 'false', required: false },
            {
              name: 'error',
              type: 'ApiError | Error | string | null',
              default: 'null',
              required: false,
            },
            { name: 'empty', type: 'ReactNode', default: '暂无数据', required: false },
            {
              name: 'pagination',
              type: 'DataTablePagination',
              default: 'undefined',
              required: false,
            },
            {
              name: 'rowSelection',
              type: 'DataTableRowSelection',
              default: 'undefined',
              required: false,
            },
            { name: 'virtualized', type: 'boolean', default: 'false', required: false },
            {
              name: 'scroll',
              type: '{ x?: number | string; y?: number | string }',
              default: 'undefined',
              required: false,
            },
          ],
        };
        const tableReport = {
          contract: TABLE_PROBE,
          interface: tableInterface,
          viewport: null,
          checkpoints: [],
          pagination: null,
          selection: null,
          console_errors: [],
          evidence: [],
        };
        const probeConsoleErrors = [];
        probePage.on('console', (message) => {
          if (message.type() === 'error') {
            probeConsoleErrors.push(message.text());
          }
        });

        await probePage.waitForSelector('[data-testid="table-probe"]', { timeout: 15_000 });
        await probePage.waitForFunction(
          () => document.querySelectorAll('[data-testid="dt-row"]').length > 0,
          { timeout: 15_000 },
        );
        await sleep(300);
        await probePage.evaluate(() => {
          document
            .querySelector('[data-testid="table-section"]')
            ?.scrollIntoView({ block: 'center' });
        });
        await twoAnimationFrames(probePage);

        const tableState = await readTableProbe(probePage);
        if (tableState === null) {
          fail('UI-POC-02: the table probe did not mount');
        } else {
          await assertNoRuntimeStyles(probePage, 'UI-POC-02 table initial mount');
          const viewportWidthDelta = Math.abs(
            tableState.root.width - TABLE_PROBE.viewportWidth,
          );
          const viewportHeightDelta = Math.abs(
            tableState.body.height - TABLE_PROBE.viewportHeight,
          );
          if (viewportWidthDelta > TABLE_TOLERANCE) {
            fail(
              `UI-POC-02 viewport width is ${tableState.root.width.toFixed(2)}px, ` +
                `declared ${TABLE_PROBE.viewportWidth}px`,
            );
          } else {
            pass(
              `UI-POC-02 table viewport width ${tableState.root.width.toFixed(2)}px ` +
                `matches the declared ${TABLE_PROBE.viewportWidth}px`,
            );
          }
          if (viewportHeightDelta > TABLE_TOLERANCE) {
            fail(
              `UI-POC-02 virtual scroll viewport height is ` +
                `${tableState.body.height.toFixed(2)}px, declared ${TABLE_PROBE.viewportHeight}px`,
            );
          } else {
            pass(
              `UI-POC-02 virtual scroll viewport height ` +
                `${tableState.body.height.toFixed(2)}px matches the declared ` +
                `${TABLE_PROBE.viewportHeight}px`,
            );
          }
          if (Math.abs(tableState.body.scrollWidth - TABLE_PROBE.scrollX) > TABLE_TOLERANCE) {
            fail(
              `UI-POC-02 horizontal content width is ${tableState.body.scrollWidth}px, ` +
                `declared ${TABLE_PROBE.scrollX}px`,
            );
          } else {
            pass(
              `UI-POC-02 horizontal content width ${tableState.body.scrollWidth}px ` +
                `matches the declared ${TABLE_PROBE.scrollX}px`,
            );
          }
          if (tableState.body.scrollWidth > tableState.body.clientWidth) {
            pass(
              `UI-POC-02 table content overflows horizontally: scrollWidth ` +
                `${tableState.body.scrollWidth} > clientWidth ${tableState.body.clientWidth}`,
            );
          } else {
            fail(
              `UI-POC-02 table content does not overflow horizontally: scrollWidth ` +
                `${tableState.body.scrollWidth}, clientWidth ${tableState.body.clientWidth}`,
            );
          }
          if (tableState.body.scrollHeight > tableState.body.clientHeight) {
            pass(
              `UI-POC-02 table content overflows vertically: scrollHeight ` +
                `${tableState.body.scrollHeight} > clientHeight ${tableState.body.clientHeight}`,
            );
          } else {
            fail(
              `UI-POC-02 table content does not overflow vertically: scrollHeight ` +
                `${tableState.body.scrollHeight}, clientHeight ${tableState.body.clientHeight}`,
            );
          }
          tableReport.viewport = {
            declared_width: TABLE_PROBE.viewportWidth,
            rendered_width: tableState.root.width,
            declared_height: TABLE_PROBE.viewportHeight,
            rendered_height: tableState.body.height,
            declared_scroll_x: TABLE_PROBE.scrollX,
            rendered_scroll_width: tableState.body.scrollWidth,
            scroll_height: tableState.body.scrollHeight,
            client_width: tableState.body.clientWidth,
            client_height: tableState.body.clientHeight,
            style_count: tableState.styleCount,
            style_attr_count: tableState.styleAttrCount,
            violations: tableState.violations,
          };

          const mountShot = await captureElement(
            probePage,
            '[data-testid="table-section"]',
            'table-mount.png',
          );
          if (mountShot !== null) {
            tableReport.evidence.push(mountShot);
          }
          const mountDom = await probePage.evaluate(
            () => document.querySelector('[data-testid="table-section"]')?.outerHTML ?? '',
          );
          tableReport.evidence.push(await writeEvidenceFile('table-mount.html', mountDom));

          const pageOne = TABLE_PROBE.expectedPages.find((page) => page.page === 1);
          if (pageOne === undefined) {
            fail('overlay-contract.json has no expected page 1 window');
          } else if (tableState.rows[0]?.id === pageOne.first) {
            pass(
              `UI-POC-02 page 1 starts at the expected row ${pageOne.first}`,
            );
          } else {
            fail(
              `UI-POC-02 page 1 starts at ${tableState.rows[0]?.id ?? 'no row'}, ` +
                `expected ${pageOne.first}`,
            );
          }

          let previousVerticalFirst = tableState.rows[0]?.id ?? null;
          let pageOneBottomLast = null;
          const targets = await tableScrollTargets(probePage);
          if (targets === null) {
            fail('UI-POC-02: the virtual scroll container disappeared');
          } else {
            for (const verticalSpec of TABLE_PROBE.verticalOffsets) {
              const vertical = resolveOffset(verticalSpec, targets.maxTop);
              let firstAtVertical = null;
              for (const horizontalSpec of TABLE_PROBE.horizontalOffsets) {
                const horizontal = resolveOffset(horizontalSpec, targets.maxLeft);
                await setTableScroll(probePage, horizontal, vertical);
                if (
                  horizontalSpec === TABLE_PROBE.horizontalOffsets[0] &&
                  vertical > 0
                ) {
                  await waitForFirstMountedRowChange(probePage, previousVerticalFirst);
                }
                const checkpointState = await readTableProbe(probePage);
                if (checkpointState === null) {
                  fail(
                    `UI-POC-02 checkpoint h=${horizontalSpec} v=${verticalSpec}: ` +
                      'the table disappeared',
                  );
                  continue;
                }
                const checkpointLabel =
                  `UI-POC-02 checkpoint h=${horizontalSpec} (${horizontal}px) ` +
                  `v=${verticalSpec} (${vertical}px)`;
                const checkpoint = assertTableCheckpoint(checkpointLabel, checkpointState);
                tableReport.checkpoints.push(checkpoint);
                firstAtVertical = checkpoint.first_row;
                if (verticalSpec === 'max' && horizontalSpec === 0) {
                  pageOneBottomLast = checkpoint.last_row;
                }
                if (horizontalSpec === TABLE_PROBE.horizontalOffsets[0]) {
                  if (vertical > 0 && firstAtVertical === previousVerticalFirst) {
                    fail(
                      `${checkpointLabel}: first mounted row did not change after ` +
                        `vertical scrolling (still ${firstAtVertical})`,
                    );
                  } else if (vertical > 0) {
                    pass(
                      `${checkpointLabel}: first mounted row changed ` +
                        `${previousVerticalFirst} -> ${firstAtVertical}`,
                    );
                  }
                  previousVerticalFirst = firstAtVertical;
                }
                await assertNoRuntimeStyles(probePage, `${checkpointLabel} style/violation`);
                if (horizontalSpec === 'max' && verticalSpec === 0) {
                  const shot = await captureElement(
                    probePage,
                    '[data-testid="table-section"]',
                    'table-horizontal-max.png',
                  );
                  if (shot !== null) {
                    tableReport.evidence.push(shot);
                  }
                }
                if (horizontalSpec === 0 && verticalSpec === 'max') {
                  const shot = await captureElement(
                    probePage,
                    '[data-testid="table-section"]',
                    'table-vertical-max.png',
                  );
                  if (shot !== null) {
                    tableReport.evidence.push(shot);
                  }
                }
              }
            }

            if (pageOne === undefined) {
              // Already reported above.
            } else if (pageOneBottomLast === pageOne.last) {
              pass(
                `UI-POC-02 page 1 vertical bottom ends at the expected row ` +
                  `${pageOne.last}`,
              );
            } else {
              fail(
                `UI-POC-02 page 1 vertical bottom ends at ` +
                  `${pageOneBottomLast ?? 'no row'}, expected ${pageOne.last}`,
              );
            }
          }

          // Reset to the top before driving the controlled selection timeline.
          await setTableScroll(probePage, 0, 0);
          await waitForFirstMountedRowChange(probePage, previousVerticalFirst);
          await assertNoRuntimeStyles(probePage, 'UI-POC-02 before selection');

          const selectionTimeline = [];
          const selectionSteps = [
            { label: 'initial', expected: [] },
            { label: 'select R0002', expected: ['R0002'], click: 'R0002' },
            { label: 'deselect R0002', expected: [], click: 'R0002' },
            { label: 'select R0002 again', expected: ['R0002'], click: 'R0002' },
          ];
          for (const step of selectionSteps) {
            if (step.click !== undefined) {
              const clicked = await clickRowCheckbox(probePage, step.click);
              if (clicked) {
                await waitForSelection(probePage, step.expected);
              }
            }
            const selection = await readSelectionState(probePage);
            const stepState = await assertNoRuntimeStyles(
              probePage,
              `UI-POC-02 selection step ${step.label}`,
            );
            const keysOk = sameKeys(selection.keys, step.expected);
            const countOk = selection.count === step.expected.length;
            const rowsOk = sameKeys(selection.checkedRows, step.expected);
            if (keysOk && countOk && rowsOk) {
              pass(
                `UI-POC-02 selection step ${step.label}: keys ` +
                  `${JSON.stringify(selection.keys)}, rendered count ${selection.count}, ` +
                  `checked rows ${JSON.stringify(selection.checkedRows)}`,
              );
            } else {
              fail(
                `UI-POC-02 selection step ${step.label} drifted: expected ` +
                  `${JSON.stringify(step.expected)}, keys ${JSON.stringify(selection.keys)}, ` +
                  `count ${selection.count}, checked rows ` +
                  `${JSON.stringify(selection.checkedRows)}`,
              );
            }
            selectionTimeline.push({
              step: step.label,
              expected: step.expected,
              rendered_keys: selection.keys,
              rendered_count: selection.count,
              checked_rows: selection.checkedRows,
              style_count: stepState.styleElements.length,
              violations: stepState.violations,
            });
            if (step.label === 'select R0002 again') {
              const shot = await captureElement(
                probePage,
                '[data-testid="table-section"]',
                'table-selection-R0002.png',
              );
              if (shot !== null) {
                tableReport.evidence.push(shot);
              }
            }
          }

          const pageTwo = TABLE_PROBE.expectedPages.find((page) => page.page === 2);
          const clickedPageTwo = await probePage.evaluate(() => {
            const items = [...document.querySelectorAll('[data-testid="table-probe"] li')];
            const pageTwoItem = items.find(
              (item) => (item.textContent ?? '').trim() === '2',
            );
            if (!(pageTwoItem instanceof HTMLElement)) {
              return false;
            }
            pageTwoItem.click();
            return true;
          });
          if (!clickedPageTwo) {
            fail('UI-POC-02 pagination has no page 2 control');
          } else if (pageTwo === undefined) {
            fail('overlay-contract.json has no expected page 2 window');
          } else {
            await probePage
              .waitForFunction(
                (expectedFirst) => {
                  const row = document.querySelector('[data-testid="dt-row"]');
                  return row?.getAttribute('data-row-key') === expectedFirst;
                },
                { timeout: 15_000 },
                pageTwo.first,
              )
              .catch(() => null);
            await twoAnimationFrames(probePage);
            await sleep(150);
            // Arco tweens the body back to the top for 300ms after a page
            // change; let that finish before driving the vertical offset.
            await sleep(400);
            const pageTwoState = await readTableProbe(probePage);
            const pageTwoSelection = await readSelectionState(probePage);
            const pageTwoStyleState = await assertNoRuntimeStyles(
              probePage,
              'UI-POC-02 after pagination to page 2',
            );
            const pageTwoFirst = pageTwoState?.rows[0]?.id ?? null;
            if (pageTwoFirst === pageTwo.first) {
              pass(`UI-POC-02 page 2 starts at the expected row ${pageTwo.first}`);
            } else {
              fail(
                `UI-POC-02 page 2 starts at ${pageTwoFirst ?? 'no row'}, ` +
                  `expected ${pageTwo.first}`,
              );
            }
            if (sameKeys(pageTwoSelection.keys, [])) {
              pass(
                'UI-POC-02 page change cleared the controlled selection keys to []',
              );
            } else {
              fail(
                `UI-POC-02 page change left selected keys ` +
                  `${JSON.stringify(pageTwoSelection.keys)}`,
              );
            }
            selectionTimeline.push({
              step: 'page change clears selection',
              expected: [],
              rendered_keys: pageTwoSelection.keys,
              rendered_count: pageTwoSelection.count,
              checked_rows: pageTwoSelection.checkedRows,
              style_count: pageTwoStyleState.styleElements.length,
              violations: pageTwoStyleState.violations,
            });
            const pageTwoShot = await captureElement(
              probePage,
              '[data-testid="table-section"]',
              'table-page2.png',
            );
            if (pageTwoShot !== null) {
              tableReport.evidence.push(pageTwoShot);
            }

            let pageTwoBottomLast = null;
            if (targets !== null) {
              await setTableScroll(probePage, 0, targets.maxTop);
              await waitForFirstMountedRowChange(probePage, pageTwoFirst);
              const pageTwoBottom = await readTableProbe(probePage);
              pageTwoBottomLast = pageTwoBottom?.rows.at(-1)?.id ?? null;
              await assertNoRuntimeStyles(
                probePage,
                'UI-POC-02 page 2 vertical bottom style/violation',
              );
              if (pageTwoBottomLast === pageTwo.last) {
                pass(
                  `UI-POC-02 page 2 vertical bottom ends at the expected row ` +
                    `${pageTwo.last}`,
                );
              } else {
                fail(
                  `UI-POC-02 page 2 vertical bottom ends at ` +
                    `${pageTwoBottomLast ?? 'no row'}, expected ${pageTwo.last}`,
                );
              }
              const outOfWindow =
                pageTwoBottom?.rows
                  .map((row) => row.id)
                  .filter((id) => id !== null && (id < pageTwo.first || id > pageTwo.last)) ??
                [];
              if (outOfWindow.length === 0) {
                pass(
                  `UI-POC-02 page 2 mounted rows stay inside ${pageTwo.first}..${pageTwo.last}`,
                );
              } else {
                fail(
                  `UI-POC-02 page 2 mounted rows left the page window: ` +
                    JSON.stringify(outOfWindow),
                );
              }
              await setTableScroll(probePage, 0, 0);
              await waitForFirstMountedRowChange(probePage, pageTwoBottomLast);
            }

            const clickedR0052 = await clickRowCheckbox(probePage, 'R0052');
            if (clickedR0052) {
              await waitForSelection(probePage, ['R0052']);
            }
            const finalSelection = await readSelectionState(probePage);
            const finalSelectionStyle = await assertNoRuntimeStyles(
              probePage,
              'UI-POC-02 selection step select R0052',
            );
            if (
              sameKeys(finalSelection.keys, ['R0052']) &&
              finalSelection.count === 1 &&
              sameKeys(finalSelection.checkedRows, ['R0052'])
            ) {
              pass(
                'UI-POC-02 selection step select R0052: keys ["R0052"], ' +
                  'rendered count 1, checked row R0052',
              );
            } else {
              fail(
                `UI-POC-02 selection step select R0052 drifted: keys ` +
                  `${JSON.stringify(finalSelection.keys)}, count ${finalSelection.count}, ` +
                  `checked rows ${JSON.stringify(finalSelection.checkedRows)}`,
              );
            }
            selectionTimeline.push({
              step: 'select R0052 after page change',
              expected: ['R0052'],
              rendered_keys: finalSelection.keys,
              rendered_count: finalSelection.count,
              checked_rows: finalSelection.checkedRows,
              style_count: finalSelectionStyle.styleElements.length,
              violations: finalSelectionStyle.violations,
            });
            tableReport.pagination = {
              expected_page_1: TABLE_PROBE.expectedPages[0] ?? null,
              expected_page_2: pageTwo,
              page_1_bottom_last: pageOneBottomLast,
              page_2_first: pageTwoFirst,
              page_2_bottom_last: pageTwoBottomLast,
              selection_after_page_change: pageTwoSelection.keys,
            };
          }

          tableReport.selection = {
            timeline: selectionTimeline,
            final_keys: (await readSelectionState(probePage)).keys,
          };
          tableReport.console_errors = probeConsoleErrors;
          cspReport.table_probe = tableReport;
        }
        // 3k. UI-POC-03: Form.List add, edit, validate and delete at least
        //     three times, with one untouched witness row kept throughout.
        const formListReport = {
          cycles: [],
          witness: null,
          console_errors: probeConsoleErrors,
          evidence: [],
        };
        await probePage.evaluate(() => {
          document
            .querySelector('[data-testid="form-list-harness"]')
            ?.scrollIntoView({ block: 'center' });
        });
        await twoAnimationFrames(probePage);
        const formListInitial = await readFormListState(probePage);
        await assertNoRuntimeStyles(probePage, 'UI-POC-03 initial state');
        if (formListInitial.inputValues.length !== 0) {
          fail(
            `UI-POC-03 starts with ${formListInitial.inputValues.length} Form.List ` +
              'row(s), expected the earlier add/remove check to leave zero',
          );
        } else {
          pass('UI-POC-03 starts with zero Form.List rows');
        }

        const waitForFormInputCount = (expected) =>
          probePage.waitForFunction(
            (count) => document.querySelectorAll('.csp-probe__form input').length === count,
            { timeout: 15_000 },
            expected,
          );
        const waitForFormInputValue = (selector, value) =>
          probePage.waitForFunction(
            ({ inputSelector, expectedValue }) =>
              document.querySelector(inputSelector)?.value === expectedValue,
            { timeout: 15_000 },
            { inputSelector: selector, expectedValue: value },
          );
        const waitForRowError = (present) =>
          probePage.waitForFunction(
            (shouldExist) => {
              const alert = [...document.querySelectorAll('[role="alert"]')].some(
                (element) => (element.textContent ?? '').trim() === 'Row name is required',
              );
              return shouldExist ? alert : !alert;
            },
            { timeout: 15_000 },
            present,
          );

        await probePage.click('[data-testid="add-row"]');
        await waitForFormInputCount(1);
        await probePage.click('[data-testid="form-list-input-0"]');
        await probePage.keyboard.type('witness');
        await waitForFormInputValue('[data-testid="form-list-input-0"]', 'witness');
        const witnessState = await readFormListState(probePage);
        await assertNoRuntimeStyles(probePage, 'UI-POC-03 witness row added');
        if (witnessState.inputValues[0] === 'witness' && witnessState.alerts.length === 0) {
          pass('UI-POC-03 witness row R0 holds "witness" with no error');
        } else {
          fail(
            `UI-POC-03 witness row is wrong: values ` +
              `${JSON.stringify(witnessState.inputValues)}, alerts ` +
              `${JSON.stringify(witnessState.alerts)}`,
          );
        }
        formListReport.witness = {
          value: witnessState.inputValues[0] ?? null,
          values: witnessState.values,
        };

        for (let cycle = 1; cycle <= 3; cycle += 1) {
          const cycleLabel = `UI-POC-03 cycle ${cycle}`;
          const before = await readFormListState(probePage);
          await assertNoRuntimeStyles(probePage, `${cycleLabel} before add`);
          await probePage.click('[data-testid="add-row"]');
          await waitForFormInputCount(before.inputValues.length + 1);
          await assertNoRuntimeStyles(probePage, `${cycleLabel} after add`);
          const newIndex = before.inputValues.length;
          const newInput = `[data-testid="form-list-input-${newIndex}"]`;
          await probePage.click(newInput);
          await probePage.keyboard.type(`cycle-${cycle}`);
          await waitForFormInputValue(newInput, `cycle-${cycle}`);
          const edited = await readFormListState(probePage);
          if (edited.inputValues[newIndex] === `cycle-${cycle}`) {
            pass(
              `${cycleLabel}: row ${newIndex} was added and edited to ` +
                `"cycle-${cycle}"`,
            );
          } else {
            fail(
              `${cycleLabel}: new row ${newIndex} is not editable, value ` +
                `${JSON.stringify(edited.inputValues[newIndex] ?? null)}`,
            );
          }

          await probePage.keyboard.down('Control');
          await probePage.keyboard.press('A');
          await probePage.keyboard.up('Control');
          await probePage.keyboard.press('Backspace');
          await waitForRowError(true);
          const invalid = await readFormListState(probePage);
          const invalidAlerts = invalid.alerts.filter((alert) => alert.visible);
          if (
            invalid.inputValues[newIndex] === '' &&
            invalidAlerts.length === 1 &&
            invalidAlerts[0].text === 'Row name is required'
          ) {
            pass(
              `${cycleLabel}: clearing row ${newIndex} triggers exactly one visible ` +
                'required error',
            );
          } else {
            fail(
              `${cycleLabel}: row ${newIndex} validation is wrong: value ` +
                `${JSON.stringify(invalid.inputValues[newIndex] ?? null)}, visible alerts ` +
                `${JSON.stringify(invalidAlerts)}`,
            );
          }
          await assertNoRuntimeStyles(probePage, `${cycleLabel} after validation error`);
          if (cycle === 1) {
            const shot = await captureElement(
              probePage,
              '[data-testid="form-list-harness"]',
              'form-list-error.png',
            );
            if (shot !== null) {
              formListReport.evidence.push(shot);
            }
            const dom = await probePage.evaluate(
              () =>
                document.querySelector('[data-testid="form-list-harness"]')?.outerHTML ?? '',
            );
            formListReport.evidence.push(
              await writeEvidenceFile('form-list-error.html', dom),
            );
          }

          await probePage.keyboard.type(`cycle-${cycle}-ok`);
          await waitForFormInputValue(newInput, `cycle-${cycle}-ok`);
          await waitForRowError(false);
          const recovered = await readFormListState(probePage);
          const witnessAfterEdit = recovered.inputValues[0] ?? null;
          if (recovered.alerts.length === 0 && witnessAfterEdit === 'witness') {
            pass(
              `${cycleLabel}: fixing row ${newIndex} clears its error and leaves the ` +
                'witness row untouched',
            );
          } else {
            fail(
              `${cycleLabel}: recovery/witness check failed: alerts ` +
                `${JSON.stringify(recovered.alerts)}, witness ` +
                `${JSON.stringify(witnessAfterEdit)}`,
            );
          }

          await probePage.click(`[data-testid="remove-form-list-row-${newIndex}"]`);
          await waitForFormInputCount(before.inputValues.length);
          const afterDelete = await readFormListState(probePage);
          const residualValue = (afterDelete.valuesText ?? '').includes(
            `cycle-${cycle}-ok`,
          );
          const witnessAfterDelete = afterDelete.inputValues[0] ?? null;
          if (
            afterDelete.alerts.length === 0 &&
            !residualValue &&
            witnessAfterDelete === 'witness'
          ) {
            pass(
              `${cycleLabel}: deleting row ${newIndex} removes only that row, with no ` +
                'residual value or error and the witness row intact',
            );
          } else {
            fail(
              `${cycleLabel}: delete check failed: alert count ` +
                `${afterDelete.alerts.length}, residual value ${residualValue}, ` +
                `witness ${JSON.stringify(witnessAfterDelete)}, values ` +
                `${afterDelete.valuesText}`,
            );
          }
          const afterDeleteStyle = await assertNoRuntimeStyles(
            probePage,
            `${cycleLabel} after delete`,
          );
          formListReport.cycles.push({
            cycle,
            added_row_index: newIndex,
            edited_value: `cycle-${cycle}`,
            validation_alert: invalidAlerts,
            recovered_value: `cycle-${cycle}-ok`,
            witness_value_after_edit: witnessAfterEdit,
            witness_value_after_delete: witnessAfterDelete,
            residual_value: residualValue,
            residual_alert_count: afterDelete.alerts.length,
            final_values: afterDelete.values,
            style_count: afterDeleteStyle.styleElements.length,
            violations: afterDeleteStyle.violations,
          });
        }
        formListReport.final_values = (await readFormListState(probePage)).values;
        cspReport.form_list_probe = formListReport;

        // 3l. UI-POC-04: one required field, a local submit callback and no
        //     network request across empty, valid and empty-again submits.
        const submitReport = {
          states: {},
          network_requests: 0,
          console_errors: probeConsoleErrors,
          evidence: [],
        };
        let harnessRequests = 0;
        const requestHandler = () => {
          harnessRequests += 1;
        };
        probePage.on('request', requestHandler);
        await probePage.evaluate(() => {
          document
            .querySelector('[data-testid="submit-harness"]')
            ?.scrollIntoView({ block: 'center' });
        });
        await twoAnimationFrames(probePage);

        const initialSubmit = await readSubmitHarnessState(probePage);
        const initialSubmitStyle = await assertNoRuntimeStyles(
          probePage,
          'UI-POC-04 initial state',
        );
        submitReport.states.initial = {
          callback_count: initialSubmit.callbackCount,
          input_value: initialSubmit.inputValue,
          error: initialSubmit.error,
          style_count: initialSubmitStyle.styleElements.length,
          violations: initialSubmitStyle.violations,
        };
        if (
          initialSubmit.callbackCount === 0 &&
          initialSubmit.inputValue === '' &&
          initialSubmit.error === null
        ) {
          pass('UI-POC-04 initial state: empty input, no error, callback count 0');
        } else {
          fail(
            `UI-POC-04 initial state is wrong: ${JSON.stringify(initialSubmit)}`,
          );
        }

        const waitForSubmitError = (present) =>
          probePage.waitForFunction(
            (shouldExist) =>
              (document.querySelector('[data-testid="submit-name-error"]') !== null) ===
              shouldExist,
            { timeout: 15_000 },
            present,
          );
        const waitForSubmitCount = (expected) =>
          probePage.waitForFunction(
            (count) =>
              Number(
                document.querySelector('[data-testid="submit-callback-count"]')?.textContent ??
                  'NaN',
              ) === count,
            { timeout: 15_000 },
            expected,
          );

        await probePage.click('[data-testid="submit-name-form"]');
        await waitForSubmitError(true);
        await twoAnimationFrames(probePage);
        const emptySubmit = await readSubmitHarnessState(probePage);
        const emptySubmitStyle = await assertNoRuntimeStyles(
          probePage,
          'UI-POC-04 empty submit',
        );
        submitReport.states.empty = {
          callback_count: emptySubmit.callbackCount,
          input_value: emptySubmit.inputValue,
          error: emptySubmit.error,
          described_by: emptySubmit.describedBy,
          reference_matches: emptySubmit.referenceMatches,
          alert_count: emptySubmit.alertCount,
          visible_alert_count: emptySubmit.visibleAlertCount,
          style_count: emptySubmitStyle.styleElements.length,
          violations: emptySubmitStyle.violations,
        };
        if (
          emptySubmit.callbackCount === 0 &&
          emptySubmit.error !== null &&
          emptySubmit.error.visible &&
          emptySubmit.error.role === 'alert' &&
          emptySubmit.error.text === 'Name is required' &&
          emptySubmit.describedBy === 'submit-name-error' &&
          emptySubmit.referenceMatches &&
          emptySubmit.alertCount === 1 &&
          emptySubmit.visibleAlertCount === 1
        ) {
          pass(
            'UI-POC-04 empty submit: callback count 0, exactly one visible ' +
              'aria-describedby-linked required error',
          );
        } else {
          fail(
            `UI-POC-04 empty submit is wrong: ${JSON.stringify(emptySubmit)}`,
          );
        }
        if (harnessRequests === 0) {
          pass('UI-POC-04 empty submit sent zero network requests');
        } else {
          fail(`UI-POC-04 empty submit sent ${harnessRequests} network request(s)`);
        }
        {
          const shot = await captureElement(
            probePage,
            '[data-testid="submit-harness"]',
            'form-submit-error.png',
          );
          if (shot !== null) {
            submitReport.evidence.push(shot);
          }
          const dom = await probePage.evaluate(
            () => document.querySelector('[data-testid="submit-harness"]')?.outerHTML ?? '',
          );
          submitReport.evidence.push(await writeEvidenceFile('form-submit-error.html', dom));
        }

        await probePage.click('[data-testid="submit-name"]');
        await probePage.keyboard.type('Alice');
        await waitForSubmitError(false);
        await probePage.click('[data-testid="submit-name-form"]');
        await waitForSubmitCount(1);
        await twoAnimationFrames(probePage);
        const validSubmit = await readSubmitHarnessState(probePage);
        const validSubmitStyle = await assertNoRuntimeStyles(
          probePage,
          'UI-POC-04 valid submit',
        );
        submitReport.states.valid = {
          callback_count: validSubmit.callbackCount,
          callback_value: validSubmit.callbackValue,
          input_value: validSubmit.inputValue,
          error: validSubmit.error,
          style_count: validSubmitStyle.styleElements.length,
          violations: validSubmitStyle.violations,
        };
        if (
          validSubmit.callbackCount === 1 &&
          validSubmit.callbackValue === 'Alice' &&
          validSubmit.inputValue === 'Alice' &&
          validSubmit.error === null
        ) {
          pass(
            'UI-POC-04 valid submit: error cleared and callback ran once with "Alice"',
          );
        } else {
          fail(`UI-POC-04 valid submit is wrong: ${JSON.stringify(validSubmit)}`);
        }
        if (harnessRequests === 0) {
          pass('UI-POC-04 valid submit sent zero network requests');
        } else {
          fail(`UI-POC-04 valid submit sent ${harnessRequests} network request(s)`);
        }
        {
          const shot = await captureElement(
            probePage,
            '[data-testid="submit-harness"]',
            'form-submit-valid.png',
          );
          if (shot !== null) {
            submitReport.evidence.push(shot);
          }
        }

        await probePage.click('[data-testid="submit-name"]');
        await probePage.keyboard.down('Control');
        await probePage.keyboard.press('A');
        await probePage.keyboard.up('Control');
        await probePage.keyboard.press('Backspace');
        await probePage.click('[data-testid="submit-name-form"]');
        await waitForSubmitError(true);
        await twoAnimationFrames(probePage);
        const againSubmit = await readSubmitHarnessState(probePage);
        const againSubmitStyle = await assertNoRuntimeStyles(
          probePage,
          'UI-POC-04 empty again submit',
        );
        submitReport.states.empty_again = {
          callback_count: againSubmit.callbackCount,
          input_value: againSubmit.inputValue,
          error: againSubmit.error,
          described_by: againSubmit.describedBy,
          reference_matches: againSubmit.referenceMatches,
          alert_count: againSubmit.alertCount,
          visible_alert_count: againSubmit.visibleAlertCount,
          style_count: againSubmitStyle.styleElements.length,
          violations: againSubmitStyle.violations,
        };
        if (
          againSubmit.callbackCount === 1 &&
          againSubmit.error !== null &&
          againSubmit.error.visible &&
          againSubmit.error.text === 'Name is required' &&
          againSubmit.describedBy === 'submit-name-error' &&
          againSubmit.referenceMatches &&
          againSubmit.alertCount === 1 &&
          againSubmit.visibleAlertCount === 1
        ) {
          pass(
            'UI-POC-04 empty-again submit: required error returned with callback ' +
              'count still 1',
          );
        } else {
          fail(
            `UI-POC-04 empty-again submit is wrong: ${JSON.stringify(againSubmit)}`,
          );
        }
        probePage.off('request', requestHandler);
        submitReport.network_requests = harnessRequests;
        if (harnessRequests === 0) {
          pass('UI-POC-04 whole harness sent zero network requests');
        } else {
          fail(`UI-POC-04 whole harness sent ${harnessRequests} network request(s)`);
        }
        cspReport.form_submit_probe = submitReport;
        cspReport.data_table_interface = tableInterface;
        cspReport.evidence = {
          directory: path.relative(UI_ROOT, EVIDENCE_DIR),
          harness_sources: harnessSources,
          files: [
            ...tableReport.evidence,
            ...formListReport.evidence,
            ...submitReport.evidence,
          ],
        };
      } finally {
        await probePage?.close().catch(() => undefined);
        await new Promise((resolve) => probe.server.close(resolve));
      }

      // The table is the single source: every declared overlay must have been
      // opened and measured above, otherwise a missing entry would silently
      // skip its position/gap assertions.
      const declared = OVERLAY_CONTRACT.overlays.map((entry) => entry.component);
      const exercised = new Set(cspReport.overlays.map((entry) => entry.component));
      const unexercised = declared.filter((component) => !exercised.has(component));
      if (unexercised.length > 0) {
        fail(
          `overlay-contract.json declares ${unexercised.join(', ')} but the probe did not ` +
            'exercise them; every entry must run position and gap',
        );
      } else {
        pass(
          `overlay-contract.json: ${declared.length}/${declared.length} declared overlay(s) ` +
            'measured (position + gap)',
        );
      }
    }

    // 4. Prove the `style-src-attr 'none'` semantics directly in the browser:
    //    CSSOM writes must work and string style-attribute writes must be
    //    blocked with a violation, otherwise the header is not enforced.
    cspReport.style_attr_probe = await runStyleAttrProbe(browser, origin);

    const violations = [
      ...loginState.violations,
      ...shellState.violations,
      ...interactionViolations,
      ...(probeState?.violations ?? []),
    ];
    cspReport.violations = violations;
    cspReport.console_csp_errors = consoleCspErrors;
    assertNoViolations(
      'aggregate across /, /ui/login, /ui/capture, production interactions and the overlay probe',
      violations,
    );
    if (consoleCspErrors.length > 0) {
      fail(`console reported CSP errors: ${JSON.stringify(consoleCspErrors, null, 2)}`);
    } else {
      pass('console reported no CSP errors');
    }
  } finally {
    await browser?.close().catch(() => undefined);
    await new Promise((resolve) => server.close(resolve));
  }

  await writeCspReport();

  if (failures.length > 0) {
    console.error(`test:csp: summary: ${passCount} pass, ${failures.length} fail`);
    console.error(`test:csp: ${failures.length} assertion(s) failed`);
    process.exit(1);
  }
  console.log(`test:csp: summary: ${passCount} pass, 0 fail`);
  console.log('test:csp: all assertions passed');
}

main().catch(async (error) => {
  console.error(`test:csp: crashed: ${error?.stack ?? error}`);
  await writeCspReport().catch(() => undefined);
  process.exit(1);
});
