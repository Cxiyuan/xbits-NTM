# Known deviations (shipped with the artifact)

Every entry states the symptom, the impact, the temporary mitigation and the
plan with its acceptance criterion. CI reads the `pending-contract-operations`
block below, so an endpoint can only be exempted by listing it here.

## 1. `POST /v1/recordings/{id}/stop` is implemented but not declared in OpenAPI 0.3.3

- **Symptom**: the endpoint answers 200/404 at runtime, while `api/openapi.yaml`
  (frozen at 0.3.3, sha256 `7e43002e…`) does not declare it.
- **Impact**: generated clients and the UI type set do not know the operation;
  the contract freeze value would change if it were added now.
- **Temporary mitigation**: the CI step "Check OpenAPI paths against the
  registered routes" prints the operation as a pending exception instead of
  failing, and reads that exception from this file.
- **Plan and criterion**: declare it in contract 0.3.4, regenerate
  `ui/src/api/openapi.d.ts`, update the freeze hash and the UI manifest version
  in the same change; the exemption block below is then emptied and CI fails if
  an undeclared route reappears.

<!-- pending-contract-operations
POST /v1/recordings/{id}/stop
-->

## 2. Instance lock is not implemented: fanout ids are fixed by profile

- **Symptom**: the binary always uses the frozen ids — `99/23/24/25` (real) and
  `199/123/124/125` (mock) — and never allocates its own. Two gateways started
  by hand in the same network namespace on the same interface and the same id
  silently join one fanout group; the kernel then hash-splits the stream.
- **Impact**: both processes look healthy, each receives only a fraction, and
  "every engine feed sees the full stream" fails for no visible reason. No error
  is logged because the kernel accepts the join.
- **Temporary mitigation**: the QA script probes four free fanout ids per run
  (`PACKET_FANOUT` ids are per network namespace, not per interface) and writes
  them into the generated config; deployments must keep one instance per
  interface. Note that the same id on a *different* interface, or the same id
  with a different mode, is rejected with `EINVAL` — that is the only case the
  process can currently see.
- **Plan and criterion (P1)**: implement an instance lock keyed by
  (network namespace, interface). Starting a second instance must exit non-zero
  and log, and expose in `/v1/capture`, the other instance's
  `pid=<peer pid> id=<fanout id> port=<management port>`. Reproduction: start
  two instances against the same interface and assert the second one fails with
  that message.

## 3. Kafka producer/consumer does not exist yet (P2)

- **Symptom**: `/v1/capture/capabilities` reports `kafka.raw_packets=false` and
  `kafka.business_events=false`; there is no broker/topic configuration and no
  publisher code.
- **Impact**: item 5 of the functional list cannot be verified.
- **Temporary mitigation**: none — the capability flags are honest and no data
  is silently dropped, because nothing is sent.
- **Plan and criterion (P2)**: metrics-only producer for topic
  `xbits.capture.metrics.v1` keyed by `probe_id`, consumer reconciliation with
  `GetOffsetShell` (end minus begin) and field-level checks.
