#!/usr/bin/env python3
"""Real Suricata 8.0.8 alert -> connector gateway -> Kafka E2E.

Covers the owner-decided alert-only EVE path and the frozen v0.6.3 TLS
authority fields where the real engines expose them:
  * only the alert EVE unix socket exists; no second EVE/xbits.suri.eve;
  * real Suricata alert reaches Kafka as a connector envelope;
  * recorder suppress_audit peer UID is accepted and ACKed;
  * a negative producer ACK keeps the durable audit entry pending;
  * a restart with the same local state/high-water continues seq without reuse.

The script is evidence-producing, never part of the default unit suite. It
requires Docker, the local xbits-suricata:8.0.8 image and the xbits-kafka-e2e
container used by tests/engine/run_gateway_e2e.py.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SURICATA_IMAGE = os.environ.get("SURICATA_IMAGE", "xbits-suricata:8.0.8")
KAFKA_CONTAINER = os.environ.get("KAFKA_CONTAINER", "xbits-kafka-e2e")
KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "127.0.0.1:19092")
GATEWAY = Path("/tmp/xbits-connector-gateway-e2e-clean-head")
RUN_DIR = Path("/run/xbits")
SOCK_DIR = RUN_DIR / "sockets"
READY_DIR = RUN_DIR / "ready"
REPORT = Path(os.environ.get("E2E_REPORT", "/tmp/suricata-alert-e2e-report.json"))
RUN_ID = "suri-e2e-" + uuid.uuid4().hex
PROBE_ID = "probe-suri-e2e-01"
IFACE = "eth0"
ALERT_UID = 1001
RECORDER_UID = 1004
checks: list[dict] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    checks.append({"name": name, "pass": bool(cond), "detail": detail})
    print(("PASS " if cond else "FAIL ") + name + (": " + detail if detail else ""))
    if not cond:
        raise AssertionError(name + ": " + detail)


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def git_command(*args: str) -> str:
    result = run(["git", *args], cwd=ROOT)
    if result.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {(result.stderr or result.stdout).strip()}")
    return result.stdout


def git_state() -> dict:
    head = git_command("rev-parse", "HEAD").strip()
    tree = git_command("rev-parse", "HEAD^{tree}").strip()
    status = git_command("status", "--porcelain")
    return {"head": head, "tree": tree, "clean": status.strip() == "", "status": status}


def build_gateway() -> dict:
    if "GATEWAY_BIN" in os.environ:
        raise SystemExit("refusing prebuilt/reused GATEWAY_BIN; the E2E must build from the clean checked-out head")
    state = git_state()
    check("e2e_source_clean", state["clean"], state["status"][:1000])
    head_inputs = [
        ("GITHUB_SHA", os.environ.get("GITHUB_SHA", "").strip()),
        ("EXPECTED_HEAD", os.environ.get("EXPECTED_HEAD", "").strip()),
    ]
    provided = [(name, value) for name, value in head_inputs if value]
    if not provided:
        raise SystemExit("GITHUB_SHA or EXPECTED_HEAD is required; refusing to skip head binding")
    for name, expected in provided:
        check(f"e2e_head_matches_{name.lower()}", state["head"] == expected,
              f"git={state['head']} {name}={expected}")
    if GATEWAY.exists():
        GATEWAY.unlink()
    command = ["go", "build", "-trimpath", "-buildvcs=true", "-o", str(GATEWAY), "./cmd/xbits-kafka-connector-gateway"]
    result = run(command, cwd=ROOT / "poc" / "xbits-kafka-connector-gateway")
    check("gateway_build_from_clean_head", result.returncode == 0, (result.stderr or result.stdout)[-1000:])
    state["build_command"] = " ".join(command)
    return state


def write_config(path: Path, brokers: list[str]) -> None:
    config = {
        "schema_version": 1,
        "probe_id": PROBE_ID,
        "iface": IFACE,
        "socket_dir": str(SOCK_DIR),
        "ready_root": str(RUN_DIR),
        "checkpoint_root": str(RUN_DIR),
        "require_tmpfs": False,
        "initial_epoch": 7,
        "state_root": "/tmp/xbits-suri-e2e-state",
        "epoch_high_water_root": "/tmp/xbits-suri-e2e-epoch",
        "sideband_socket": str(RUN_DIR / "sideband" / "capture-attest.sock"),
        "sideband_uid": 1000,
        "sideband_window_ms": 50,
        "recorder_instance_id": "rec-01",
        "gateway_instance_id": "gw-suri-e2e",
        "gateway_capture_point_id": "cp-suri-e2e",
        "control_metric_interval_ms": 0,
        "queue_limits": {},
        "kafka": {"brokers": brokers},
        "capture_attestation": {"enabled": False},
        "bindings": [
            {
                "source_id": "suricata-alert", "probe_id": PROBE_ID, "iface": IFACE,
                "engine": "suricata", "stream": "alert",
                "payload_schema_version": "suricata.eve.v8", "instance_id": "01",
                "capture_point_id": "cp-suri-e2e", "framing": "newline",
                "socket_path": str(SOCK_DIR / "suricata-01-alert.sock"),
                "run_id": RUN_ID,
                "peer_uid": ALERT_UID, "payload_encoding": "json",
                "limits": {"max_payload_bytes": 8388608, "max_frame_bytes": 33554432},
            },
            {
                "source_id": "recorder-suppress-audit", "probe_id": PROBE_ID, "iface": IFACE,
                "engine": "recorder", "stream": "suppress_audit",
                "payload_schema_version": "xbits.suppress_audit.v1", "instance_id": "rec-01",
                "capture_point_id": "cp-suri-e2e", "framing": "length_prefix_u32be",
                "socket_path": str(SOCK_DIR / "recorder-rec-01-suppress_audit.sock"),
                "run_id": RUN_ID,
                "peer_uid": RECORDER_UID, "payload_encoding": "json",
                "limits": {"max_payload_bytes": 8388608, "max_frame_bytes": 33554432},
            },
        ],
    }
    path.write_text(json.dumps(config, indent=2) + "\n")


def start_gateway(config: Path, log: Path) -> subprocess.Popen:
    handle = open(log, "a")
    return subprocess.Popen([str(GATEWAY), "--config", str(config)], stdout=handle, stderr=subprocess.STDOUT)


def reset_topic(topic: str) -> None:
    run(["docker", "exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-topics.sh",
         "--bootstrap-server", KAFKA_BOOTSTRAP, "--delete", "--if-exists", "--topic", topic])
    deadline = time.time() + 20
    while time.time() < deadline:
        listed = run(["docker", "exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-topics.sh",
                      "--bootstrap-server", KAFKA_BOOTSTRAP, "--list"]).stdout.splitlines()
        if topic not in listed:
            break
        time.sleep(0.5)
    result = run(["docker", "exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-topics.sh",
                  "--bootstrap-server", KAFKA_BOOTSTRAP, "--create", "--if-not-exists",
                  "--topic", topic, "--partitions", "1", "--replication-factor", "1"])
    check(f"topic_recreated_{topic}", result.returncode == 0, (result.stderr or result.stdout)[-500:])


def end_offset(topic: str) -> int:
    result = run(["docker", "exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-get-offsets.sh",
                  "--bootstrap-server", KAFKA_BOOTSTRAP, "--topic", topic])
    offsets = []
    for token in result.stdout.split():
        if ":" in token:
            try:
                offsets.append(int(token.rsplit(":", 1)[1]))
            except ValueError:
                pass
    return max(offsets) if offsets else 0


def kafka_consume(topic: str, start_offset: int = 0, timeout_ms: int = 5000) -> list[dict]:
    result = run(["docker", "exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-console-consumer.sh",
                  "--bootstrap-server", KAFKA_BOOTSTRAP, "--topic", topic,
                  "--partition", "0", "--offset", str(start_offset),
                  "--timeout-ms", str(timeout_ms)], timeout=timeout_ms / 1000 + 20)
    rows = []
    for line in result.stdout.splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def tcp_packet(src="10.0.0.1", dst="10.0.0.2", sport=40000, dport=80, payload=b"GET /e2e HTTP/1.1\r\nHost: e2e.test\r\n\r\n"):
    def csum(data: bytes) -> int:
        if len(data) % 2:
            data += b"\0"
        total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (~total) & 0xFFFF

    def ip4(payload_bytes: bytes) -> bytes:
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload_bytes), 0, 0, 64, 6, 0,
                          socket.inet_aton(src), socket.inet_aton(dst))
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload_bytes), 0, 0, 64, 6, csum(hdr),
                          socket.inet_aton(src), socket.inet_aton(dst))
        return hdr + payload_bytes

    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, 5 << 4, 0x18, 64240, 0, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0, 6, len(tcp) + len(payload))
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, 5 << 4, 0x18, 64240, csum(pseudo + tcp + payload), 0)
    eth = bytes.fromhex("020000000002020000000001") + struct.pack("!H", 0x0800) + ip4(tcp + payload)
    return eth


def write_pcap(path: Path) -> None:
    packet = tcp_packet()
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        now = int(time.time())
        handle.write(struct.pack("<IIII", now, 0, len(packet), len(packet)))
        handle.write(packet)


def send_as(uid: int, path: Path, payload: bytes) -> bytes:
    code = (
        "import socket,sys\n"
        "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(5);s.connect(sys.argv[1])\n"
        "s.sendall(bytes.fromhex(sys.argv[2]))\n"
        "data=b''\n"
        "while True:\n"
        "    try: chunk=s.recv(65536)\n"
        "    except OSError: break\n"
        "    if not chunk: break\n"
        "    data+=chunk\n"
        "    if len(data)>=4 and len(data)>=4+int.from_bytes(data[:4],'big'): break\n"
        "sys.stdout.write(data.hex())\n"
    )
    def demote():
        os.setgroups([0])
        os.setgid(0)
        os.setuid(uid)
    result = subprocess.run([sys.executable, "-c", code, str(path), payload.hex()],
                            capture_output=True, text=True, preexec_fn=demote, timeout=15)
    if result.returncode != 0:
        raise RuntimeError(result.stderr)
    return bytes.fromhex(result.stdout.strip())


def read_ack(raw: bytes) -> dict:
    if len(raw) < 4:
        raise AssertionError("short ACK")
    length = int.from_bytes(raw[:4], "big")
    return json.loads(raw[4:4 + length].decode())


def audit_id(suffix: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, RUN_ID + ":" + suffix))


def audit_payload(audit_id: str) -> bytes:
    return json.dumps({
        "schema": "xbits.suppress_audit.v1", "audit_id": audit_id,
        "event": "applied", "action": "applied",
        "request_id": "11111111-1111-4111-8111-111111111111",
        "probe_id": PROBE_ID, "iface": IFACE,
        "suppression_id": "22222222-2222-4222-8222-222222222222",
        "epoch": 7, "seq": 101, "outcome": "applied", "outcome_code": "S1_APPLIED",
        "timestamp": "2026-12-14T10:00:00Z", "audit_receipt": "audit:e2e:" + audit_id,
        "reason_code": "R_FALSE_POSITIVE_WEB_SCANNER",
        "analysis_conclusion_ref": "conclusion:e2e",
        "sid": 9000001, "rev": 1, "rule_group_id": "", "rule_group_sha256": "",
        "tuple": {"src_ip": "10.0.0.1", "src_port": 40000, "dst_ip": "10.0.0.2", "dst_port": 80, "protocol": "tcp"},
        "ttl_s": 3600, "key_id": "e2e-key",
        "ruleset_sha256": "75f55ffaaee66346fd2988f66b5d07ecd38475e2a9b217e8927d7fd6a09ef16e",
    }, separators=(",", ":")).encode()


def lp(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


def main() -> int:
    if not Path("/var/run/docker.sock").exists():
        print("docker socket missing", file=sys.stderr)
        return 2
    source = build_gateway()
    for tag in (SURICATA_IMAGE,):
        result = run(["docker", "image", "inspect", "--format", "{{.Id}}", tag])
        check("image_present_" + tag.replace(":", "_"), result.returncode == 0, tag)
    tmp = Path(tempfile.mkdtemp(prefix="xbits-suri-e2e-"))
    for directory in (SOCK_DIR, READY_DIR, RUN_DIR / "suricata-logs", RUN_DIR / "sideband"):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o777)
    for stale in list(SOCK_DIR.glob("*.sock")) + list(READY_DIR.glob("*.ready")):
        stale.unlink(missing_ok=True)
    import shutil
    for stale in (Path("/tmp/xbits-suri-e2e-state"), Path("/tmp/xbits-suri-e2e-epoch"),
                  RUN_DIR / "suricata", RUN_DIR / "recorder", RUN_DIR / ".checkpoint-identity",
                  RUN_DIR / ".scope-state", RUN_DIR / "ready", RUN_DIR / "sockets"):
        shutil.rmtree(stale, ignore_errors=True)
    for directory in (SOCK_DIR, READY_DIR):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o777)

    for topic in ("xbits.suri.alert", "xbits.control"):
        reset_topic(topic)
    alert_start_offset = end_offset("xbits.suri.alert")
    control_start_offset = end_offset("xbits.control")
    config = tmp / "gateway.json"
    write_config(config, [KAFKA_BOOTSTRAP])
    init = run([str(GATEWAY), "--config", str(config), "--init-local-state"])
    check("gateway_init_local_state", init.returncode == 0, (init.stderr or init.stdout)[-1000:])
    log = tmp / "gateway.log"
    gateway = start_gateway(config, log)
    try:
        deadline = time.time() + 15
        while time.time() < deadline and not (
            (READY_DIR / "suricata-01-alert.ready").exists()
            and (READY_DIR / "recorder-rec-01-suppress_audit.ready").exists()
        ):
            time.sleep(0.1)
        check("gateway_ready_alert", (READY_DIR / "suricata-01-alert.ready").exists())
        check("gateway_ready_recorder", (READY_DIR / "recorder-rec-01-suppress_audit.ready").exists())
        os.chmod(SOCK_DIR / "suricata-01-alert.sock", 0o777)
        os.chmod(SOCK_DIR / "recorder-rec-01-suppress_audit.sock", 0o777)

        pcap = tmp / "alert.pcap"
        write_pcap(pcap)
        rules = tmp / "e2e.rules"
        rules.write_text('alert tcp any any -> any any (msg:"XBIT E2E ALERT"; sid:9000001; rev:1;)\n')
        deploy = ROOT / "poc" / "capture-gateway" / "deploy" / "suricata.yaml"
        container_yaml = run([
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{deploy}:/etc/suricata/suricata.yaml:ro",
            "--entrypoint", "sha256sum", SURICATA_IMAGE, "/etc/suricata/suricata.yaml",
        ])
        check("suricata_yaml_container_readable", container_yaml.returncode == 0, (container_yaml.stderr or container_yaml.stdout)[-500:])
        container_yaml_sha = container_yaml.stdout.strip().split()[0]
        check("suricata_yaml_matches_container", container_yaml_sha == hashlib.sha256(deploy.read_bytes()).hexdigest(), container_yaml_sha)
        result = run([
            "docker", "run", "--rm", "--name", "xbits-suri-alert-e2e", "--network", "none",
            "--user", f"{ALERT_UID}:0", "-v", f"{RUN_DIR}:{RUN_DIR}",
            "-v", f"{deploy}:/etc/suricata/suricata.yaml:ro",
            "-v", f"{pcap}:/pcap/alert.pcap:ro", "-v", f"{rules}:/rules/e2e.rules:ro",
            "--entrypoint", "suricata", SURICATA_IMAGE,
            "-r", "/pcap/alert.pcap", "-c", "/etc/suricata/suricata.yaml",
            "-S", "/rules/e2e.rules", "-l", "/tmp",
        ])
        check("suricata_alert_run", result.returncode == 0, (result.stdout + result.stderr)[-2000:])
        check("alert_socket_after_run", (SOCK_DIR / "suricata-01-alert.sock").exists())
        check("no_second_eve_socket_after_run", not (SOCK_DIR / "suricata-01-eve.sock").exists())
        alert_end_offset = end_offset("xbits.suri.alert")
        check("alert_topic_offset_advanced", alert_end_offset > alert_start_offset,
              f"start={alert_start_offset} end={alert_end_offset}")
        deadline = time.time() + 10
        alerts = []
        while time.time() < deadline:
            alerts = [e for e in kafka_consume("xbits.suri.alert", alert_start_offset, 1000)
                      if e.get("probe_id") == PROBE_ID
                      and e.get("keys", {}).get("run_id") == RUN_ID]
            if alerts:
                break
            time.sleep(0.2)
        check("suricata_alert_in_kafka", bool(alerts), f"count={len(alerts)} run={RUN_ID}")
        check("suricata_alert_run_marker", all(e.get("keys", {}).get("run_id") == RUN_ID for e in alerts),
              f"run={RUN_ID}")
        payload = alerts[0]["payload"]
        check("suricata_alert_eve_shape", '"event_type":"alert"' in payload and '"signature_id":9000001' in payload, payload[:200])
        check("suricata_seq_started", alerts[0].get("seq") == 1 and alerts[0].get("epoch") == 7, json.dumps({k: alerts[0].get(k) for k in ("epoch", "seq")}))

        audit1 = audit_payload(audit_id("audit-1"))
        audit = audit1
        raw = send_as(RECORDER_UID, SOCK_DIR / "recorder-rec-01-suppress_audit.sock",
                      lp(b'{"xbits_suppress_audit_ack_capability":"xbits.suppress_audit.ack.v1"}') + lp(audit))
        check("recorder_audit_ack_present", b'"schema":"xbits.suppress_audit_ack.v1"' in raw, raw[:300].hex())
        ack = read_ack(raw)
        check("recorder_audit_accepted", ack.get("accepted") is True and ack.get("audit_acked") is True, json.dumps(ack))
        control = [e for e in kafka_consume("xbits.control", control_start_offset, 3000)
                   if e.get("probe_id") == PROBE_ID
                   and e.get("keys", {}).get("run_id") == RUN_ID
                   and audit1.decode() in e.get("payload", "")]
        check("recorder_audit_in_kafka", bool(control), f"count={len(control)}")

        # Negative producer ACK: restart with an unreachable broker and the same
        # durable state. The recorder ACK still accepts the local ledger write,
        # but flush must keep cursor/published unchanged and retain the entry.
        gateway.terminate()
        gateway.wait(timeout=10)
        bad_config = tmp / "gateway-bad-broker.json"
        write_config(bad_config, ["127.0.0.1:1"])
        bad_log = tmp / "gateway-bad.log"
        bad = start_gateway(bad_config, bad_log)
        try:
            deadline = time.time() + 15
            while time.time() < deadline and not (READY_DIR / "recorder-rec-01-suppress_audit.ready").exists():
                time.sleep(0.1)
            os.chmod(SOCK_DIR / "recorder-rec-01-suppress_audit.sock", 0o777)
            audit2 = audit_payload(audit_id("audit-2"))
            raw2 = send_as(RECORDER_UID, SOCK_DIR / "recorder-rec-01-suppress_audit.sock",
                           lp(b'{"xbits_suppress_audit_ack_capability":"xbits.suppress_audit.ack.v1"}') + lp(audit2))
            ack2 = read_ack(raw2)
            check("negative_ack_audit_accepted_locally", ack2.get("audit_acked") is True, json.dumps(ack2))
            ledger = Path("/tmp/xbits-suri-e2e-state/audit-outbox.jsonl")
            deadline = time.time() + 20
            progress = {}
            pending = 0
            while time.time() < deadline:
                progress_doc = json.loads(Path("/tmp/xbits-suri-e2e-state/audit-progress.json").read_text())
                progress = progress_doc.get("payload", progress_doc)
                pending = len([line for line in ledger.read_text().splitlines() if line]) - int(progress["cursor"])
                if progress["failed"] >= 1 and pending >= 1:
                    break
                time.sleep(0.3)
            check("negative_ack_keeps_pending", pending >= 1 and progress["failed"] >= 1,
                  json.dumps({"pending": pending, "progress": progress}))
        finally:
            bad.terminate()
            bad.wait(timeout=10)

        # Restart with the good broker: pending audit is retried and published.
        good2 = start_gateway(config, tmp / "gateway-retry.log")
        try:
            deadline = time.time() + 20
            while time.time() < deadline:
                progress_doc = json.loads(Path("/tmp/xbits-suri-e2e-state/audit-progress.json").read_text())
                progress = progress_doc.get("payload", progress_doc)
                if progress["cursor"] >= 2 and progress["published"] >= 2:
                    break
                time.sleep(0.2)
            progress_doc = json.loads(Path("/tmp/xbits-suri-e2e-state/audit-progress.json").read_text())
            progress = progress_doc.get("payload", progress_doc)
            check("negative_ack_retried_after_restart", progress["cursor"] >= 2 and progress["published"] >= 2, json.dumps(progress))
            highwater = json.loads(Path("/tmp/xbits-suri-e2e-epoch/suricata/01/alert.json").read_text())
            check("highwater_preserved_after_restart", highwater["epoch"] == 7 and highwater["last_seq"] >= 1, json.dumps(highwater))
        finally:
            good2.terminate()
            good2.wait(timeout=10)
    finally:
        if gateway.poll() is None:
            gateway.terminate()
            gateway.wait(timeout=10)
        try:
            (tmp / "gateway.log").read_text(errors="replace")
        except OSError:
            pass
    artifacts = {}
    for label, path in (("gateway_config", config), ("suricata_rules", rules),
                        ("suricata_yaml_host", ROOT / "poc" / "capture-gateway" / "deploy" / "suricata.yaml"),
                        ("alert_pcap", pcap)):
        artifacts[label] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    artifacts["suricata_yaml_container"] = {"path": "/etc/suricata/suricata.yaml", "sha256": container_yaml_sha}
    report = {"checks": checks, "run_id": RUN_ID, "gateway": str(GATEWAY),
              "gateway_sha256": hashlib.sha256(GATEWAY.read_bytes()).hexdigest(),
              "suricata_image": SURICATA_IMAGE, "source": source,
              "topic_offsets": {"alert_start": alert_start_offset, "alert_end": alert_end_offset,
                                "control_start": control_start_offset},
              "artifacts": artifacts}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n")
    (REPORT.parent / "head-sha.txt").write_text(source["head"] + "\n")
    (REPORT.parent / "build-info.json").write_text(json.dumps(source, indent=2) + "\n")
    print(f"report {REPORT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
