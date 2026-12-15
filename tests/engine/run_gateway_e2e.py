#!/usr/bin/env python3
"""Gateway end-to-end negative/positive matrix for the PR #50 B1-B7 freeze.

Uses the prebuilt main gateway Actions artifact (never compiled locally), the
frozen xbits-zeek:9.0.2 and xbits-ndpi:6.0.0 images, and the existing local
Kafka broker container. Writes a machine-readable evidence report.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATEWAY = Path(os.environ.get("GATEWAY_BIN", "/tmp/gateway-art-dl/xbits-kafka-connector-gateway"))
ZEEK_IMAGE = os.environ.get("ZEEK_IMAGE", "xbits-zeek:9.0.2")
NDPI_IMAGE = os.environ.get("NDPI_IMAGE", "xbits-ndpi:6.0.0")
RUN_DIR = Path("/run/xbits")
SOCK_DIR = RUN_DIR / "sockets"
STATUS_DIR = RUN_DIR / "status"
READY_DIR = RUN_DIR / "ready"
REPORT_PATH = Path(os.environ.get("E2E_REPORT", "/tmp/e2e-report.json"))
RUN_ID = "e2e-" + str(int(time.time()))
KAFKA_CONTAINER = os.environ.get("KAFKA_CONTAINER", "xbits-kafka-e2e")
KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "127.0.0.1:19092")
NDPI_ENV_ARGS = [
    "-e", "XBITS_NDPI_VERSION=6.0.0",
    "-e", "XBITS_NDPI_BINARY_SHA256=" + "1" * 64,
    "-e", "XBITS_NDPI_CONFIG_SHA256=" + "2" * 64,
    "-e", "XBITS_EXPORTER_BINARY_SHA256=" + "3" * 64,
    "-e", "XBITS_EXPORTER_CONFIG_SHA256=" + "4" * 64,
    "-e", "XBITS_LICENSE_MODE=self_use_nonprofit",
    "-e", "XBITS_LICENSE_SHA256=" + "5" * 64,
    "-e", "XBITS_RISK_BITMAP_VERSION=ndpi-6.0-59bit",
    "-e", "XBITS_MODEL_VERSION=ndpi-6.0-review",
]
ZEEK_UID = 1002
NDPI_UID = 1003
SIDEBAND_UID = 1000
_GID_CACHE: dict[tuple[str, str], int] = {}
PROBE_ID = "probe-e2e-01"
IFACE = "eth0"

results: dict = {"run_id": RUN_ID, "gateway_binary": str(GATEWAY), "checks": []}


def check(name: str, cond: bool, detail: str = "") -> None:
    results["checks"].append({"name": name, "pass": bool(cond), "detail": detail})
    if not cond:
        print(f"FAIL {name}: {detail}", file=sys.stderr)
        raise AssertionError(f"{name}: {detail}")
    print(f"PASS {name}: {detail}")


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def docker_rm(name: str):
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True)


def image_gid(image: str, group: str) -> int:
    key = (image, group)
    if key in _GID_CACHE:
        return _GID_CACHE[key]
    r = run(["docker", "run", "--rm", "--entrypoint", "getent", image, "group", group])
    fields = r.stdout.strip().split(":")
    if r.returncode != 0 or len(fields) < 3:
        raise RuntimeError(f"cannot resolve group {group} in {image}: {r.stdout} {r.stderr}")
    gid = int(fields[2])
    _GID_CACHE[key] = gid
    return gid


def zeek_user_args() -> list[str]:
    gid = image_gid(ZEEK_IMAGE, "xbits-io-zeek")
    status_gid = image_gid(ZEEK_IMAGE, "xbits")
    return ["--user", f"{ZEEK_UID}:{gid}", "--group-add", str(status_gid)]


def ndpi_user_args() -> list[str]:
    gid = image_gid(NDPI_IMAGE, "xbits-io-ndpi")
    status_gid = image_gid(NDPI_IMAGE, "xbits")
    return ["--user", f"{NDPI_UID}:{gid}", "--group-add", str(status_gid)]


# --- pcap generation -------------------------------------------------------
def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _eth(payload: bytes) -> bytes:
    return bytes.fromhex("020000000002020000000001") + struct.pack("!H", 0x0800) + payload


def _ip4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    c = _csum(hdr)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, proto, c,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def _tcp(src, dst, sp, dp, seq, ack, flags, payload=b"") -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0, 6, len(hdr) + len(payload))
    c = _csum(pseudo + hdr + payload)
    hdr = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 64240, c, 0)
    return hdr + payload


def _udp(src, dst, sp, dp, payload: bytes) -> bytes:
    hdr = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src), socket.inet_aton(dst), 0, 17, len(hdr) + len(payload))
    c = _csum(pseudo + hdr + payload)
    hdr = struct.pack("!HHHH", sp, dp, 8 + len(payload), c)
    return hdr + payload


def _pkt(t, c, s, proto, l4):
    return (t, _eth(_ip4(c, s, proto, l4)))


def _write_pcap(path: Path, pkts):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in sorted(pkts, key=lambda x: x[0]):
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)


def _tcp_session(pkts, t, c, s, cp, sp, req_parts, resp=b"", src_port_first=True):
    seqc, seqs = 1000, 5000
    src, dst, sport, dport = (c, s, cp, sp) if src_port_first else (s, c, sp, cp)
    pkts.append(_pkt(t, c, s, 6, _tcp(c, s, cp, sp, seqc, 0, 0x02)))
    pkts.append(_pkt(t + 0.001, s, c, 6, _tcp(s, c, sp, cp, seqs, seqc + 1, 0x12)))
    seqc += 1
    seqs += 1
    for i, part in enumerate(req_parts):
        pkts.append(_pkt(t + 0.002 + i * 0.001, c, s, 6, _tcp(c, s, cp, sp, seqc, seqs, 0x18, part)))
        seqc += len(part)
    if resp:
        pkts.append(_pkt(t + 0.004, s, c, 6, _tcp(s, c, sp, cp, seqs, seqc, 0x18, resp)))
        seqs += len(resp)
    pkts.append(_pkt(t + 0.006, c, s, 6, _tcp(c, s, cp, sp, seqc, seqs, 0x11)))
    seqc += 1
    pkts.append(_pkt(t + 0.007, s, c, 6, _tcp(s, c, sp, cp, seqs, seqc, 0x11)))
    seqs += 1
    pkts.append(_pkt(t + 0.008, c, s, 6, _tcp(c, s, cp, sp, seqc, seqs, 0x10)))


def generate_http_pcap(path: Path) -> dict:
    req = (b"GET /acct?access_token=review-secret-token&x=1 HTTP/1.1\r\n"
           b"Host: edge.example.test\r\n"
           b"X-Api-Key: review-api-key\r\n"
           b"X-Auth-Token: review-auth-token\r\n"
           b"X-Fold: one\r\n\tcontinued\r\n  more\r\n"
           b"Authorization: Basic dXNlcjpwYXNzd29yZA==\r\n"
           b"Cookie: session=review-cookie; sid=abcd\r\n"
           b"X-Trace: a\r\nX-Trace: b\r\n\r\n")
    resp = (b"HTTP/1.1 200 OK\r\n"
            b"Set-Cookie: sid=review-set-cookie\r\n"
            b"Content-Length: 0\r\n\r\n")
    long_val = b"A" * 1500
    req_long = (b"GET /long HTTP/1.1\r\nHost: long.example.test\r\n"
                b"X-Long: " + long_val + b"\r\n\r\n")
    resp_long = b"HTTP/1.1 204 No Content\r\n\r\n"
    t = 1797301000.0
    pkts = []
    _tcp_session(pkts, t, "10.20.0.1", "10.20.0.2", 50000, 80, [req[:90], req[90:]], resp)
    _tcp_session(pkts, t + 0.1, "10.20.0.3", "10.20.0.4", 50003, 8080, [req_long], resp_long)
    # non-HTTP TCP flow must not produce a raw HTTP frame
    _tcp_session(pkts, t + 0.2, "10.20.0.5", "10.20.0.6", 50005, 9999,
                 [b"hello not http data\r\n\r\n"])
    _write_pcap(path, pkts)
    return {"req": req, "resp": resp, "long_val": long_val}


def generate_ndpi_pcap(path: Path) -> None:
    t = 1797302000.0
    pkts = []
    # Two independent TCP connection instances with the same 5-tuple 0.5s apart.
    for offset in (0.0, 0.5):
        seqc, seqs = 1000, 5000
        tt = t + offset
        c, s, cp, sp = "10.30.0.1", "10.30.0.2", 43000, 54321
        pkts.append(_pkt(tt, c, s, 6, _tcp(c, s, cp, sp, seqc, 0, 0x02)))
        pkts.append(_pkt(tt + 0.001, s, c, 6, _tcp(s, c, sp, cp, seqs, seqc + 1, 0x12)))
        seqc += 1
        seqs += 1
        data = b"flow-data-" + str(offset).encode()
        pkts.append(_pkt(tt + 0.002, c, s, 6, _tcp(c, s, cp, sp, seqc, seqs, 0x18, data)))
        seqc += len(data)
        pkts.append(_pkt(tt + 0.003, c, s, 6, _tcp(c, s, cp, sp, seqc, seqs, 0x11)))
        seqc += 1
        pkts.append(_pkt(tt + 0.004, s, c, 6, _tcp(s, c, sp, cp, seqs, seqc, 0x11)))
        seqs += 1
        pkts.append(_pkt(tt + 0.005, c, s, 6, _tcp(c, s, cp, sp, seqc, seqs, 0x10)))
    # DNS query for a classified flow
    dns = bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001")
    pkts.append(_pkt(t + 1.0, c, s, 17, _udp(c, s, 42001, 53, dns)))
    _write_pcap(path, pkts)


# --- gateway config / helpers ---------------------------------------------
def gateway_config(checkpoint_clean: bool = True) -> dict:
    group_uids = {("zeek", "01"): ZEEK_UID, ("ndpi", "01"): NDPI_UID}

    def binding(source_id, engine, stream, schema, path, encoding, limits=None):
        instance_id = "01"
        return {
            "source_id": source_id,
            "probe_id": PROBE_ID,
            "iface": IFACE,
            "engine": engine,
            "stream": stream,
            "payload_schema_version": schema,
            "instance_id": instance_id,
            "capture_point_id": "cp-e2e-01",
            "run_id": RUN_ID,
            "framing": "length_prefix_u32be",
            "socket_path": str(path),
            "peer_uid": group_uids[(engine, instance_id)],
            "payload_encoding": encoding,
            "limits": limits or {"max_payload_bytes": 8388608, "max_frame_bytes": 33554432},
        }

    return {
        "schema_version": 1,
        "probe_id": PROBE_ID,
        "iface": IFACE,
        "socket_dir": str(SOCK_DIR),
        "ready_root": str(RUN_DIR),
        "checkpoint_root": str(RUN_DIR),
        "require_tmpfs": True,
        "initial_epoch": 1,
        "sideband_socket": str(RUN_DIR / "sideband" / "capture-attest.sock"),
        "sideband_uid": SIDEBAND_UID,
        "sideband_window_ms": 50,
        "recorder_instance_id": "rec-01",
        "gateway_instance_id": "gw-e2e",
        "gateway_capture_point_id": "cp-e2e-01",
        "control_metric_interval_ms": 0,
        "queue_limits": {"zeek": {"max_bytes": 16777216, "max_items": 8192},
                         "ndpi": {"max_bytes": 4194304, "max_items": 2048}},
        "kafka": {"brokers": [KAFKA_BOOTSTRAP]},
        "bindings": [
            binding("zeek-meta", "zeek", "meta", "zeek.json.v9", SOCK_DIR / "zeek-01-meta.sock", "json"),
            binding("zeek-weird", "zeek", "weird", "zeek.json.v9", SOCK_DIR / "zeek-01-weird.sock", "json"),
            binding("zeek-raw", "zeek", "raw", "zeek.raw.v9", SOCK_DIR / "zeek-01-raw.sock", "raw_base64"),
            binding("ndpi-hint", "ndpi", "hint", "ndpi.json.v6", SOCK_DIR / "ndpi-01-hint.sock", "json"),
        ],
    }


def zeek_conf(instance_id: str = "01", max_items: int = 8192, max_bytes: int = 16777216) -> dict:
    return {
        "schema": "xbits.zeek.logwriter.config.v1",
        "probe_id": PROBE_ID,
        "iface": IFACE,
        "instance_id": instance_id,
        "capture_point_id": "cp-e2e-01",
        "socket_dir": str(SOCK_DIR),
        "stream_map": {"weird": "weird", "xbits_http_raw": "raw", "*": "meta"},
        "queue": {"max_bytes": max_bytes, "max_items": max_items},
        "status_socket_path": str(STATUS_DIR / f"zeek-{instance_id}.sock"),
        "gateway_uid": 0,
    }


def clean_runtime():
    for d in (SOCK_DIR, STATUS_DIR, READY_DIR):
        d.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        os.chown(STATUS_DIR, -1, image_gid(ZEEK_IMAGE, "xbits"))
        os.chmod(STATUS_DIR, 0o775)
    for p in list(SOCK_DIR.glob("zeek-*.sock")) + list(SOCK_DIR.glob("ndpi-*.sock")):
        p.unlink(missing_ok=True)
    for p in list(STATUS_DIR.glob("zeek-*.sock")) + list(STATUS_DIR.glob("ndpi-*.sock")):
        p.unlink(missing_ok=True)
    for p in READY_DIR.glob("*.ready"):
        p.unlink(missing_ok=True)
    for p in [RUN_DIR / "zeek", RUN_DIR / "ndpi", RUN_DIR / "gateway"]:
        shutil.rmtree(p, ignore_errors=True)


def wait_for(predicate, timeout=10.0, interval=0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if predicate():
                return True
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            pass
        time.sleep(interval)
    return False


def stat_socket(path: str) -> dict:
    st = os.stat(path)
    import grp, pwd
    return {"mode": oct(st.st_mode & 0o777), "uid": st.st_uid, "gid": st.st_gid,
            "group": grp.getgrgid(st.st_gid).gr_name}


def query_status(path: str) -> dict:
    last_error = None
    for attempt in range(5):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(2)
        try:
            s.connect(path)
            s.sendall(b"{}\n")
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
            s.close()
            return json.loads(data.decode())
        except (OSError, json.JSONDecodeError) as exc:
            last_error = exc
            s.close()
            time.sleep(0.05)
    raise last_error


def validate_status(status: dict, source: str) -> dict:
    assert status["schema"] == "xbits.source_status.v1"
    assert status["source"] == source
    summary = {}
    for name, s in status["streams"].items():
        reasons = s["dropped_by_reason"]
        assert sum(reasons.values()) == s["dropped_total"], (name, reasons, s["dropped_total"])
        offered = s.get("offered_total", s.get("flows_seen"))
        assert offered is not None, (name, s)
        assert offered >= s["sent_total"] + s["dropped_total"] + s["queue_depth"], (name, s)
        item = {k: s[k] for k in ("sent_total", "dropped_total", "dropped_by_reason", "queue_depth", "queue_bytes")}
        item["offered_total"] = offered
        if "flows_seen" in s:
            item["flows_seen"] = s["flows_seen"]
        summary[name] = item
    return summary


def kafka_consume(topic: str, timeout_ms: int = 3000) -> list[dict]:
    cmd = ["docker", "exec", KAFKA_CONTAINER, "/opt/kafka/bin/kafka-console-consumer.sh",
           "--bootstrap-server", KAFKA_BOOTSTRAP, "--topic", topic,
           "--from-beginning", "--timeout-ms", str(timeout_ms)]
    p = run(cmd, timeout=timeout_ms / 1000 + 20)
    out = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            env = json.loads(line)
        except json.JSONDecodeError:
            continue
        if env.get("keys", {}).get("run_id") == RUN_ID:
            out.append(env)
    return out


def decode_env_payload(env: dict):
    if env["payload_encoding"] == "raw_base64":
        return base64.b64decode(env["payload"])
    return env["payload"].encode("utf-8")


def verify_envelope(env: dict):
    raw = decode_env_payload(env)
    assert len(raw) == env["payload_bytes"], env
    assert hashlib.sha256(raw).hexdigest() == env["payload_sha256"], env
    assert env["keys"]["engine_instance_id"] == "01"
    return raw


def main() -> int:
    if not GATEWAY.is_file():
        print(f"gateway artifact missing: {GATEWAY}", file=sys.stderr)
        return 2
    results["gateway_binary_sha256"] = hashlib.sha256(GATEWAY.read_bytes()).hexdigest()
    results["images"] = {}
    for tag in (ZEEK_IMAGE, NDPI_IMAGE):
        info = run(["docker", "image", "inspect", "--format", "{{.Id}}", tag]).stdout.strip()
        results["images"][tag] = info

    tmp = Path(tempfile.mkdtemp(prefix="xbits-e2e-"))
    clean_runtime()
    for name in ("e2e-zeek-live", "e2e-zeek-backpressure", "e2e-zeek-disconnect", "e2e-ndpi-live"):
        docker_rm(name)

    cfg = gateway_config()
    cfg_path = tmp / "gateway.json"
    cfg_path.write_text(json.dumps(cfg, indent=2))
    # Gateway config validation negatives (artifact check-config, no local build).
    neg = json.loads(json.dumps(cfg))
    neg["bindings"][0]["socket_path"] = "/tmp/outside.sock"
    neg_path = tmp / "gateway-neg.json"
    neg_path.write_text(json.dumps(neg))
    r = run([str(GATEWAY), "-config", str(neg_path), "-check-config"])
    check("gateway_negative_socket_outside_socket_dir", r.returncode != 0, (r.stderr or r.stdout).strip())
    for name, mutate, needle in (
        ("same_group_different_uid", lambda c: c["bindings"][1].__setitem__("peer_uid", NDPI_UID + 1000), "peer_uid"),
        ("cross_group_shared_uid", lambda c: c["bindings"][3].__setitem__("peer_uid", ZEEK_UID), "peer_uid"),
        ("sideband_matches_engine_uid", lambda c: c.__setitem__("sideband_uid", ZEEK_UID), "sideband_uid"),
        ("zero_peer_uid", lambda c: c["bindings"][0].__setitem__("peer_uid", 0), "peer_uid"),
    ):
        bad_cfg = json.loads(json.dumps(cfg))
        mutate(bad_cfg)
        bad_path = tmp / f"gateway-neg-{name}.json"
        bad_path.write_text(json.dumps(bad_cfg))
        r = run([str(GATEWAY), "-config", str(bad_path), "-check-config"])
        out = (r.stderr or r.stdout).strip()
        check(f"gateway_negative_{name}", r.returncode != 0 and needle in out, out)
    r = run([str(GATEWAY), "-config", str(cfg_path), "-check-config"])
    check("gateway_config_valid", r.returncode == 0, (r.stderr or r.stdout).strip())

    # Start gateway with Kafka broker (prebuilt artifact, never compiled locally).
    gw_log = tmp / "gateway.log"
    gw_fh = open(gw_log, "w")
    gw = subprocess.Popen([str(GATEWAY), "-config", str(cfg_path)], stdout=gw_fh, stderr=subprocess.STDOUT)
    try:
        ok = wait_for(lambda: all((READY_DIR / f"zeek-01-{s}.ready").exists() for s in ("meta", "weird", "raw"))
                      and (READY_DIR / "ndpi-01-hint.ready").exists(), timeout=10)
        check("gateway_ready_files", ok, str(list(READY_DIR.glob("*.ready"))))
        for path in (SOCK_DIR / "zeek-01-meta.sock", SOCK_DIR / "zeek-01-weird.sock",
                     SOCK_DIR / "zeek-01-raw.sock", SOCK_DIR / "ndpi-01-hint.sock"):
            st = os.stat(path)
            check(f"socket_mode_0660_{path.name}", (st.st_mode & 0o777) == 0o660, oct(st.st_mode & 0o777))
        if os.geteuid() == 0:
            for binding in cfg["bindings"]:
                socket_path = Path(binding["socket_path"])
                if not socket_path.exists():
                    continue
                if binding["engine"] == "zeek":
                    gid = image_gid(ZEEK_IMAGE, "xbits-io-zeek")
                else:
                    gid = image_gid(NDPI_IMAGE, "xbits-io-ndpi")
                os.chown(socket_path, -1, gid)

        # ---- positive HTTP raw/structured/weird E2E via gateway + Kafka ----
        http_pcap = tmp / "http-e2e.pcap"
        expected = generate_http_pcap(http_pcap)
        zconf = tmp / "zeek-plugin.conf"
        zconf.write_text(json.dumps(zeek_conf()))
        r = run([
            "docker", "run", "--rm", "--network", "none",
            *zeek_user_args(),
            "--entrypoint", "bash",
            "-v", f"{RUN_DIR}:{RUN_DIR}",
            "-v", f"{zconf}:/etc/xbits/zeek-plugin.conf:ro",
            "-v", f"{http_pcap}:/pcap/http-e2e.pcap:ro",
            ZEEK_IMAGE, "-lc",
            "mkdir -p /tmp/zrun && cd /tmp/zrun && zeek -C -r /pcap/http-e2e.pcap; rc=$?; "
            "test -z \"$(ls -A /tmp/zrun)\" && echo NO_LOCAL_LOGS; exit $rc",
        ])
        check("zeek_http_e2e_run", r.returncode == 0 and "NO_LOCAL_LOGS" in r.stdout,
              (r.stdout + r.stderr)[-1000:])
        time.sleep(0.5)
        meta_env = [e for e in kafka_consume("xbits.zeek.meta") if e["stream"] in ("meta", "weird")]
        raw_env = kafka_consume("xbits.raw.zeek")
        check("gateway_admitted_meta_weird", len(meta_env) >= 2, f"count={len(meta_env)}")
        check("gateway_admitted_raw", len(raw_env) == 4, f"count={len(raw_env)}")
        raw_payloads = [verify_envelope(e) for e in raw_env]
        check("raw_request_block_byte_fidelity", expected["req"] in raw_payloads,
              f"request bytes present; lens={[len(x) for x in raw_payloads]}")
        check("raw_response_block_byte_fidelity", expected["resp"] in raw_payloads,
              f"response bytes present; lens={[len(x) for x in raw_payloads]}")
        check("raw_folded_continuation_preserved",
              any(b"X-Fold: one\r\n\tcontinued\r\n  more\r\n" in x for x in raw_payloads),
              "folded CRLF/tab exact")
        check("raw_credentials_present_only_in_raw",
              any(b"X-Auth-Token: review-auth-token" in x for x in raw_payloads) and
              any(b"Set-Cookie: sid=review-set-cookie" in x for x in raw_payloads),
              "raw carries request and response credentials")
        check("raw_no_non_http_block", all(b"hello not http" not in x for x in raw_payloads),
              "non-HTTP TCP not emitted as raw")
        check("raw_long_header_block_exact",
              any(x.startswith(b"GET /long HTTP/1.1\r\n") and expected["long_val"] in x for x in raw_payloads),
              "long header bytes exact")

        structured = []
        weird_records = []
        for env in meta_env:
            payload = verify_envelope(env).decode("utf-8")
            obj = json.loads(payload)
            if env["stream"] == "weird":
                weird_records.append(obj)
            elif "http" in obj and isinstance(obj["http"], dict):
                structured.append(obj)
        check("structured_http_records", len(structured) == 2, f"count={len(structured)}")
        main_rec = next(o for o in structured if o.get("uri") == "/acct")
        long_rec = next(o for o in structured if o.get("uri") == "/long")
        check("structured_query_token_stripped", "access_token" not in json.dumps(main_rec), main_rec.get("uri"))
        check("structured_original_header_case",
              [h["name"] for h in main_rec["http"]["request_headers"]] == ["Host", "X-Fold", "X-Trace", "X-Trace"],
              str([h["name"] for h in main_rec["http"]["request_headers"]]))
        check("structured_duplicate_headers_preserved",
              [h["value"] for h in main_rec["http"]["request_headers"] if h["name"] == "X-Trace"] == ["a", "b"],
              "duplicate X-Trace retained")
        check("structured_auth_metadata",
              main_rec["http"]["auth"] == {"scheme": "Basic", "username": "user", "realm": None,
                                            "session_id": None, "cookie_names": ["session", "sid"]},
              json.dumps(main_rec["http"]["auth"]))
        check("structured_raw_ref_present_shape",
              main_rec["http"]["raw_ref"]["state"] == "present" and
              main_rec["http"]["raw_ref"]["sensitivity"] == "restricted_raw" and
              main_rec["http"]["raw_ref"]["line_range"][0] == 1,
              json.dumps(main_rec["http"]["raw_ref"]))
        check("structured_per_header_truncation",
              long_rec["http"]["request_headers"][1]["truncated"] is True and
              long_rec["http"]["request_headers"][1]["truncation_reason"] == "max_header_value_bytes",
              json.dumps(long_rec["http"]["request_headers"][1])[:200])
        meta_blob = "\n".join(json.dumps(e) for e in meta_env)
        for secret in ("review-api-key", "review-auth-token", "review-cookie",
                       "review-set-cookie", "dXNlcjpwYXNzd29yZA==", "access_token"):
            check(f"structured_no_credential_{secret[:12]}", secret not in meta_blob, "absent from meta/weird envelopes")
        check("default_http_log_not_in_meta",
              not any("review.example" in json.dumps(o) or o.get("uri", "").startswith("/acct") for o in [json.loads(verify_envelope(e)) for e in meta_env if e["stream"] == "meta" and "method" in json.loads(verify_envelope(e)) and "http" not in json.loads(verify_envelope(e))]),
              "no default http.log record with leaked uri/username")

        # ---- nDPI flow identity / reuse / restart / giveup consistency ----
        ndpi_pcap = tmp / "ndpi-e2e.pcap"
        generate_ndpi_pcap(ndpi_pcap)
        for run_idx in (1, 2):
            r = run([
                "docker", "run", "--rm", "--network", "none",
                *ndpi_user_args(),
                "--entrypoint", "xbits-ndpi-exporter",
                "-v", f"{RUN_DIR}:{RUN_DIR}",
                "-v", f"{ndpi_pcap}:/data/ndpi.pcap:ro",
                *NDPI_ENV_ARGS,
                NDPI_IMAGE, "--gateway-uid", "0", "--pcap", "/data/ndpi.pcap",
            ])
            check(f"ndpi_e2e_run_{run_idx}", r.returncode == 0, (r.stderr or r.stdout)[-500:])
            time.sleep(0.3)
        hint_env = kafka_consume("xbits.ndpi.hint", timeout_ms=4000)
        hints = []
        for env in hint_env:
            payload = verify_envelope(env).decode("utf-8")
            hints.append(json.loads(payload))
        check("ndpi_hints_admitted", len(hints) >= 6, f"count={len(hints)}")
        epochs = {}
        for h in hints:
            epochs.setdefault(h["epoch"], []).append(h)
            app = h["ndpi"]["application"]
            conf = h["ndpi"]["confidence"]
            code = h["ndpi"]["confidence_code"]
            if app == "Unknown":
                assert conf == "unknown" and code == 0, h
            if conf == "unknown":
                assert app == "Unknown" and code == 0, h
            if conf != "unknown":
                assert app != "Unknown", h
        check("ndpi_giveup_confidence_consistency", True, f"epochs={sorted(epochs)} hints={len(hints)}")
        check("ndpi_restart_epoch_disambiguation", len(epochs) >= 2,
              f"distinct epochs={list(epochs)}")
        reuse_flow_ids = set()
        for h in hints:
            if h["src_ip"] == "10.30.0.1" and h["dest_ip"] == "10.30.0.2" and h["src_port"] == 43000:
                reuse_flow_ids.add((h["epoch"], h["flow_id"]))
        per_epoch = {}
        for ep, fid in reuse_flow_ids:
            per_epoch.setdefault(ep, set()).add(fid)
        check("ndpi_tcp_5tuple_reuse_not_merged",
              all(len(ids) == 2 for ids in per_epoch.values()) and len(per_epoch) >= 2,
              f"same 5-tuple distinct flow_ids per epoch: {per_epoch}")

        # ---- B7 config validation negatives (actual images) ----
        bad = zeek_conf()
        bad["instance_id"] = "zeek-01"
        bad["status_socket_path"] = str(STATUS_DIR / "zeek-zeek-01.sock")
        bad_path = tmp / "zeek-bad.json"
        bad_path.write_text(json.dumps(bad))
        r = run(["docker", "run", "--rm", "--network", "none", *zeek_user_args(),
                 "--entrypoint", "bash",
                 "-v", f"{RUN_DIR}:{RUN_DIR}", "-v", f"{bad_path}:/etc/xbits/zeek-plugin.conf:ro",
                 "-v", f"{http_pcap}:/pcap/p.pcap:ro", ZEEK_IMAGE, "-lc",
                 "cd /tmp && zeek -C -r /pcap/p.pcap 2>&1 | grep -q 'engine prefix'"])
        check("zeek_config_rejects_engine_prefix", r.returncode == 0, (r.stdout + r.stderr)[-500:])
        bad = zeek_conf(); bad["socket_dir"] = "/tmp/sockets"
        bad_path.write_text(json.dumps(bad))
        r = run(["docker", "run", "--rm", "--network", "none", *zeek_user_args(),
                 "--entrypoint", "bash",
                 "-v", f"{RUN_DIR}:{RUN_DIR}", "-v", f"{bad_path}:/etc/xbits/zeek-plugin.conf:ro",
                 "-v", f"{http_pcap}:/pcap/p.pcap:ro", ZEEK_IMAGE, "-lc",
                 "cd /tmp && zeek -C -r /pcap/p.pcap 2>&1 | grep -q 'socket_dir must be exactly'"])
        check("zeek_config_rejects_nonfixed_socket_dir", r.returncode == 0, (r.stdout + r.stderr)[-500:])
        # nDPI negatives
        ndpi_tests = [
            (["--instance-id", "ndpi-01", "--gateway-uid", "0", "--pcap", "/data/ndpi.pcap"], "engine prefix"),
            (["--instance-id", "01", "--socket-dir", "/tmp/sockets", "--gateway-uid", "0", "--pcap", "/data/ndpi.pcap"], "socket_dir must be exactly"),
            (["--instance-id", "01", "--status-socket-path", "/tmp/x.sock", "--gateway-uid", "0", "--pcap", "/data/ndpi.pcap"], "status_socket_path must be exactly"),
        ]
        for idx, (args, needle) in enumerate(ndpi_tests):
            r = run(["docker", "run", "--rm", "--network", "none", *ndpi_user_args(),
                     "--entrypoint", "xbits-ndpi-exporter",
                     "-v", f"{RUN_DIR}:{RUN_DIR}", "-v", f"{ndpi_pcap}:/data/ndpi.pcap:ro",
                     *NDPI_ENV_ARGS, NDPI_IMAGE] + args)
            check(f"ndpi_config_negative_{idx}", r.returncode != 0 and needle in (r.stderr + r.stdout),
                  (r.stderr + r.stdout).strip())

        # ---- disconnected source + live status polling + graceful SIGTERM ----
        disc_conf = tmp / "zeek-02.json"
        disc_conf.write_text(json.dumps(zeek_conf("02")))
        live_script = tmp / "live.zeek"
        live_script.write_text(
            'event net_weird(name: string, addl: string, source: string)\n\t{\n'
            '\tXbitsWeird::emit_weird_no_conn(name, F, "", addl, source);\n\t}\n'
            'event zeek_init() &priority=-10\n\t{\n'
            '\tlocal i: count = 0; while ( i < 6 ) { event net_weird("E2E_DISCONNECT", "payload", "E2E"); ++i; }\n\t}\n')
        docker_rm("e2e-zeek-disconnect")
        r = run(["docker", "run", "-d", "--name", "e2e-zeek-disconnect", "--network", "none",
                 "--cap-add", "NET_RAW", *zeek_user_args(),
                 "--entrypoint", "bash", "-v", f"{RUN_DIR}:{RUN_DIR}",
                 "-v", f"{disc_conf}:/etc/xbits/zeek-plugin.conf:ro",
                 "-v", f"{live_script}:/live.zeek:ro", ZEEK_IMAGE,
                 "-lc", "cd /tmp && exec zeek -i lo /live.zeek"])
        check("zeek_disconnect_live_started", r.returncode == 0, r.stderr)
        ok = wait_for(lambda: (STATUS_DIR / "zeek-02.sock").exists(), timeout=8)
        check("zeek_status_socket_created", ok, str(STATUS_DIR / "zeek-02.sock"))
        # group/mode inside container
        r = run(["docker", "exec", "e2e-zeek-disconnect", "stat", "-c", "%a %g",
                 "/run/xbits/status/zeek-02.sock"])
        want_status = f"660 {image_gid(ZEEK_IMAGE, 'xbits')}"
        check("zeek_status_socket_mode_group", r.stdout.strip() == want_status, r.stdout.strip())
        ok = wait_for(lambda: query_status(str(STATUS_DIR / "zeek-02.sock"))["streams"]["weird"]["dropped_by_reason"]["disconnected"] > 0,
                      timeout=6)
        st = validate_status(query_status(str(STATUS_DIR / "zeek-02.sock")), "zeek")
        check("zeek_disconnect_tail_drop_counted", st["weird"]["dropped_by_reason"]["disconnected"] > 0,
              json.dumps(st["weird"]))
        # graceful stop: SIGTERM exits 0, not 137
        r = run(["docker", "kill", "-s", "TERM", "e2e-zeek-disconnect"])
        r = run(["docker", "wait", "e2e-zeek-disconnect"])
        check("zeek_graceful_stop_sigterm_exit0", r.stdout.strip() == "0", f"docker wait rc={r.stdout.strip()}")
        r = run(["docker", "logs", "e2e-zeek-disconnect"])
        check("zeek_graceful_stop_no_137", "docker_rc:137" not in (r.stdout + r.stderr), "no SIGKILL marker")
        docker_rm("e2e-zeek-disconnect")

        # ---- backpressure / queue_full with blocking listener ----
        bp_conf = tmp / "zeek-03.json"
        bp_conf.write_text(json.dumps(zeek_conf("03", max_items=2, max_bytes=1024)))
        bp_sock = SOCK_DIR / "zeek-03-weird.sock"
        try:
            bp_sock.unlink(missing_ok=True)
        except OSError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(bp_sock))
        os.chmod(bp_sock, 0o660)
        if os.geteuid() == 0:
            os.chown(bp_sock, -1, image_gid(ZEEK_IMAGE, "xbits-io-zeek"))
        srv.listen(1)
        accepted = []
        srv.settimeout(0.5)
        bp_script = tmp / "bp.zeek"
        bp_script.write_text(
            'event net_weird(name: string, addl: string, source: string)\n\t{\n'
            '\tXbitsWeird::emit_weird_no_conn(name, F, "", addl, source);\n\t}\n'
            'event zeek_init() &priority=-10\n\t{\n'
            '\tlocal i: count = 0; while ( i < 250 ) { event net_weird("E2E_BP", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "E2E"); ++i; }\n\t}\n')
        r = run(["docker", "run", "-d", "--name", "e2e-zeek-backpressure", "--network", "none",
                 "--cap-add", "NET_RAW", *zeek_user_args(),
                 "--entrypoint", "bash", "-v", f"{RUN_DIR}:{RUN_DIR}",
                 "-v", f"{bp_conf}:/etc/xbits/zeek-plugin.conf:ro",
                 "-v", f"{bp_script}:/bp.zeek:ro", ZEEK_IMAGE,
                 "-lc", "cd /tmp && exec zeek -i lo /bp.zeek"])
        check("zeek_backpressure_started", r.returncode == 0, r.stderr)
        # accept but never read -> kernel buffer + bounded queue fill
        deadline = time.time() + 5
        conn = None
        while time.time() < deadline:
            try:
                conn, _ = srv.accept()
                break
            except socket.timeout:
                continue
        check("backpressure_listener_accepted", conn is not None, "accepted source connection")
        ok = wait_for(lambda: (STATUS_DIR / "zeek-03.sock").exists(), timeout=6)
        bp_status = None
        if ok:
            for _ in range(80):
                bp_status = validate_status(query_status(str(STATUS_DIR / "zeek-03.sock")), "zeek")
                if bp_status["weird"]["dropped_by_reason"]["queue_full"] > 0:
                    break
                time.sleep(0.05)
        check("zeek_backpressure_queue_full_counted",
              bp_status is not None and bp_status["weird"]["dropped_by_reason"]["queue_full"] > 0,
              json.dumps(bp_status["weird"]) if bp_status else "no status")
        run(["docker", "kill", "-s", "TERM", "e2e-zeek-backpressure"])
        r = run(["docker", "wait", "e2e-zeek-backpressure"])
        check("zeek_backpressure_graceful_stop", r.stdout.strip() == "0", r.stdout.strip())
        docker_rm("e2e-zeek-backpressure")
        if conn:
            conn.close()
        srv.close()
        bp_sock.unlink(missing_ok=True)

        # ---- oversize frame rejected before admission (gateway ingress) ----
        cp_before = json.loads((RUN_DIR / "zeek" / "01" / "meta.json").read_text())
        oversize_code = (
            "import socket,struct,sys\n"
            "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
            "s.connect(sys.argv[1])\n"
            "s.sendall(struct.pack('>I', 8388609))\n"
            "try:\n    s.recv(16)\nexcept Exception:\n    pass\n"
            "s.close()\n"
        )
        if os.geteuid() == 0:
            def drop_to_zeek():
                os.setgroups([image_gid(ZEEK_IMAGE, "xbits")])
                os.setgid(image_gid(ZEEK_IMAGE, "xbits-io-zeek"))
                os.setuid(ZEEK_UID)
            subprocess.run(
                [sys.executable, "-c", oversize_code, str(SOCK_DIR / "zeek-01-meta.sock")],
                preexec_fn=drop_to_zeek, capture_output=True, text=True,
            )
        else:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(str(SOCK_DIR / "zeek-01-meta.sock"))
            s.sendall(struct.pack(">I", 8388609))
            try:
                s.recv(16)
            except Exception:
                pass
            s.close()
        time.sleep(0.2)
        cp_after = json.loads((RUN_DIR / "zeek" / "01" / "meta.json").read_text())
        log_text = gw_log.read_text(errors="replace")
        check("gateway_oversize_rejected_without_seq",
              cp_before["last_seq"] == cp_after["last_seq"] and "oversized_frame" in log_text,
              f"seq {cp_before['last_seq']} -> {cp_after['last_seq']}")

        # ---- live status polling + graceful SIGTERM for ndpi exporter ----
        ndpi_live = tmp / "ndpi-run.pcap"
        generate_ndpi_pcap(ndpi_live)
        r = run(["docker", "run", "-d", "--name", "e2e-ndpi-live", "--network", "none",
                 *ndpi_user_args(),
                 "--entrypoint", "xbits-ndpi-exporter",
                 "-v", f"{RUN_DIR}:{RUN_DIR}", "-v", f"{ndpi_live}:/data/n.pcap:ro",
                 *NDPI_ENV_ARGS,
                 NDPI_IMAGE, "--gateway-uid", "0", "--pcap", "/data/n.pcap", "--hold-seconds", "30"])
        check("ndpi_live_started", r.returncode == 0, r.stderr)
        ok = wait_for(lambda: (STATUS_DIR / "ndpi-01.sock").exists(), timeout=8)
        check("ndpi_status_socket_created", ok, str(STATUS_DIR / "ndpi-01.sock"))
        r = run(["docker", "exec", "e2e-ndpi-live", "stat", "-c", "%a %g",
                 "/run/xbits/status/ndpi-01.sock"])
        want_status = f"660 {image_gid(NDPI_IMAGE, 'xbits')}"
        check("ndpi_status_socket_mode_group", r.stdout.strip() == want_status, r.stdout.strip())
        ok = wait_for(lambda: query_status(str(STATUS_DIR / "ndpi-01.sock"))["streams"]["hint"]["sent_total"] > 0, timeout=8)
        nst = validate_status(query_status(str(STATUS_DIR / "ndpi-01.sock")), "ndpi")
        check("ndpi_status_polling_shape", nst["hint"]["sent_total"] > 0 and nst["hint"]["queue_depth"] == 0,
              json.dumps(nst["hint"]))
        run(["docker", "kill", "-s", "TERM", "e2e-ndpi-live"])
        r = run(["docker", "wait", "e2e-ndpi-live"])
        check("ndpi_graceful_stop_sigterm_exit0", r.stdout.strip() == "0", r.stdout.strip())
        docker_rm("e2e-ndpi-live")

        # ---- B5 four-state raw_ref helper shape (Zeek script unit check) ----
        rr_script = tmp / "rawref.zeek"
        rr_script.write_text(
            'event zeek_init() {\n'
            '\tprint XbitsHttpStructured::raw_ref_object("r1", "present", 1, 3, T, "");\n'
            '\tprint XbitsHttpStructured::raw_ref_object("r1", "purged", 1, 3, T, "proof-1");\n'
            '\tprint XbitsHttpStructured::raw_ref_object("r1", "missing", 1, 3, T, "");\n'
            '\tprint XbitsHttpStructured::raw_ref_object("", "not_observed", 1, 3, F, "");\n'
            '\tprint XbitsHttpStructured::raw_ref_object("r1", "rotated", 1, 3, F, "");\n'
            '}\n')
        r = run(["docker", "run", "--rm", "--network", "none",
                 "-v", f"{rr_script}:/rawref.zeek:ro", ZEEK_IMAGE,
                 "-e", "@load site/xbits-http-structured", "/rawref.zeek"])
        rr_lines = [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
        check("raw_ref_four_state_objects",
              len(rr_lines) == 5 and rr_lines[0]["state"] == "present" and rr_lines[0]["sensitivity"] == "restricted_raw"
              and rr_lines[1]["state"] == "purged" and rr_lines[1]["deletion_proof_ref"] == "proof-1"
              and rr_lines[2]["state"] == "missing" and rr_lines[3]["state"] == "not_observed"
              and rr_lines[4]["state"] == "not_observed",
              json.dumps(rr_lines))

        # Gateway graceful stop SIGTERM exit 0 and ready cleanup.
        gw.send_signal(signal.SIGTERM)
        gw_rc = gw.wait(timeout=10)
        check("gateway_graceful_stop_exit0", gw_rc == 0, f"rc={gw_rc}")
        check("gateway_ready_files_removed", not list(READY_DIR.glob("zeek-01-*.ready")) and
              not (READY_DIR / "ndpi-01-hint.ready").exists(), "ready markers removed")
        results["gateway_log_tail"] = gw_log.read_text(errors="replace")[-2000:]
    finally:
        if gw.poll() is None:
            gw.terminate()
            try:
                gw.wait(timeout=5)
            except subprocess.TimeoutExpired:
                gw.kill()
        gw_fh.close()
        for name in ("e2e-zeek-live", "e2e-zeek-backpressure", "e2e-zeek-disconnect", "e2e-ndpi-live"):
            docker_rm(name)

    results["status"] = "pass"
    results["checks_count"] = len(results["checks"])
    REPORT_PATH.write_text(json.dumps(results, indent=2))
    print(f"E2E matrix PASS: {results['checks_count']} checks; report={REPORT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
