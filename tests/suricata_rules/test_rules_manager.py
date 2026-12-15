from __future__ import annotations

import csv
import dataclasses
import io
import json
import os
import shutil
import socket
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from .support import (
    copy_package,
    make_synthetic,
    read_json,
    rewrite_checksums,
    write_json,
)

import rules_manager
from rules_manager import (
    ReferenceMetadata,
    RulesManager,
    RulesManagerError,
    SuricatascController,
    VerifiedRelease,
    validate_ruleset_stats,
)
from ruleset_common import sha256_file
from ruleset_verifier import verify_ruleset


class RecordingController:
    def __init__(self, *, fail_calls: set[int] | None = None) -> None:
        self.calls: list[int] = []
        self.fail_calls = fail_calls or set()

    def reload_and_verify(self, expected_rule_count: int) -> list[dict[str, int]]:
        call_number = len(self.calls)
        self.calls.append(expected_rule_count)
        if call_number in self.fail_calls:
            raise RulesManagerError(f"injected reload failure on call {call_number}")
        return [
            {
                "tenant_id": 0,
                "rules_loaded": expected_rule_count,
                "rules_failed": 0,
                "rules_skipped": 0,
            }
        ]


def make_release(root: Path, version: str) -> tuple[Path, ReferenceMetadata, Path]:
    fixture = make_synthetic(
        root,
        baseline_mutator=lambda baseline: baseline.__setitem__(
            "ruleset_version", version
        ),
    )
    package = fixture.build("package")
    reference = ReferenceMetadata(
        fixture.baseline_path,
        fixture.policy_path,
        fixture.mapping_path,
    )
    return package, reference, fixture.tarball_path


def make_tar_gz(
    entries: list[tuple[str, str, bytes | str | None]],
    destination: Path,
) -> Path:
    with tarfile.open(destination, mode="w:gz") as archive:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            info.mtime = 0
            if kind == "file":
                assert isinstance(payload, bytes)
                info.size = len(payload)
                info.mode = 0o644
                archive.addfile(info, io.BytesIO(payload))
            elif kind == "symlink":
                assert isinstance(payload, str)
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                archive.addfile(info)
            elif kind == "hardlink":
                assert isinstance(payload, str)
                info.type = tarfile.LNKTYPE
                info.linkname = payload
                archive.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                archive.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                raise AssertionError(kind)
    return destination


class RulesManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="xbits-rules-manager-test-")
        self.root = Path(self._temporary.name)
        self.package, self.reference, _ = make_release(self.root / "fixture-a", "et-open-test-a")
        self.manager = RulesManager(self.root / "rules-a", reference=self.reference)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_bootstrap_is_idempotent_and_freezes_snapshot(self) -> None:
        result = self.manager.bootstrap(self.package)
        self.assertEqual("seeded", result["status"])
        self.assertTrue(result["changed"])
        self.assertFalse(result["live_verified"])

        release_dir = Path(result["release_path"])
        self.assertEqual(self.manager.current_link.resolve(), release_dir.resolve())
        for path in release_dir.rglob("*"):
            mode = stat.S_IMODE(path.lstat().st_mode)
            self.assertEqual(mode & 0o222, 0, f"writable snapshot path: {path}")
        self.assertEqual(
            os.readlink(self.manager.current_link),
            f"releases/{result['ruleset_sha256']}",
        )

        snapshot = read_json(self.manager.snapshot_path)
        self.assertEqual(snapshot["schema"], "xbits.ruleset-snapshot.v1")
        self.assertEqual(snapshot["status"], "seeded")
        self.assertEqual(snapshot["ruleset_version"], result["ruleset_version"])
        self.assertEqual(snapshot["ruleset_sha256"], result["ruleset_sha256"])
        self.assertEqual(len(snapshot["rules"]), 4)
        self.assertEqual(snapshot["protected_rules"], [])
        self.assertEqual(snapshot["rule_groups"], [])

        again = self.manager.bootstrap(self.package)
        self.assertEqual("seeded", again["status"])
        self.assertFalse(again["changed"])
        self.assertEqual(result["generation"], again["generation"])
        self.assertEqual([], list(self.manager.root.glob(".staging-*")))

    def test_install_promotes_and_binds_s1_snapshot(self) -> None:
        controller = RecordingController()
        result = self.manager.install(self.package, controller=controller)
        self.assertEqual("active", result["status"])
        self.assertTrue(result["live_verified"])
        self.assertEqual(controller.calls, [4])
        self.assertEqual(
            result["live_stats"],
            [
                {
                    "tenant_id": 0,
                    "rules_loaded": 4,
                    "rules_failed": 0,
                    "rules_skipped": 0,
                }
            ],
        )
        self.assertEqual(self.manager.verify_current()["status"], "pass")

        unchanged = self.manager.install(self.package, controller=controller)
        self.assertFalse(unchanged["changed"])
        self.assertEqual(controller.calls, [4])

        s1_path = self.root / "s1-ruleset.json"
        bound = self.manager.bind(s1_path)
        snapshot = json.loads(s1_path.read_text(encoding="utf-8"))
        self.assertEqual(bound["ruleset_version"], result["ruleset_version"])
        self.assertEqual(bound["ruleset_sha256"], result["ruleset_sha256"])
        self.assertEqual(snapshot["status"], "active")
        self.assertEqual(snapshot["ruleset_version"], result["ruleset_version"])
        self.assertEqual(snapshot["ruleset_sha256"], result["ruleset_sha256"])
        self.assertEqual(
            [entry["sid"] for entry in snapshot["rules"]],
            [2000010, 2000011, 2000012, 2000013],
        )

        with self.assertRaisesRegex(RulesManagerError, "outside the managed rules root"):
            self.manager.bind(self.manager.root / "bad-snapshot.json")

    def test_archive_links_traversal_duplicates_and_special_files_are_rejected(self) -> None:
        cases = {
            "symlink": [("xbits.rules", "symlink", "/etc/passwd")],
            "hardlink": [
                ("real.rules", "file", b"x"),
                ("linked.rules", "hardlink", "real.rules"),
            ],
            "parent-traversal": [("../escape.rules", "file", b"x")],
            "absolute": [("/tmp/escape.rules", "file", b"x")],
            "duplicate": [
                ("duplicate.rules", "file", b"a"),
                ("duplicate.rules", "file", b"b"),
            ],
            "path-collision": [
                ("rules/foo", "file", b"a"),
                ("rules/foo/bar.rules", "file", b"b"),
            ],
            "fifo": [("pipe.rules", "fifo", None)],
        }
        for name, entries in cases.items():
            with self.subTest(name=name):
                archive_path = make_tar_gz(
                    entries, self.root / f"unsafe-{name}.tar.gz"
                )
                with self.assertRaises(RulesManagerError):
                    self.manager.verify_source(archive_path)

        with_symlink = copy_package(self.package, self.root / "dir-with-symlink")
        os.symlink("/etc/passwd", with_symlink / "linked-file")
        with self.assertRaisesRegex(RulesManagerError, "symlink"):
            self.manager.bootstrap(with_symlink)

        source_link = self.root / "package-link"
        os.symlink(self.package, source_link)
        with self.assertRaisesRegex(RulesManagerError, "must not be a symlink"):
            self.manager.bootstrap(source_link)

        overlapping_root = RulesManager(self.root / "overlap" / "rules", reference=self.reference)
        (self.root / "overlap").mkdir(parents=True, exist_ok=True)
        with self.assertRaisesRegex(RulesManagerError, "must not overlap"):
            overlapping_root.bootstrap(self.root)

    def test_sha_identity_and_tamper_rejections_leave_no_staging_or_current(self) -> None:
        with self.assertRaisesRegex(RulesManagerError, "expected ruleset_version"):
            self.manager.bootstrap(self.package, expected_version="not-the-version")
        with self.assertRaisesRegex(RulesManagerError, "expected ruleset_sha256"):
            self.manager.bootstrap(self.package, expected_sha256="0" * 64)

        tampered = copy_package(self.package, self.root / "tampered-package")
        with (tampered / "xbits.rules").open("ab") as handle:
            handle.write(b"\n# tampered\n")
        with self.assertRaisesRegex(RulesManagerError, "verification failed"):
            self.manager.bootstrap(tampered)

        self.assertFalse(os.path.lexists(self.manager.current_link))
        self.assertFalse(os.path.lexists(self.manager.active_state_path))
        self.assertFalse(os.path.lexists(self.manager.snapshot_path))
        self.assertEqual([], list(self.manager.root.glob(".staging-*")))
        history = [
            json.loads(line)
            for line in self.manager.history_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertTrue(history)
        self.assertTrue(all(item["status"] == "rejected" for item in history))

    def test_same_ruleset_sha_with_different_manifest_conflicts(self) -> None:
        controller = RecordingController()
        first = self.manager.install(self.package, controller=controller)
        mutant = copy_package(self.package, self.root / "same-sha-different-manifest")
        manifest_path = mutant / "manifest.json"
        manifest = read_json(manifest_path)
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        rewrite_checksums(mutant)
        verified = verify_ruleset(
            mutant,
            reference_baseline_path=self.reference.baseline_path,
            reference_policy_path=self.reference.policy_path,
            reference_mapping_path=self.reference.mapping_path,
        )
        self.assertEqual(first["ruleset_sha256"], verified["ruleset_sha256"])
        self.assertNotEqual(first["manifest_sha256"], verified["manifest_sha256"])

        with self.assertRaisesRegex(RulesManagerError, "conflicting snapshot"):
            self.manager.install(mutant, controller=controller)
        self.assertEqual(self.manager.status()["ruleset_sha256"], first["ruleset_sha256"])
        self.assertEqual([], list(self.manager.root.glob(".staging-*")))

    def test_s1_snapshot_builder_rejects_duplicate_sid_and_rule_count_mismatch(self) -> None:
        verified = verify_ruleset(
            self.package,
            reference_baseline_path=self.reference.baseline_path,
            reference_policy_path=self.reference.policy_path,
            reference_mapping_path=self.reference.mapping_path,
        )
        release = VerifiedRelease(
            release_dir=self.package,
            ruleset_version=verified["ruleset_version"],
            ruleset_sha256=verified["ruleset_sha256"],
            manifest_sha256=verified["manifest_sha256"],
            sha256sums_sha256=verified["sha256sums_sha256"],
            reference_sha256="a" * 64,
            rule_count=verified["rule_count"],
            excluded_count=verified["excluded_count"],
            event_type_count=verified["event_type_count"],
            file_count=verified["file_count"],
            total_bytes=verified["total_bytes"],
        )

        duplicate = copy_package(self.package, self.root / "duplicate-ledger-sid")
        ledger = duplicate / "ledger" / "rules.csv"
        with ledger.open(encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            fieldnames = list(reader.fieldnames or [])
            rows = list(reader)
        extra = dict(rows[0])
        extra["rev"] = "99"
        rows.append(extra)
        with ledger.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
        with self.assertRaisesRegex(RulesManagerError, "duplicate sid"):
            self.manager._render_s1_snapshot(
                dataclasses.replace(release, release_dir=duplicate),
                state_status="active",
            )

        short = copy_package(self.package, self.root / "short-ledger")
        short_ledger = short / "ledger" / "rules.csv"
        with short_ledger.open(encoding="utf-8", newline="") as handle:
            lines = handle.readlines()
        short_ledger.write_text("".join(lines[:-1]), encoding="utf-8")
        with self.assertRaisesRegex(RulesManagerError, "row count"):
            self.manager._render_s1_snapshot(
                dataclasses.replace(release, release_dir=short),
                state_status="active",
            )

    def test_failed_first_install_removes_current_and_records_rollback(self) -> None:
        controller = RecordingController(fail_calls={0})
        with self.assertRaisesRegex(RulesManagerError, "injected reload failure"):
            self.manager.install(self.package, controller=controller)
        self.assertFalse(os.path.lexists(self.manager.current_link))
        self.assertFalse(os.path.lexists(self.manager.active_state_path))
        self.assertFalse(os.path.lexists(self.manager.snapshot_path))
        self.assertEqual(self.manager.status()["status"], "uninitialized")
        history = [
            json.loads(line)
            for line in self.manager.history_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(history[-1]["status"], "rolled_back")

    def test_failed_live_switch_restores_current_state_snapshot_and_reloads_old(self) -> None:
        first_controller = RecordingController()
        first = self.manager.install(self.package, controller=first_controller)
        old_active = self.manager.active_state_path.read_bytes()
        old_snapshot = self.manager.snapshot_path.read_bytes()
        old_target = os.readlink(self.manager.current_link)

        second_package, second_reference, _ = make_release(
            self.root / "fixture-b", "et-open-test-b"
        )
        second_manager = RulesManager(self.manager.root, reference=second_reference)
        failing_controller = RecordingController(fail_calls={0})
        with self.assertRaisesRegex(RulesManagerError, "restored previous release"):
            second_manager.install(second_package, controller=failing_controller)

        self.assertEqual(failing_controller.calls, [4, 4])
        self.assertEqual(os.readlink(self.manager.current_link), old_target)
        self.assertEqual(self.manager.active_state_path.read_bytes(), old_active)
        self.assertEqual(self.manager.snapshot_path.read_bytes(), old_snapshot)
        status = self.manager.status()
        self.assertEqual(status["ruleset_sha256"], first["ruleset_sha256"])
        history = [
            json.loads(line)
            for line in self.manager.history_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(history[-1]["status"], "rolled_back")

    def test_seeded_promotion_failure_keeps_seeded_state_and_snapshot(self) -> None:
        seeded = self.manager.bootstrap(self.package)
        old_active = self.manager.active_state_path.read_bytes()
        old_snapshot = self.manager.snapshot_path.read_bytes()
        failing_controller = RecordingController(fail_calls={0})
        with self.assertRaisesRegex(RulesManagerError, "failed to promote"):
            self.manager.activate(seeded["ruleset_sha256"], controller=failing_controller)
        self.assertEqual(self.manager.status()["status"], "seeded")
        self.assertEqual(self.manager.active_state_path.read_bytes(), old_active)
        self.assertEqual(self.manager.snapshot_path.read_bytes(), old_snapshot)

        original_write = rules_manager._atomic_write_bytes

        def fail_active_write(path: Path, data: bytes, **kwargs: object) -> None:
            if path == self.manager.active_state_path and b'"status": "active"' in data:
                raise OSError("injected active-state write failure")
            original_write(path, data, **kwargs)  # type: ignore[arg-type]

        with mock.patch.object(rules_manager, "_atomic_write_bytes", side_effect=fail_active_write):
            with self.assertRaisesRegex(RulesManagerError, "active-state write failure"):
                self.manager.activate(
                    seeded["ruleset_sha256"], controller=RecordingController()
                )
        self.assertEqual(self.manager.status()["status"], "seeded")
        self.assertEqual(self.manager.active_state_path.read_bytes(), old_active)
        self.assertEqual(self.manager.snapshot_path.read_bytes(), old_snapshot)

        promoted = self.manager.activate(
            seeded["ruleset_sha256"], controller=RecordingController()
        )
        self.assertEqual(promoted["status"], "active")
        self.assertTrue(promoted["live_verified"])

    def test_rollback_uses_trusted_previous_release_and_failure_keeps_current(self) -> None:
        first_controller = RecordingController()
        first = self.manager.install(self.package, controller=first_controller)
        second_package, second_reference, _ = make_release(
            self.root / "fixture-b", "et-open-test-b"
        )
        second_manager = RulesManager(self.manager.root, reference=second_reference)
        second = second_manager.install(second_package, controller=RecordingController())
        self.assertEqual(
            second["previous_ruleset_sha256"], first["ruleset_sha256"]
        )

        rollback_controller = RecordingController()
        restored = second_manager.rollback(controller=rollback_controller)
        self.assertEqual(restored["ruleset_sha256"], first["ruleset_sha256"])
        self.assertEqual(restored["previous_ruleset_sha256"], second["ruleset_sha256"])
        self.assertTrue(restored["live_verified"])
        self.assertEqual(rollback_controller.calls, [4])
        self.assertEqual(self.manager.verify_current()["ruleset_sha256"], first["ruleset_sha256"])

        old_active = self.manager.active_state_path.read_bytes()
        old_snapshot = self.manager.snapshot_path.read_bytes()
        failing_controller = RecordingController(fail_calls={0})
        with self.assertRaisesRegex(RulesManagerError, "restored previous release"):
            second_manager.rollback(controller=failing_controller)
        self.assertEqual(failing_controller.calls, [4, 4])
        self.assertEqual(self.manager.status()["ruleset_sha256"], first["ruleset_sha256"])
        self.assertEqual(self.manager.active_state_path.read_bytes(), old_active)
        self.assertEqual(self.manager.snapshot_path.read_bytes(), old_snapshot)

    def test_rollback_without_previous_and_invalid_current_are_rejected(self) -> None:
        self.manager.install(self.package, controller=RecordingController())
        with self.assertRaisesRegex(RulesManagerError, "no previous release"):
            self.manager.rollback(controller=RecordingController())

        self.manager.current_link.unlink()
        os.symlink("../outside", self.manager.current_link)
        with self.assertRaisesRegex(RulesManagerError, "invalid target"):
            self.manager.status()

    def test_state_tampering_is_detected(self) -> None:
        self.manager.install(self.package, controller=RecordingController())
        release_dir = Path(self.manager.status()["release_path"])
        os.chmod(release_dir, 0o755)
        os.chmod(release_dir / "manifest.json", 0o644)
        with (release_dir / "manifest.json").open("ab") as handle:
            handle.write(b" ")
        with self.assertRaisesRegex(RulesManagerError, "manifest.json was modified"):
            self.manager.status()

    def test_stats_validation_rejects_missing_tenants_failures_and_wrong_counts(self) -> None:
        with self.assertRaisesRegex(RulesManagerError, "non-empty tenant"):
            validate_ruleset_stats([], 4)
        with self.assertRaisesRegex(RulesManagerError, "rules_failed=1"):
            validate_ruleset_stats(
                [{"id": 0, "rules_loaded": 4, "rules_failed": 1, "rules_skipped": 0}],
                4,
            )
        with self.assertRaisesRegex(RulesManagerError, "rules_loaded=3"):
            validate_ruleset_stats(
                [{"id": 0, "rules_loaded": 3, "rules_failed": 0, "rules_skipped": 0}],
                4,
            )
        with self.assertRaisesRegex(RulesManagerError, "rules_skipped=1"):
            validate_ruleset_stats(
                [{"id": 0, "rules_loaded": 4, "rules_failed": 0, "rules_skipped": 1}],
                4,
            )
        with self.assertRaisesRegex(RulesManagerError, "duplicate tenant id"):
            validate_ruleset_stats(
                [
                    {"id": 0, "rules_loaded": 4, "rules_failed": 0, "rules_skipped": 0},
                    {"id": 0, "rules_loaded": 4, "rules_failed": 0, "rules_skipped": 0},
                ],
                4,
            )

    def test_suricatasc_controller_checks_json_return_status(self) -> None:
        socket_path = self.root / "fake-suricata.sock"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(socket_path))
        listener.listen(1)
        try:
            good = self.root / "suricatasc-good"
            good.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "cmd = sys.argv[sys.argv.index('-c') + 1]\n"
                "if cmd == 'reload-rules':\n"
                "    print(json.dumps({'return': 'OK'}))\n"
                "else:\n"
                "    print(json.dumps({'return': 'OK', 'message': ["
                "{'id': 0, 'rules_loaded': 4, 'rules_failed': 0, 'rules_skipped': 0}]}))\n",
                encoding="utf-8",
            )
            good.chmod(0o755)
            controller = SuricatascController(good, socket_path, timeout=5)
            self.assertEqual(
                controller.reload_and_verify(4),
                [
                    {
                        "tenant_id": 0,
                        "rules_loaded": 4,
                        "rules_failed": 0,
                        "rules_skipped": 0,
                    }
                ],
            )

            bad = self.root / "suricatasc-nok"
            bad.write_text(
                "#!/usr/bin/env python3\n"
                "print('{\"return\":\"NOK\",\"message\":\"reload refused\"}')\n",
                encoding="utf-8",
            )
            bad.chmod(0o755)
            failing = SuricatascController(bad, socket_path, timeout=5)
            with self.assertRaisesRegex(RulesManagerError, "reload-rules failed"):
                failing.reload_and_verify(4)
        finally:
            listener.close()

    def test_root_state_lock_and_active_paths_reject_symlinks(self) -> None:
        external_dir = self.root / "external-directory"
        external_dir.mkdir()

        linked_root = self.root / "linked-rules-root"
        os.symlink(external_dir, linked_root)
        with self.assertRaisesRegex(RulesManagerError, "rules root must be a real directory"):
            RulesManager(linked_root, reference=self.reference).bootstrap(self.package)

        state_link_root = self.root / "state-link-root"
        state_link_root.mkdir()
        os.symlink(external_dir, state_link_root / "state")
        with self.assertRaisesRegex(
            RulesManagerError, "rules state path must be a real directory"
        ):
            RulesManager(state_link_root, reference=self.reference).bootstrap(
                self.package
            )

        lock_link_root = self.root / "lock-link-root"
        (lock_link_root / "state").mkdir(parents=True)
        external_lock = self.root / "external.lock"
        external_lock.write_text("", encoding="utf-8")
        os.symlink(external_lock, lock_link_root / "state" / "manager.lock")
        with self.assertRaisesRegex(
            RulesManagerError, "rules lock path must be a regular file"
        ):
            RulesManager(lock_link_root, reference=self.reference).bootstrap(
                self.package
            )

        active_manager = RulesManager(
            self.root / "active-symlink", reference=self.reference
        )
        active_manager.install(self.package, controller=RecordingController())
        active_target = self.root / "active-target.json"
        shutil.copyfile(active_manager.active_state_path, active_target)
        active_manager.active_state_path.unlink()
        os.symlink(active_target, active_manager.active_state_path)
        with self.assertRaisesRegex(
            RulesManagerError, "active rules state must be a regular file"
        ):
            active_manager.status()

        snapshot_manager = RulesManager(
            self.root / "snapshot-symlink", reference=self.reference
        )
        snapshot_manager.install(self.package, controller=RecordingController())
        snapshot_target = self.root / "snapshot-target.json"
        shutil.copyfile(snapshot_manager.snapshot_path, snapshot_target)
        snapshot_manager.snapshot_path.unlink()
        os.symlink(snapshot_target, snapshot_manager.snapshot_path)
        with self.assertRaisesRegex(
            RulesManagerError, "S1 ruleset snapshot must be a regular file"
        ):
            snapshot_manager.status()

    def test_release_trust_and_integrity_symlinks_are_rejected(self) -> None:
        release_manager = RulesManager(
            self.root / "release-symlink", reference=self.reference
        )
        installed = release_manager.install(
            self.package, controller=RecordingController()
        )
        release_dir = Path(installed["release_path"])
        outside_release = self.root / "outside-release"
        os.chmod(release_dir, 0o755)
        os.rename(release_dir, outside_release)
        os.symlink(outside_release, release_dir)
        with self.assertRaisesRegex(RulesManagerError, "release directory is missing"):
            release_manager.status()

        manifest_manager = RulesManager(
            self.root / "manifest-symlink", reference=self.reference
        )
        manifest_installed = manifest_manager.install(
            self.package, controller=RecordingController()
        )
        manifest_release = Path(manifest_installed["release_path"])
        outside_manifest = self.root / "outside-manifest.json"
        shutil.copyfile(manifest_release / "manifest.json", outside_manifest)
        os.chmod(manifest_release, 0o755)
        os.chmod(manifest_release / "manifest.json", 0o644)
        (manifest_release / "manifest.json").unlink()
        os.symlink(outside_manifest, manifest_release / "manifest.json")
        with self.assertRaisesRegex(
            RulesManagerError, "integrity file must be a regular file"
        ):
            manifest_manager.status()

        trust_manager = RulesManager(
            self.root / "trust-symlink", reference=self.reference
        )
        trust_installed = trust_manager.install(
            self.package, controller=RecordingController()
        )
        trust_dir = trust_manager.trust_dir / trust_installed["ruleset_sha256"]
        outside_trust = self.root / "outside-trust"
        os.chmod(trust_dir, 0o755)
        os.rename(trust_dir, outside_trust)
        os.symlink(outside_trust, trust_dir)
        with self.assertRaisesRegex(
            RulesManagerError, "trust record is not a real directory"
        ):
            trust_manager.status()

        trust_file_manager = RulesManager(
            self.root / "trust-file-symlink", reference=self.reference
        )
        trust_file_installed = trust_file_manager.install(
            self.package, controller=RecordingController()
        )
        trust_file_dir = (
            trust_file_manager.trust_dir / trust_file_installed["ruleset_sha256"]
        )
        trust_file = trust_file_dir / "source-baseline.json"
        outside_trust_file = self.root / "outside-source-baseline.json"
        os.chmod(trust_file_dir, 0o755)
        os.chmod(trust_file, 0o644)
        shutil.copyfile(trust_file, outside_trust_file)
        trust_file.unlink()
        os.symlink(outside_trust_file, trust_file)
        with self.assertRaisesRegex(
            RulesManagerError, "trust record member is not a regular file"
        ):
            trust_file_manager.status()

        releases_manager = RulesManager(
            self.root / "releases-root-symlink", reference=self.reference
        )
        releases_manager.install(self.package, controller=RecordingController())
        outside_releases = self.root / "outside-releases"
        os.rename(releases_manager.releases_dir, outside_releases)
        os.symlink(outside_releases, releases_manager.releases_dir)
        with self.assertRaisesRegex(
            RulesManagerError, "rules releases path must be a real directory"
        ):
            releases_manager.status()

    def test_history_symlink_is_rejected_before_any_mutation(self) -> None:
        manager = RulesManager(self.root / "history-symlink", reference=self.reference)
        installed = manager.install(self.package, controller=RecordingController())
        outside_history = self.root / "outside-history.jsonl"
        os.rename(manager.history_path, outside_history)
        os.symlink(outside_history, manager.history_path)
        old_state = manager.active_state_path.read_bytes()
        old_snapshot = manager.snapshot_path.read_bytes()
        old_current = os.readlink(manager.current_link)
        controller = RecordingController()

        with self.assertRaisesRegex(
            RulesManagerError, "rules history must be a regular file"
        ):
            manager.install(self.package, controller=controller)

        self.assertEqual(controller.calls, [])
        self.assertEqual(manager.active_state_path.read_bytes(), old_state)
        self.assertEqual(manager.snapshot_path.read_bytes(), old_snapshot)
        self.assertEqual(os.readlink(manager.current_link), old_current)
        self.assertEqual(manager.status()["ruleset_sha256"], installed["ruleset_sha256"])

    def test_bind_rejects_paths_that_resolve_into_managed_root(self) -> None:
        manager = RulesManager(self.root / "bind-symlink", reference=self.reference)
        installed = manager.install(self.package, controller=RecordingController())

        root_symlink = self.root / "root-symlink"
        os.symlink(manager.root, root_symlink)
        with self.assertRaisesRegex(
            RulesManagerError, "outside the managed rules root"
        ):
            manager.bind(root_symlink / "bound.json")

        state_symlink = self.root / "state-symlink"
        os.symlink(manager.state_dir, state_symlink)
        with self.assertRaisesRegex(
            RulesManagerError, "outside the managed rules root"
        ):
            manager.bind(state_symlink / "bound.json")

        release_manifest = Path(installed["release_path"]) / "manifest.json"
        leaf_symlink = self.root / "manifest-link.json"
        os.symlink(release_manifest, leaf_symlink)
        with self.assertRaisesRegex(
            RulesManagerError, "outside the managed rules root"
        ):
            manager.bind(leaf_symlink)
        self.assertTrue(release_manifest.is_file())

        with self.assertRaisesRegex(
            RulesManagerError, "outside the managed rules root"
        ):
            manager.bind(manager.root / "nested" / ".." / "bound.json")

    def test_trust_reference_mismatch_and_missing_trust_are_rejected(self) -> None:
        manager = RulesManager(
            self.root / "reference-mismatch", reference=self.reference
        )
        installed = manager.install(self.package, controller=RecordingController())
        state = read_json(manager.active_state_path)
        state["reference_sha256"] = "f" * 64
        write_json(manager.active_state_path, state)
        with self.assertRaisesRegex(
            RulesManagerError, "reference_sha256 does not match"
        ):
            manager.status()

        missing_manager = RulesManager(
            self.root / "missing-trust", reference=self.reference
        )
        missing = missing_manager.install(
            self.package, controller=RecordingController()
        )
        trust_dir = missing_manager.trust_dir / missing["ruleset_sha256"]
        os.chmod(trust_dir, 0o755)
        os.rename(trust_dir, self.root / "moved-trust")
        with self.assertRaisesRegex(
            RulesManagerError, "has no trusted reference record"
        ):
            missing_manager.status()


if __name__ == "__main__":
    unittest.main()
