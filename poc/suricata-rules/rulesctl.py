#!/usr/bin/env python3
"""Operator CLI for immutable Suricata rule snapshots and live reloads."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rules_manager import (
    DEFAULT_RELOAD_TIMEOUT,
    DEFAULT_ROOT,
    DEFAULT_SOCKET_PATH,
    ReferenceMetadata,
    RulesManager,
    RulesManagerError,
    SuricataSocketController,
    SuricatascController,
)
from ruleset_common import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_MAPPING_PATH,
    DEFAULT_POLICY_PATH,
    RulesetError,
)


def _add_manager_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help="managed rules root (default: %(default)s)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE_PATH,
        help="trusted source baseline metadata",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_POLICY_PATH,
        help="trusted exclusion policy metadata",
    )
    parser.add_argument(
        "--mapping",
        type=Path,
        default=DEFAULT_MAPPING_PATH,
        help="trusted event type mapping metadata",
    )


def _add_controller_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--socket",
        type=Path,
        default=DEFAULT_SOCKET_PATH,
        help="Suricata unix-command socket (default: %(default)s)",
    )
    parser.add_argument(
        "--suricatasc",
        type=Path,
        default=None,
        help="optional suricatasc executable; otherwise use the built-in socket client",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_RELOAD_TIMEOUT,
        help="reload/stats timeout in seconds (default: %(default)s)",
    )


def _add_expectation_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--expected-version", default=None)
    parser.add_argument("--expected-sha256", default=None)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Install, atomically activate, verify, bind, or roll back immutable "
            "Suricata ruleset snapshots."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    bootstrap = subparsers.add_parser(
        "bootstrap",
        help="seed an empty shared volume without contacting Suricata",
    )
    _add_manager_arguments(bootstrap)
    bootstrap.add_argument("--source", type=Path, required=True)
    _add_expectation_arguments(bootstrap)

    install = subparsers.add_parser(
        "install",
        help="verify a package, install it immutably, reload, and verify stats",
    )
    _add_manager_arguments(install)
    _add_controller_arguments(install)
    install.add_argument("--source", type=Path, required=True)
    _add_expectation_arguments(install)

    activate = subparsers.add_parser(
        "activate",
        help="activate an already installed release with live verification",
    )
    _add_manager_arguments(activate)
    _add_controller_arguments(activate)
    activate.add_argument("--sha256", required=True)

    rollback = subparsers.add_parser(
        "rollback",
        help="restore the previous or a specified installed release",
    )
    _add_manager_arguments(rollback)
    _add_controller_arguments(rollback)
    rollback.add_argument("--to", default=None, dest="target_sha256")

    status = subparsers.add_parser("status", help="show the current manager state")
    _add_manager_arguments(status)

    verify = subparsers.add_parser(
        "verify", help="verify the current release, a release, or a source package"
    )
    _add_manager_arguments(verify)
    target = verify.add_mutually_exclusive_group()
    target.add_argument("--current", action="store_true")
    target.add_argument("--source", type=Path)
    target.add_argument("--release", dest="release_sha256")

    bind = subparsers.add_parser(
        "bind", help="write a schema-v1 S1 ruleset snapshot for the active release"
    )
    _add_manager_arguments(bind)
    bind.add_argument("--output", type=Path, required=True)
    bind.add_argument("--release", dest="release_sha256", default=None)
    return parser


def _manager(args: argparse.Namespace) -> RulesManager:
    reference = ReferenceMetadata(
        baseline_path=args.baseline,
        policy_path=args.policy,
        mapping_path=args.mapping,
    )
    return RulesManager(args.root, reference=reference)


def _controller(args: argparse.Namespace) -> SuricataSocketController | SuricatascController:
    if args.suricatasc is not None:
        return SuricatascController(
            args.suricatasc,
            args.socket,
            timeout=args.timeout,
        )
    return SuricataSocketController(args.socket, timeout=args.timeout)


def _dispatch(args: argparse.Namespace) -> dict[str, object]:
    manager = _manager(args)
    if args.command == "bootstrap":
        return manager.bootstrap(
            args.source,
            expected_version=args.expected_version,
            expected_sha256=args.expected_sha256,
        )
    if args.command == "install":
        return manager.install(
            args.source,
            controller=_controller(args),
            expected_version=args.expected_version,
            expected_sha256=args.expected_sha256,
        )
    if args.command == "activate":
        return manager.activate(args.sha256, controller=_controller(args))
    if args.command == "rollback":
        return manager.rollback(
            controller=_controller(args),
            target_sha256=args.target_sha256,
        )
    if args.command == "status":
        return manager.status()
    if args.command == "verify":
        if args.source is not None:
            return manager.verify_source(args.source)
        if args.release_sha256 is not None:
            return manager.verify_release(args.release_sha256)
        return manager.verify_current()
    if args.command == "bind":
        return manager.bind(args.output, release_sha256=args.release_sha256)
    raise RulesManagerError(f"unknown command: {args.command}")


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = _dispatch(args)
    except (RulesetError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
