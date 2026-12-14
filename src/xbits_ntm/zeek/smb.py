"""SMB identity and status mapping with frozen PM rules."""

from __future__ import annotations

from typing import Any, Mapping

from .authority import FieldRegistry, build_field_state
from .errors import ZeekContractError
from .model import FieldState, sha256_bytes

_SMB_SUCCESS = frozenset({"0x00000000", "0", "STATUS_SUCCESS", "SMB2_STATUS_SUCCESS"})
_SMB_FAILURE = frozenset(
    {
        "0xc000006d",
        "0xc000006a",
        "0xc0000064",
        "0xc0000234",
        "0xc000015b",
        "0xc0000022",
        "0xc00000cc",
        "0xc0000034",
        "0xc0000035",
        "0xc00000ba",
        "0xc000020c",
        "0x80090322",
        "STATUS_LOGON_FAILURE",
        "STATUS_ACCESS_DENIED",
        "STATUS_BAD_NETWORK_NAME",
        "STATUS_OBJECT_NAME_NOT_FOUND",
        "STATUS_OBJECT_PATH_NOT_FOUND",
        "STATUS_ACCOUNT_DISABLED",
        "STATUS_ACCOUNT_LOCKED_OUT",
    }
)


def classify_smb_status(status: str) -> str:
    """Classify a status only when it is in the versioned mapping."""

    value = status.strip()
    if value in _SMB_SUCCESS:
        return "success"
    if value in _SMB_FAILURE or value.lower() in _SMB_FAILURE:
        return "failure"
    return "unknown"


def split_smb_username(
    raw: Any,
    registry: FieldRegistry,
    *,
    raw_sha256: str | None = None,
) -> dict[str, FieldState]:
    """Split ``DOMAIN\\user`` at the first backslash.

    ``smb.username`` is preserved byte-for-byte.  The domain is uppercased and
    the user suffix is preserved.  A username without a backslash produces an
    ``absent`` domain with ``R_SMB_DOMAIN_ABSENT``; it is never represented by
    an empty string.
    """

    if not isinstance(raw, str) or raw == "":
        raise ZeekContractError("E_RAW_DECODE: SMB username must be a non-empty string")
    digest = raw_sha256 or sha256_bytes(raw.encode("utf-8"))
    derivation_ref = f"zeek:smb.username@{digest}"
    fields: dict[str, FieldState] = {
        "smb.username": build_field_state(registry, "smb.username", value=raw, source="zeek"),
    }
    if "\\" in raw:
        domain_raw, user = raw.split("\\", 1)
        if domain_raw == "" or user == "":
            raise ZeekContractError(
                "E_RAW_DECODE: SMB username with a backslash requires both domain and user"
            )
        fields["smb_domain"] = build_field_state(
            registry,
            "smb_domain",
            value=domain_raw.upper(),
            source="zeek",
            derived=True,
            derivation_ref=derivation_ref,
        )
        fields["smb_user"] = build_field_state(
            registry,
            "smb_user",
            value=user,
            source="zeek",
            derived=True,
            derivation_ref=derivation_ref,
        )
    else:
        fields["smb_domain"] = build_field_state(
            registry,
            "smb_domain",
            state="absent",
            source="zeek",
            derived=True,
            reason_code="R_SMB_DOMAIN_ABSENT",
            loss_window_pct=None,
            derivation_ref=derivation_ref,
        )
        fields["smb_user"] = build_field_state(
            registry,
            "smb_user",
            value=raw,
            source="zeek",
            derived=True,
            derivation_ref=derivation_ref,
        )
    return fields


def build_smb_status_fields(
    registry: FieldRegistry,
    status: Any,
    *,
    source: str = "zeek",
    loss_window_pct: float | None = None,
) -> dict[str, FieldState]:
    """Map an SMB status without ever defaulting an unknown code to success."""

    if status is None or status == "":
        return {}
    if not isinstance(status, str):
        raise ZeekContractError("E_RAW_DECODE: SMB status must be a string")
    fields = {
        "smb.status": build_field_state(
            registry,
            "smb.status",
            value=status,
            source=source,
        )
    }
    classification = classify_smb_status(status)
    if classification == "unknown":
        fields["smb.status_class"] = build_field_state(
            registry,
            "smb.status_class",
            state="not_observed",
            source=source,
            reason_code="R_SMB_UNKNOWN_STATUS",
            loss_window_pct=loss_window_pct,
        )
    else:
        fields["smb.status_class"] = build_field_state(
            registry,
            "smb.status_class",
            value=classification,
            source=source,
        )
    return fields


def smb_identity_from_record(
    registry: FieldRegistry,
    values: Mapping[str, Any],
) -> dict[str, FieldState]:
    """Extract username and status fields from an SMB log row."""

    fields: dict[str, FieldState] = {}
    username = values.get("username")
    if username is not None:
        fields.update(split_smb_username(username, registry))
    for name in ("path", "service", "share_type", "native_file_system", "action"):
        value = values.get(name)
        if value is not None:
            target = f"smb.{name}"
            fields[target] = build_field_state(registry, target, value=value, source="zeek")
    status = values.get("status")
    if status is not None:
        fields.update(build_smb_status_fields(registry, status))
    return fields
