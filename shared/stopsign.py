"""Stop-signing drill for the sample zone's original phase.

The signing service is assumed to be under maintenance for a whole window.
Before the window starts, the authority pre-generates a small chain of RRSIG
"copies" for both the DNSKEY and A RRsets.  During the window the UDP server
serves those stored responses only; it never signs online.  Each copy is
retired before its signature has less than ``min_cache_ttl`` seconds left, so
a client that caches ``min(received TTL, signature remaining)`` always keeps a
valid entry and never receives an effective TTL below the configured floor.
"""

from __future__ import annotations

import base64
from typing import Any

import dns.rdatatype

from .config import (
    A_ADDRESSES,
    DEFAULT_A_TTL,
    DEFAULT_DNSKEY_TTL,
    OWNER,
    PHASE_ORIGINAL,
    ZONE,
)
from .dnssec import (
    key_tag,
    make_a_rrset,
    make_dns_message_wire,
    make_dnskey_rrset,
    make_rrsig_rrset,
    sign_rrset,
)
from .zone_builder import key_roles_for_phase

STOP_STATUS_RUNNING = "running"
STOP_STATUS_COMPLETED = "completed"

# Planning ranges.  They are wide enough for a drill and small enough that a
# malformed form value cannot create an unbounded pre-signing job.
MAX_STOP_SECONDS = 30 * 86400
MAX_SIGNATURE_LIFETIME = 7 * 86400
MAX_PRESIGNED_COPIES = 100
MAX_CACHE_TTL = 7 * 86400


def _ceil_div(value: int, divisor: int) -> int:
    return -(-int(value) // int(divisor))


def compute_stop_budget(
    *,
    stop_seconds: int,
    max_sig_lifetime: int,
    presigned_limit: int,
    min_cache_ttl: int,
    dnskey_ttl: int = DEFAULT_DNSKEY_TTL,
    a_ttl: int = DEFAULT_A_TTL,
) -> dict[str, Any]:
    """Check whether N pre-signed copies can cover the whole window.

    Timeline per copy i (integer drill seconds)::

        serve = [t0 + i*step, t0 + min((i+1)*step, S))
        inception = serve start
        expiration = serve end + M

    The RRSIG validity (expiration - inception) is therefore at most
    ``step + M``; requiring ``step + M <= L`` both honours the operator's
    "longest single RRSIG lifetime" budget and guarantees that a fetch at the
    last second of a serve interval still has at least M seconds of signature
    left.  With ``step_max = L - M`` the minimum copy count is
    ``ceil(S / step_max)``.
    """

    values = {
        "stop_seconds": int(stop_seconds),
        "max_sig_lifetime": int(max_sig_lifetime),
        "presigned_limit": int(presigned_limit),
        "min_cache_ttl": int(min_cache_ttl),
        "dnskey_ttl": int(dnskey_ttl),
        "a_ttl": int(a_ttl),
    }
    errors: list[str] = []
    if not (1 <= values["stop_seconds"] <= MAX_STOP_SECONDS):
        errors.append(f"停签秒数必须在 1..{MAX_STOP_SECONDS} 之间")
    if not (1 <= values["max_sig_lifetime"] <= MAX_SIGNATURE_LIFETIME):
        errors.append(f"单份 RRSIG 最长有效期必须在 1..{MAX_SIGNATURE_LIFETIME} 秒之间")
    if not (1 <= values["presigned_limit"] <= MAX_PRESIGNED_COPIES):
        errors.append(f"预签份数上限必须在 1..{MAX_PRESIGNED_COPIES} 之间")
    if not (0 <= values["min_cache_ttl"] <= MAX_CACHE_TTL):
        errors.append(f"最低缓存 TTL 必须在 0..{MAX_CACHE_TTL} 秒之间")

    result: dict[str, Any] = {
        "feasible": False,
        "errors": errors,
        "reason": None,
        "stop_seconds": values["stop_seconds"],
        "max_sig_lifetime": values["max_sig_lifetime"],
        "presigned_limit": values["presigned_limit"],
        "min_cache_ttl": values["min_cache_ttl"],
        "dnskey_ttl": values["dnskey_ttl"],
        "a_ttl": values["a_ttl"],
        "step": None,
        "copies_required": None,
        "copy_validity": None,
        "coverage_seconds": None,
        "max_effective_ttl": None,
    }
    if errors:
        result["reason"] = "；".join(errors)
        return result

    dnskey_ttl = values["dnskey_ttl"]
    a_ttl = values["a_ttl"]
    min_cache_ttl = values["min_cache_ttl"]
    if dnskey_ttl < min_cache_ttl or a_ttl < min_cache_ttl:
        errors.append(
            f"最低缓存 TTL {min_cache_ttl}s 超过原区 TTL"
            f"（DNSKEY {dnskey_ttl}s / A {a_ttl}s）；有效 TTL 取较短者，"
            "不可能达到该下限。"
        )

    step_max = values["max_sig_lifetime"] - min_cache_ttl
    if step_max < 1:
        errors.append(
            f"单份 RRSIG 最长有效期 {values['max_sig_lifetime']}s 必须大于"
            f"最低缓存 TTL {min_cache_ttl}s，否则每份签名在换用前就已低于缓存下限。"
        )
    if errors:
        result["errors"] = errors
        result["reason"] = "；".join(errors)
        return result

    copies_required = _ceil_div(values["stop_seconds"], step_max)
    if copies_required > values["presigned_limit"]:
        errors.append(
            f"预算不足：覆盖 {values['stop_seconds']}s 窗口至少需要 {copies_required} 份预签"
            f"（每份最多在 ≥{min_cache_ttl}s 剩余时可用 {step_max}s），"
            f"超过预签份数上限 {values['presigned_limit']}；原区保持照常应答。"
        )
        result["errors"] = errors
        result["reason"] = "；".join(errors)
        result["copies_required"] = copies_required
        return result

    step = _ceil_div(values["stop_seconds"], copies_required)
    copy_validity = step + min_cache_ttl
    # step <= step_max, so copy_validity <= max_sig_lifetime by construction.
    result.update(
        feasible=True,
        errors=[],
        reason=None,
        step=step,
        copies_required=copies_required,
        copy_validity=copy_validity,
        coverage_seconds=step * copies_required,
        max_effective_ttl=min(dnskey_ttl, a_ttl, copy_validity),
    )
    return result


def copy_schedule(
    *, t0: int, stop_seconds: int, step: int, min_cache_ttl: int
) -> list[dict[str, int]]:
    """Return the per-copy serve/validity schedule (no cryptography)."""
    t0 = int(t0)
    stop_seconds = int(stop_seconds)
    step = int(step)
    min_cache_ttl = int(min_cache_ttl)
    count = _ceil_div(stop_seconds, step)
    schedule: list[dict[str, int]] = []
    for index in range(count):
        serve_start = t0 + index * step
        serve_end = t0 + min((index + 1) * step, stop_seconds)
        inception = serve_start
        expiration = serve_end + min_cache_ttl
        schedule.append(
            {
                "index": index,
                "serve_start": serve_start,
                "serve_end": serve_end,
                "inception": inception,
                "expiration": expiration,
                "validity": expiration - inception,
            }
        )
    return schedule


def build_stop_plan(
    *,
    t0: int,
    budget: dict[str, Any],
    keys: dict[str, dict],
    dnskey_ttl: int = DEFAULT_DNSKEY_TTL,
    a_ttl: int = DEFAULT_A_TTL,
    stop_seconds: int | None = None,
    step: int | None = None,
    min_cache_ttl: int | None = None,
) -> dict[str, Any]:
    """Pre-sign every copy once and persist the complete UDP answer wires.

    This is the only place signing happens for a stop drill.  It is called
    once by the authority when the operator starts the window; query handling
    later only replays these bytes.
    """
    stop_seconds = int(budget["stop_seconds"] if stop_seconds is None else stop_seconds)
    step = int(budget["step"] if step is None else step)
    min_cache_ttl = int(
        budget["min_cache_ttl"] if min_cache_ttl is None else min_cache_ttl
    )
    dnskey_ttl = int(dnskey_ttl)
    a_ttl = int(a_ttl)

    dnskey_keys, dnskey_signer, a_signer = key_roles_for_phase(PHASE_ORIGINAL, keys)
    dnskey_rrset = make_dnskey_rrset(ZONE, dnskey_ttl, dnskey_keys)
    a_rrset = make_a_rrset(OWNER, a_ttl, A_ADDRESSES)

    schedule = copy_schedule(
        t0=int(t0),
        stop_seconds=stop_seconds,
        step=step,
        min_cache_ttl=min_cache_ttl,
    )
    copies: list[dict[str, Any]] = []
    for item in schedule:
        inception = int(item["inception"])
        expiration = int(item["expiration"])
        dnskey_sig = sign_rrset(
            dnskey_rrset,
            dnskey_signer,
            signer=ZONE,
            inception=inception,
            expiration=expiration,
        )
        a_sig = sign_rrset(
            a_rrset,
            a_signer,
            signer=ZONE,
            inception=inception,
            expiration=expiration,
        )
        dnskey_sig_rrset = make_rrsig_rrset(ZONE, dnskey_ttl, dnskey_sig)
        a_sig_rrset = make_rrsig_rrset(OWNER, a_ttl, a_sig)
        dnskey_wire = make_dns_message_wire(
            ZONE, dns.rdatatype.DNSKEY, [dnskey_rrset, dnskey_sig_rrset]
        )
        a_wire = make_dns_message_wire(
            OWNER, dns.rdatatype.A, [a_rrset, a_sig_rrset]
        )
        copies.append(
            {
                **item,
                "dnskey_key_tag": key_tag(dnskey_signer),
                "a_key_tag": key_tag(a_signer),
                "dnskey_size": len(dnskey_wire),
                "a_size": len(a_wire),
                "dnskey_wire_b64": base64.b64encode(dnskey_wire).decode("ascii"),
                "a_wire_b64": base64.b64encode(a_wire).decode("ascii"),
            }
        )

    return {
        "status": STOP_STATUS_RUNNING,
        "phase": PHASE_ORIGINAL,
        "t0": int(t0),
        "window_end": int(t0) + stop_seconds,
        "params": {
            "stop_seconds": stop_seconds,
            "max_sig_lifetime": int(budget["max_sig_lifetime"]),
            "presigned_limit": int(budget["presigned_limit"]),
            "min_cache_ttl": min_cache_ttl,
            "dnskey_ttl": dnskey_ttl,
            "a_ttl": a_ttl,
        },
        "step": step,
        "copies_total": len(copies),
        "copies": copies,
    }


def copy_for_time(stop: dict[str, Any], now: int) -> dict[str, Any] | None:
    """Return the copy whose serve interval contains ``now`` (window only)."""
    if not stop:
        return None
    now = int(now)
    if now < int(stop["t0"]) or now >= int(stop["window_end"]):
        return None
    for copy in stop.get("copies") or []:
        if int(copy["serve_start"]) <= now < int(copy["serve_end"]):
            return copy
    return None


def stop_is_active(stop: dict[str, Any] | None, now: int) -> bool:
    if not stop:
        return False
    return int(stop["t0"]) <= int(now) < int(stop["window_end"])


def public_stop_view(stop: dict[str, Any] | None, now: int) -> dict[str, Any] | None:
    """HTTP-safe view: metadata and usage only, never stored wire bytes."""
    if not stop:
        return None
    now = int(now)
    t0 = int(stop["t0"])
    window_end = int(stop["window_end"])
    copies = stop.get("copies") or []
    active = t0 <= now < window_end
    status = STOP_STATUS_RUNNING if active else STOP_STATUS_COMPLETED
    if now < t0:  # not reachable through the drill clock, kept for safety
        status = "scheduled"

    used = sum(1 for copy in copies if int(copy["serve_start"]) <= now)
    used = min(used, len(copies))
    active_index = None
    for copy in copies:
        if int(copy["serve_start"]) <= now < int(copy["serve_end"]):
            active_index = int(copy["index"])
            break
    next_switch = None
    for copy in copies:
        if int(copy["serve_start"]) > now:
            next_switch = int(copy["serve_start"])
            break

    return {
        "status": status,
        "active": active,
        "phase": stop.get("phase", PHASE_ORIGINAL),
        "t0": t0,
        "window_end": window_end,
        "step": int(stop["step"]),
        "copies_total": len(copies),
        "copies_used": used,
        "copies_remaining": len(copies) - used,
        "presigned_limit": int(stop["params"]["presigned_limit"]),
        "active_copy": active_index,
        "next_switch_at": next_switch,
        "params": dict(stop["params"]),
        "ttl": {
            "dnskey": int(stop["params"]["dnskey_ttl"]),
            "a": int(stop["params"]["a_ttl"]),
            "min_cache_ttl": int(stop["params"]["min_cache_ttl"]),
        },
        "copies": [
            {
                "index": int(copy["index"]),
                "serve_start": int(copy["serve_start"]),
                "serve_end": int(copy["serve_end"]),
                "inception": int(copy["inception"]),
                "expiration": int(copy["expiration"]),
                "validity": int(copy["validity"]),
                "dnskey_key_tag": int(copy["dnskey_key_tag"]),
                "a_key_tag": int(copy["a_key_tag"]),
                "used": int(copy["serve_start"]) <= now,
                "active": int(copy["serve_start"]) <= now < int(copy["serve_end"]),
                "dnskey_size": int(copy.get("dnskey_size", 0)),
                "a_size": int(copy.get("a_size", 0)),
            }
            for copy in copies
        ],
    }
