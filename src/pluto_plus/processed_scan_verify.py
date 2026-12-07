"""Validate and decode the ordered, CRC-framed P60R result stream independently."""

from __future__ import annotations

import hashlib
import struct
import zlib
from collections.abc import Iterator
from typing import Any

from .processed_scan import GUARD, RATE, READERS, ProcessedPlan, ProcessedTarget

SIZES = {1: 156, 2: 148, 3: 156, 4: 116, 5: 116, 6: 128, 7: 92}
NAMES = ("capabilities", "visit", "xyz", "code5-low15", "fullsamp-d24", "edge", "terminal")
METRICS = (
    "cfo_hz",
    "power_mdbfs",
    "snr_mdb",
    "period_q16",
    "missed_slots",
    "slip_samples",
    "lock_flags",
    "quality",
)
FLAGS = ("tuned", "armed", "table_full", "partial", "unknown_loss")
U64 = 2**64 - 1


def require(condition: object, message: str) -> None:
    if not condition:
        raise ValueError("invalid processed stream: " + message)


def frames(raw: bytes, session: int, generation: int) -> Iterator[tuple[int, bytes]]:
    at = 0
    while at < len(raw):
        require(len(raw) - at >= 24, "truncated header")
        magic, v, k, n, s, g = struct.unpack_from("<4sBBHQQ", raw, at)
        require(magic == b"P60R" and v == 1 and k in SIZES and SIZES[k] == n, "record framing")
        require(0 < s == session and 0 < g == generation, "mixed session or generation")
        row = raw[at : at + n]
        require(
            len(row) == n and zlib.crc32(row[:-4]) == int.from_bytes(row[-4:], "little"),
            "record length or CRC",
        )
        yield k, row
        at += n


def capabilities(row: bytes, plan: ProcessedPlan) -> dict[str, Any]:
    epoch, rate, rx, readers, *tail = struct.unpack_from("<Q8I", row, 72)
    masks, af = tail[:4], tail[4]
    require(
        any(row[24:40]) and row[40:72] == hashlib.sha256(plan.description()).digest(),
        "boot or plan digest",
    )
    require(
        epoch and rate == RATE and rx == 1 and not readers & ~15, "counter epoch, rate or layout"
    )
    require(
        all(0 <= mask <= 255 and (readers & 1 << i or not mask) for i, mask in enumerate(masks)),
        "impossible capabilities",
    )
    require(
        all(READERS[t.reader] & ~readers == 0 for t in plan.targets),
        "unadvertised requested reader",
    )
    anchor, before, after, utc, unc = struct.unpack_from("<5Q", row, 112)
    require(
        af in (0, 1, 3)
        and before <= after
        and (af & 1 or not (anchor or before or after))
        and (af & 2 or not (utc or unc)),
        "time anchor",
    )
    return dict(
        boot_id=row[24:40].hex(),
        plan_sha256=row[40:72].hex(),
        counter_epoch=epoch,
        rate_hz=rate,
        rx_mask=rx,
        readers=readers,
        metric_masks=masks,
        anchor_flags=af,
        anchor_sample=anchor if af & 1 else None,
        monotonic_before_ns=before if af & 1 else None,
        monotonic_after_ns=after if af & 1 else None,
        utc_ns=utc if af & 2 else None,
        utc_uncertainty_ns=unc if af & 2 else None,
    )


def visit(
    row: bytes, target: ProcessedTarget, ordinal: int, slot: int, boundary: int
) -> dict[str, Any]:
    seq, i, ch, readers, flags = struct.unpack_from("<Q4I", row, 24)
    req, actual, load, loaded, recall, recalled, arm, end, stop = struct.unpack_from("<9Q", row, 48)
    guard, dwell, rows, dropped, err, reserved = struct.unpack_from("<4IiI", row, 120)
    require(
        (seq, i, ch, readers, req, guard, dwell)
        == (
            ordinal,
            slot,
            target.channel,
            READERS[target.reader],
            target.if_hz,
            GUARD,
            target.dwell_ms * 60_000,
        ),
        "visit differs from immutable plan",
    )
    require(not reserved and err <= 0 and not flags & ~31, "visit fields")
    if flags & 1:
        require(
            70_000_000 <= actual <= 6_000_000_000
            and abs(actual - req) <= 2
            and boundary <= load <= loaded <= recall <= recalled,
            "retune evidence",
        )
    else:
        require(not any((actual, load, loaded, recall, recalled)), "retune evidence without tune")
    if flags & 2:
        require(
            flags & 1
            and recalled + guard <= arm <= U64 - dwell
            and arm <= end <= stop
            and (end == stop or flags & 20)
            and (stop - arm >= dwell or err or flags & 8),
            "dwell/coverage bounds",
        )
    else:
        require(
            err and flags in (0, 1) and not any((arm, end, stop, rows, dropped)), "unarmed visit"
        )
    return dict(
        visit=ordinal,
        target_index=slot,
        channel=ch,
        reader=target.reader,
        reader_mask=readers,
        flag_bits=flags,
        flags=[v for bit, v in enumerate(FLAGS) if flags & 1 << bit],
        requested_if_hz=req,
        actual_if_hz=actual if flags & 1 else None,
        load_before=load,
        load_after=loaded,
        recall_before=recall,
        recall_after=recalled,
        arm=arm,
        covered_end=end,
        stop=stop,
        guard_samples=guard,
        dwell_samples=dwell,
        records=rows,
        dropped=dropped,
        error=err,
    )


def observation(
    kind: int, row: bytes, v: dict[str, Any], idx: int, cap: dict[str, Any]
) -> dict[str, Any]:
    ordinal, index, mask, first, end, event = struct.unpack_from("<QII3Q", row, 24)
    k = kind - 3
    require(
        ordinal == v["visit"]
        and index == idx
        and idx < v["records"]
        and v["reader_mask"] & (1 << k)
        and not mask & ~cap["metric_masks"][k],
        "observation routing or unsupported metric",
    )
    require(
        v["arm"] <= first <= event < end <= min(v["covered_end"], v["arm"] + v["dwell_samples"]),
        "observation support outside window",
    )
    cfo, power, snr, slip, period, miss, lock, quality, res = struct.unpack_from("<4iQ4I", row, 64)
    values = (cfo, power, snr, period, miss, slip, lock, quality)
    require(
        not res
        and all((mask & (1 << i)) or not val for i, val in enumerate(values))
        and (not mask & 8 or 40000 << 16 <= period < 120000 << 16)
        and miss <= 65535
        and -40000 < slip < 40000
        and lock in (0, 1, 3),
        "metric validity",
    )
    out = dict(
        visit=ordinal,
        target_index=v["target_index"],
        channel=v["channel"],
        reader=NAMES[kind - 1],
        actual_if_hz=v["actual_if_hz"],
        index=idx,
        first_sample=first,
        end_sample_exclusive=end,
        event_sample=event,
        metric_mask=mask,
        metrics={
            name: (val if mask & 1 << i else None)
            for i, (name, val) in enumerate(zip(METRICS, values, strict=True))
        },
    )
    out["derived_metrics"] = {
        "power_dbfs": power / 1000 if mask & 2 else None,
        "snr_db": snr / 1000 if mask & 4 else None,
        "frame_period_samples": period / 65536 if mask & 8 else None,
        "frame_stretch_ppm": ((period / 65536) / 80000 - 1) * 1e6 if mask & 8 else None,
        "locked": bool(lock & 1) if mask & 64 else None,
        "first_confirmation": bool(lock & 2) if mask & 64 else None,
    }
    if kind == 3:
        axes = struct.unpack_from("<6Q", row, 104)
        out["fields"] = {
            axis: {"value": axes[2 * i], "mask": axes[2 * i + 1]} for i, axis in enumerate("xyz")
        }
    elif kind in (4, 5):
        value, confidence, contributors, checks = struct.unpack_from("<4H", row, 104)
        width = 15 if kind == 4 else 16
        require(
            max(value, confidence) < 1 << width and contributors and checks <= 3,
            "ID value, count or checks",
        )
        out["fields"] = dict(
            value=value,
            confidence_mask=confidence,
            contributing_frames=contributors,
            width_bits=width,
            abstained=not confidence,
            conditional=bool(confidence),
            marker_confirmed=bool(checks & 1),
            repeat_confirmed=bool(checks & 2),
        )
    else:
        phase, rank, confirm, margin = struct.unpack_from("<Q3I", row, 104)
        require(phase < 80000 << 16 and margin <= 1_000_000, "edge phase or margin")
        out["fields"] = dict(
            side=v["reader"].removeprefix("edge-"),
            phase_q16=phase,
            rank=rank,
            confirmation=confirm,
            margin_ppm=margin,
        )
    return out


def decode_processed(
    raw: bytes, plan: ProcessedPlan, session: int, generation: int
) -> Iterator[dict[str, Any]]:
    """Yield strictly checked rows. Exhaust the iterator to verify the terminal."""
    require(len(raw) <= plan.queue_bytes, "spool exceeds declared limit")
    cap = v = terminal = None
    seen = expected = boundary = visits = count = drops = full = 0
    for kind, b in frames(raw, session, generation):
        require(terminal is None, "record after terminal")
        if cap is None:
            require(kind == 1, "missing initial CAPS")
            cap = capabilities(b, plan)
            row = cap
        elif kind == 2:
            require(
                seen == expected and visits < len(plan.targets) * plan.sweeps,
                "unfinished or extra visit",
            )
            slot = visits % len(plan.targets)
            v = visit(b, plan.targets[slot], visits, slot, boundary)
            row = v
            seen, expected = 0, v["records"]
            count += expected
            drops += v["dropped"]
            full += bool(v["flag_bits"] & 4)
            visits += 1
            if v["flag_bits"] & 1:
                boundary = v["stop"] if v["flag_bits"] & 2 else v["recall_after"]
        elif 3 <= kind <= 6:
            if v is None:
                raise ValueError("orphan processed observation")
            row = observation(kind, b, v, seen, cap)
            seen += 1
        elif kind == 7:
            nv, nr, nd, nf, last, before, after, err, restored = struct.unpack_from("<7QiI", b, 24)
            require(
                seen == expected
                and (nv, nr, nd, nf) == (visits, count, drops, full)
                and last >= boundary
                and err <= 0
                and restored in (0, 1)
                and (
                    (restored and last <= before <= after)
                    or (not restored and err and not before and not after)
                ),
                "terminal accounting or restoration",
            )
            require(
                err or nv == len(plan.targets) * plan.sweeps,
                "successful terminal missing planned visits",
            )
            terminal = dict(
                visits=nv,
                records=nr,
                dropped=nd,
                full_visits=nf,
                final_counter=last,
                restore_before=before,
                restore_after=after,
                error=err,
                radio_restored=bool(restored),
            )
            row = terminal
        else:
            raise ValueError("unexpected duplicate capabilities")
        yield {"kind": NAMES[kind - 1], "session": session, "generation": generation, **row}
    require(terminal is not None, "missing terminal")
