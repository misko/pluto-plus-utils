"""Finite result-only scan with nonce-fenced RF mutation and a re-verifiable archive."""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .persistent_hop import require_allowed_serial, require_physical_lan_uri
from .processed_scan import READERS, ProcessedClient, ProcessedLease, ProcessedPlan, ProcessedTarget
from .processed_scan_radio import ProcessedRadio
from .processed_scan_verify import decode_processed
from .radio_lock import acquire_radio_lock


def _json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, allow_nan=False, indent=2) + "\n").encode()


def _save(path: Path, body: bytes) -> str:
    # Replace each completed receipt atomically within its archive directory.
    temp = path.with_suffix(path.suffix + ".tmp")
    with temp.open("wb") as dst:
        dst.write(body)
        dst.flush()
        os.fsync(dst.fileno())
    os.replace(temp, path)
    return hashlib.sha256(body).hexdigest()


def _client(uri: str, plan: ProcessedPlan) -> ProcessedClient:
    address = uri.removeprefix("ip:").split(":")
    seconds = sum((20 + t.dwell_ms) / 1000 for t in plan.targets) * plan.sweeps
    return ProcessedClient(
        address[0],
        port=int(address[1]) if len(address) > 1 else 30431,
        timeout_s=max(60, seconds + 45),
    )


def _summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    terminal = rows[-1]
    visits = [r for r in rows if r["kind"] == "visit"]
    done = (
        not terminal["error"]
        and terminal["radio_restored"]
        and all(v["error"] == 0 for v in visits)
    )
    complete = done and not terminal["dropped"] and not any(v["flag_bits"] & 28 for v in visits)
    return dict(terminal=terminal, successful=done, full_coverage=complete)


def _rows(raw: bytes, plan: ProcessedPlan, lease: ProcessedLease) -> tuple[bytes, dict[str, Any]]:
    rows = list(decode_processed(raw, plan, lease.session, lease.generation))
    # One observation per line with its visit identity. Retain all envelopes for empty visits.
    return b"".join(
        (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows
    ), _summary(rows)


def _admit(plan: ProcessedPlan, discovery: dict[str, int], geometry: dict[str, Any]) -> None:
    masks = geometry["channel_masks"]
    if len(masks) != 4 or any(
        bool(masks[i]) != bool(discovery["readers"] & 1 << i) for i in range(4)
    ):
        raise ValueError("iiOD reader capabilities and geometry map disagree")
    for t in plan.targets:
        if any(
            READERS[t.reader] & 1 << i and not masks[i] & (1 << (t.channel - 1)) for i in range(4)
        ):
            raise ValueError(f"device does not admit channel {t.channel} for {t.reader}")


def record_processed_scan(
    uri: str,
    serial: str,
    output: Path,
    plan: ProcessedPlan,
    *,
    gain_db: float = 40,
    gain_mode: str = "manual",
    client: ProcessedClient | None = None,
    radio_factory: Callable[[str, str], ProcessedRadio] = ProcessedRadio,
) -> dict[str, Any]:
    """Record one bounded plan and retain evidence if acquisition is interrupted."""
    uri = require_physical_lan_uri(uri)
    serial = require_allowed_serial(serial)
    if not math.isfinite(gain_db) or gain_mode not in ("manual", "slow_attack"):
        raise ValueError("invalid processed scan gain settings")
    c = client or _client(uri, plan)
    endpoint = uri.removeprefix("ip:").split(":")
    if c.host != endpoint[0] or c.port != (int(endpoint[1]) if len(endpoint) > 1 else 30431):
        raise ValueError("calibration and iiOD endpoints must match")
    with acquire_radio_lock(serial):
        output = Path(output)
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        lease = ProcessedLease.fresh()
        report: dict[str, Any] = dict(
            schema="pluto.processed-scan-archive/v1",
            uri=uri,
            serial=serial,
            session=lease.session,
            generation=lease.generation,
            gain_mode=gain_mode,
            requested_gain_db=gain_db,
            passed=False,
            files={},
            fence_confirmed=False,
            host_restored=False,
            released=False,
        )

        def save(name: str, body: bytes) -> None:
            report["files"][name] = _save(output / name, body)

        def receipt() -> None:
            _save(output / "report.json", _json(report))

        save("plan.json", plan.description())
        receipt()
        radio = connection = original = None
        claimed = False
        restored = None
        failure = None
        try:
            cap = c.discovery()
            geometry = c.geometry()
            report["discovery"] = cap
            report["geometry"] = geometry
            _admit(plan, cap, geometry)
            receipt()
            if (
                any(READERS[t.reader] & ~cap["readers"] for t in plan.targets)
                or len(plan.targets) > cap["max_targets"]
                or len(plan.targets) * plan.sweeps > cap["max_visits"]
                or plan.queue_bytes > cap["max_queue"]
            ):
                raise ValueError("plan exceeds advertised P60 bounds")
            c.check(
                plan.request(
                    lease.session, lease.generation, tuple(bytes(16) for _ in plan.targets)
                )
            )
            # Persist private credentials before CLAIM, so a crash after CLAIM can still be fenced.
            private = output / ".lease-private"
            fd = os.open(private, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w") as file:
                file.write(lease.secret)
                file.flush()
                os.fsync(file.fileno())
            connection = c.claim(lease)
            claimed = True
            radio = radio_factory(uri, serial)
            original = radio.snapshot(plan)
            save("host-before.json", _json(original))
            report["original_saved"] = True
            receipt()
            configured, profiles = radio.prepare(plan, gain_db, gain_mode)
            save("configured.json", _json(configured))
            request = plan.request(lease.session, lease.generation, profiles)
            save("request.bin", request)
            c.check(request)
            raw = c.run(connection, request, plan.queue_bytes)
            save("results.bin", raw)
            records, summary = _rows(raw, plan, lease)
            save("records.jsonl", records)
            report.update(summary)
        except BaseException as exc:
            failure = exc
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError as exc:
                    report["connection_close_error"] = repr(exc)
            try:
                if claimed:
                    c.idle(lease)
                    report["fence_confirmed"] = True
                    if original is not None:
                        assert radio is not None
                        restored = radio.restore(original)
                        _check_restored(original, restored)
                    report["host_restored"] = True
                    c.release(lease)
                    report["released"] = True
                    if restored is not None:
                        save("host-restored.json", _json(restored))
                    private.unlink()
            except BaseException as exc:
                report["cleanup_error"] = repr(exc)
                if failure is None:
                    failure = exc
            finally:
                if radio is not None:
                    try:
                        radio.close()
                    except OSError as exc:
                        report["frontend_close_error"] = repr(exc)
                        if failure is None:
                            failure = exc
                report["passed"] = bool(
                    not failure
                    and report.get("full_coverage")
                    and report["host_restored"]
                    and report["released"]
                )
                if failure is not None:
                    report["error"] = repr(failure)
                receipt()
        if failure is not None:
            raise failure
        return report


def _check_restored(original: dict[str, Any], restored: dict[str, Any]) -> None:
    if (
        restored["serial"] != original["serial"]
        or restored["slots"] != original["slots"]
        or not restored["fastlock_inactive"]
    ):
        raise ValueError("invalid host radio/slot restoration receipt")
    before = original["settings"]
    after = restored["settings"]
    if set(before) != set(after) or any(
        after[k] != v
        for k, v in before.items()
        if k != "gain_db" or before["gain_mode"] == "manual"
    ):
        raise ValueError("host settings differ after restoration")


def recover_processed_scan(
    output: Path,
    *,
    client: ProcessedClient | None = None,
    radio_factory: Callable[[str, str], ProcessedRadio] = ProcessedRadio,
) -> dict[str, Any]:
    """Fence and restore a still-owned interrupted capture without running its plan again."""
    output = Path(output)
    report_path = output / "report.json"
    report: dict[str, Any] = json.loads(report_path.read_bytes())
    if report.get("schema") != "pluto.processed-scan-archive/v1":
        raise ValueError("unknown processed archive")
    uri = require_physical_lan_uri(report["uri"])
    serial = require_allowed_serial(report["serial"])
    with acquire_radio_lock(serial):
        report = json.loads(report_path.read_bytes())
        if report["released"] and report["host_restored"]:
            return report
        path = output / ".lease-private"
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise ValueError("recovery credentials must be a private, owned regular file")
        lease = ProcessedLease(report["session"], report["generation"], path.read_text())
        desc = (output / "plan.json").read_bytes()
        if hashlib.sha256(desc).hexdigest() != report["files"]["plan.json"]:
            raise ValueError("recovery plan digest mismatch")
        data = json.loads(desc)
        plan = ProcessedPlan(
            tuple(ProcessedTarget(**t) for t in data["targets"]),
            data["sweeps"],
            data["queue_bytes"],
        )
        c = client or _client(uri, plan)
        expected = _client(uri, plan)
        if (c.host, c.port) != (expected.host, expected.port):
            raise ValueError("recovery endpoint differs from recorded physical URI")
        original = None
        before = output / "host-before.json"
        if before.exists():
            blob = before.read_bytes()
            if hashlib.sha256(blob).hexdigest() != report["files"].get("host-before.json"):
                raise ValueError("missing or mismatched host snapshot receipt")
            original = json.loads(blob)
            if original["serial"] != serial:
                raise ValueError("snapshot serial differs from report")
        elif report.get("original_saved"):
            raise ValueError("missing pre-configuration snapshot")
        c.idle(lease)
        report["fence_confirmed"] = True
        restored = None
        if original is not None:
            radio = radio_factory(uri, serial)
            try:
                restored = radio.restore(original)
                _check_restored(original, restored)
            finally:
                radio.close()
        report["host_restored"] = True
        c.release(lease)
        report["released"] = True
        if restored is not None:
            report["files"]["host-restored.json"] = _save(
                output / "host-restored.json", _json(restored)
            )
        report["recovered"] = True
        report["passed"] = False
        _save(report_path, _json(report))
        path.unlink()
        return report


def verify_processed_scan(output: Path) -> dict[str, Any]:
    report: dict[str, Any] = json.loads((output / "report.json").read_bytes())
    if report["schema"] != "pluto.processed-scan-archive/v1":
        raise ValueError("unknown processed scan archive")

    def checked(name: str) -> bytes:
        data = (output / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != report["files"][name]:
            raise ValueError(f"archive digest mismatch: {name}")
        return data

    desc = checked("plan.json")
    p = json.loads(desc)
    plan = ProcessedPlan(
        tuple(ProcessedTarget(**t) for t in p["targets"]), p["sweeps"], p["queue_bytes"]
    )
    lease = ProcessedLease(report["session"], report["generation"], "")
    _admit(plan, report["discovery"], report["geometry"])
    if desc != plan.description():
        raise ValueError("noncanonical plan or wrong receiver geometry")
    request = checked("request.bin")
    images = tuple(request[72 + i * 44 + 28 : 72 + (i + 1) * 44] for i in range(len(plan.targets)))
    if request != plan.request(lease.session, lease.generation, images):
        raise ValueError("calibrated setup differs from plan")
    raw = checked("results.bin")
    records, summary = _rows(raw, plan, lease)
    if records != checked("records.jsonl") or any(report.get(k) != v for k, v in summary.items()):
        raise ValueError("decoded records or terminal evidence differs")
    original = json.loads(checked("host-before.json"))
    configured = json.loads(checked("configured.json"))
    _check_restored(original, json.loads(checked("host-restored.json")))
    if original["serial"] != report["serial"] or (
        configured["rate_hz"],
        configured["fpga_rate_hz"],
        configured["bandwidth_hz"],
        configured["decimation"],
        configured["fir"],
        configured["powerdown"],
        configured["gain_mode"],
    ) != (60_000_000, 60_000_000, 56_000_000, 0, 0, 0, report["gain_mode"]):
        raise ValueError("incorrect receiver configuration")
    if configured["gain_mode"] == "manual" and configured["gain_db"] != report["requested_gain_db"]:
        raise ValueError("manual gain differs from request")
    clean = all(report[k] for k in ("fence_confirmed", "host_restored", "released"))
    passed = (
        clean
        and summary["full_coverage"]
        and not report.get("recovered", False)
        and not report.get("error")
    )
    if bool(report["passed"]) != passed:
        raise ValueError("reported status disagrees with restoration or device terminal")
    return {"passed": passed, **summary}
