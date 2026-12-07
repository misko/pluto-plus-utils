from __future__ import annotations

import contextlib
import json
import os
import struct
import subprocess
import zlib

import pytest
from typer.testing import CliRunner

from pluto_plus.adaptive_scan_client import _connect
from pluto_plus.cli import app
from pluto_plus.processed_scan import (
    ProcessedClient,
    ProcessedPlan,
    ProcessedTarget,
)
from pluto_plus.processed_scan_record import record_processed_scan, verify_processed_scan
from pluto_plus.processed_scan_verify import decode_processed

URI = "ip:192.168.1.15"
SERIAL = "simulated-radio"
PLAN = ProcessedPlan(
    tuple(
        ProcessedTarget.for_channel(2, r, d)
        for r, d in (("xyz", 20), ("id", 100), ("edge-lower", 37))
    ),
    sweeps=2,
)
BINARY = os.environ.get("PPU_PROCESSED_TEST_SERVER")


class Frontend:
    def __init__(self, uri, serial):
        assert (uri, serial) == (URI, SERIAL)
        self.settings = dict(
            lo_hz=2400000000,
            rate_hz=10000000,
            fpga_rate_hz=10000000,
            bandwidth_hz=8000000,
            fir=0,
            powerdown=0,
            gain_mode="slow_attack",
            gain_db=25,
            decimation=0,
        )

    def snapshot(self, plan):
        return dict(
            serial=SERIAL, settings=dict(self.settings), slots=["ab" * 16 for _ in plan.targets]
        )

    def prepare(self, plan, gain_db, gain_mode):
        self.settings.update(
            rate_hz=60000000,
            fpga_rate_hz=60000000,
            bandwidth_hz=56000000,
            gain_db=gain_db,
            gain_mode=gain_mode,
            lo_hz=plan.targets[0].if_hz,
        )
        return self.settings, tuple(bytes([i + 1]) * 16 for i, _ in enumerate(plan.targets))

    def restore(self, original):
        self.settings = dict(original["settings"])
        return dict(original, fastlock_inactive=True)

    def close(self):
        pass


@contextlib.contextmanager
def server(scenario):
    if not BINARY:
        pytest.skip("set PPU_PROCESSED_TEST_SERVER to the compiled iiOD simulation fixture")
    with subprocess.Popen([BINARY, scenario], stdout=subprocess.PIPE) as p:
        try:
            port = int(p.stdout.readline())
            yield ProcessedClient(
                "192.168.1.15", connector=lambda host, unused, t: _connect("127.0.0.1", port, t)
            )
        finally:
            p.terminate()


def test_plan_and_cli():
    assert [v.if_hz for v in PLAN.targets] == [1341810376, 1308476563, 1209687500]
    request = PLAN.request(10, 20, (bytes(16),) * 3)
    assert (
        len(request) == 208
        and request[:4] == b"P60Q"
        and zlib.crc32(request[:-4]) == int.from_bytes(request[-4:], "little")
    )
    with pytest.raises(ValueError):
        ProcessedPlan((), 1)
    with pytest.raises(ValueError):
        ProcessedPlan(PLAN.targets, 86)
    assert CliRunner().invoke(app, ["scan", "processed", "--help"]).exit_code == 0


@pytest.mark.parametrize(
    "scenario,passed",
    [
        ("normal", True),
        ("empty", True),
        ("full", False),
        ("recall-fault", False),
        ("restore-fault", False),
    ],
)
def test_real_daemon_archive(tmp_path, scenario, passed):
    with server(scenario) as client:
        out = tmp_path / "scan"
        report = record_processed_scan(
            URI, SERIAL, out, PLAN, client=client, radio_factory=Frontend
        )
    assert (
        report["passed"] == passed
        and report["host_restored"]
        and report["fence_confirmed"]
        and report["released"]
    )
    assert verify_processed_scan(out)["passed"] == passed
    assert not (out / ".lease-private").exists()
    if scenario == "normal":
        rows = [json.loads(line) for line in (out / "records.jsonl").read_text().splitlines()]
        assert [r["kind"] for r in rows] == ["capabilities"] + [
            "visit",
            "xyz",
            "visit",
            "code5-low15",
            "fullsamp-d24",
            "visit",
            "edge",
        ] * 2 + ["terminal"]
        assert rows[4]["fields"]["width_bits"] == 15 and rows[5]["fields"]["width_bits"] == 16
        assert rows[7]["fields"]["side"] == "lower"
        damaged = bytearray((out / "results.bin").read_bytes())
        damaged[156 + 32] = 2
        start = 156
        end = start + 148
        damaged[end - 4 : end] = struct.pack("<I", zlib.crc32(damaged[start : end - 4]))
        with pytest.raises(ValueError, match="immutable plan"):
            list(decode_processed(damaged, PLAN, report["session"], report["generation"]))
        (out / "records.jsonl").write_bytes(b"{}")
        with pytest.raises(ValueError, match="digest"):
            verify_processed_scan(out)


def test_fence_before_restore_on_lost_run(tmp_path):
    events = []
    with server("slow") as client:

        class Interrupted(Frontend):
            def restore(self, before):
                events.append("restore")
                return super().restore(before)

        def interrupted(connection, request, queue):
            connection.sendall(f"PROC60RUN {len(request)}\n".encode() + request)
            raise ConnectionError("lost reply")

        original_idle = client.idle

        def idle(lease):
            original_idle(lease)
            events.append("idle")

        client.idle = idle
        client.run = interrupted
        with pytest.raises(ConnectionError):
            record_processed_scan(
                URI, SERIAL, tmp_path / "broken", PLAN, client=client, radio_factory=Interrupted
            )
    assert events == ["idle", "restore"]
    receipt = json.loads((tmp_path / "broken/report.json").read_bytes())
    assert not receipt["passed"] and receipt["released"]


def test_rejected_fence_blocks_restore(tmp_path):
    class Reject(ProcessedClient):
        def geometry(self):
            return {"channel_masks": [2, 2, 2, 2], "flags": 1}

        def discovery(self):
            return dict(readers=15, max_targets=48, max_visits=256, max_queue=4194304)

        def check(self, request):
            pass

        def claim(self, lease):
            class Conn:
                def close(self):
                    pass

            return Conn()

        def run(self, *args):
            raise ConnectionError("lost RUN")

        def idle(self, lease):
            raise RuntimeError("stale generation")

        def release(self, lease):
            raise AssertionError("unsafe RELEASE")

    class Guarded(Frontend):
        def restore(self, original):
            raise AssertionError("unsafe restore")

    with pytest.raises(ConnectionError):
        record_processed_scan(
            URI,
            SERIAL,
            tmp_path / "stale",
            PLAN,
            client=Reject("192.168.1.15"),
            radio_factory=Guarded,
        )
    report = json.loads((tmp_path / "stale/report.json").read_bytes())
    assert (
        not report["released"]
        and not report["fence_confirmed"]
        and "stale" in report["cleanup_error"]
    )


def test_portable_native_golden_and_corrupt_frames():
    """These bytes came from real iiOD's test backend and run on hosts without libiio."""
    from pathlib import Path

    data = (Path(__file__).parent / "data/processed-scan/native.bin").read_bytes()
    rows = list(decode_processed(data, PLAN, 111, 222))
    assert rows[-1]["visits"] == 6 and rows[-1]["records"] == 8
    assert rows[2]["metrics"]["cfo_hz"] is not None
    assert rows[4]["fields"]["confidence_mask"] == 32767
    assert rows[5]["fields"]["confidence_mask"] == 65535
    assert rows[7]["fields"]["side"] == "lower"
    for bad in (
        data[:-1],
        data[156:],
        data + data[-92:],
        data[:400] + bytes([data[400] ^ 128]) + data[401:],
    ):
        with pytest.raises(ValueError):
            list(decode_processed(bad, PLAN, 111, 222))
    with pytest.raises(ValueError, match="digest"):
        list(
            decode_processed(data, ProcessedPlan(tuple(reversed(PLAN.targets)), sweeps=2), 111, 222)
        )

    def mutate(offset, field, fmt, value):
        result = bytearray(data)
        size = struct.unpack_from("<H", result, offset + 6)[0]
        struct.pack_into(fmt, result, offset + field, value)
        checksum = offset + size - 4
        struct.pack_into("<I", result, checksum, zlib.crc32(result[offset:checksum]))
        return result

    first_visit, first_xyz = 156, 304
    arm = rows[1]["arm"]
    for corrupted in (
        mutate(first_visit, 32, "<I", 1),
        mutate(first_visit, 56, "<Q", 4_200_000_000),
        mutate(first_xyz, 32, "<I", 4),
        mutate(first_xyz, 36, "<I", 0xFFFF),
        mutate(first_xyz, 40, "<Q", arm - 1),
        mutate(first_xyz, 100, "<I", 3),
        mutate(len(data) - 92, 24, "<Q", 3),
    ):
        with pytest.raises(ValueError):
            list(decode_processed(corrupted, PLAN, 111, 222))


def test_fenced_recovery_after_cleanup_failure(tmp_path):
    from pluto_plus.processed_scan_record import recover_processed_scan

    out = tmp_path / "recover"
    with server("normal") as client:

        class FailsOnce(Frontend):
            def restore(self, original):
                raise OSError("simulated first restoration failure")

        with pytest.raises(OSError):
            record_processed_scan(URI, SERIAL, out, PLAN, client=client, radio_factory=FailsOnce)
        report = recover_processed_scan(out, client=client, radio_factory=Frontend)
        assert report["recovered"] and report["released"] and report["host_restored"]
        assert not report["passed"] and not verify_processed_scan(out)["passed"]
        assert not (out / ".lease-private").exists()


def test_mapped_channel_rejected_before_claim(tmp_path):
    """A published reader bit alone cannot admit another channel's tuning."""

    class Limited(ProcessedClient):
        def discovery(self):
            return dict(readers=1, max_targets=48, max_visits=256, max_queue=4194304)

        def geometry(self):
            return dict(
                recorder_magic=0x42495431,
                record_format=0x10001,
                flags=0,
                channel_masks=[2, 0, 0, 0],
            )

        def check(self, request):
            raise AssertionError("a denied channel reached the server check")

        def claim(self, lease):
            raise AssertionError("a denied channel acquired the frontend")

    plan = ProcessedPlan((ProcessedTarget.for_channel(1, "xyz", 20),))
    with pytest.raises(ValueError, match="channel 1"):
        record_processed_scan(
            URI,
            SERIAL,
            tmp_path / "denied",
            plan,
            client=Limited("192.168.1.15"),
            radio_factory=Frontend,
        )


def test_raw_frontend_restores_all_slots_without_tx_configuration(monkeypatch):
    import errno
    import sys
    from types import SimpleNamespace

    from pluto_plus.processed_scan_radio import ProcessedRadio

    class Attr:
        def __init__(self, get, put):
            self.get, self.put = get, put

        value = property(lambda self: self.get(), lambda self, v: self.put(v))

    def plain(v):
        return SimpleNamespace(value=v)

    state = {"lo": "2400000000", "active": None, "selected": 0}
    slots = {i: bytes([0x30 + i]) * 16 for i in range(8)}

    def read_active():
        if state["active"] is None:
            raise OSError(errno.EINVAL, "inactive")
        return str(state["active"])

    def tune(val):
        state.update(lo=str(int(val) // 2 * 2), active=None)

    def store(val):
        slots[int(val)] = (int(state["lo"]).to_bytes(8, "little")) * 2

    def load(val):
        slot, data = val.split()
        slots[int(slot)] = bytes(map(int, data.split(",")))

    lo = SimpleNamespace(
        attrs=dict(
            frequency=Attr(lambda: state["lo"], tune),
            fastlock_recall=Attr(read_active, lambda v: state.update(active=int(v))),
            fastlock_save=Attr(
                lambda: f"{state['selected']} " + ",".join(map(str, slots[state["selected"]])),
                lambda v: state.update(selected=int(v)),
            ),
            fastlock_store=Attr(None, store),
            fastlock_load=Attr(None, load),
            powerdown=plain("1"),
        )
    )
    rx = SimpleNamespace(
        attrs=dict(
            sampling_frequency=plain("10000000"),
            rf_bandwidth=plain("8000000"),
            filter_fir_en=plain("1"),
            gain_control_mode=plain("manual"),
            hardwaregain=plain("23.0 dB"),
        )
    )
    capture = SimpleNamespace(attrs=dict(sampling_frequency=plain("10000000")))
    adc = SimpleNamespace(
        channels=[
            SimpleNamespace(index=i, id=f"voltage{i}", scan_element=True, output=False)
            for i in range(2)
        ],
        find_channel=lambda name, output: capture,
        reg_read=lambda _: 0,
    )

    def physical(name, output):
        assert (name, output) in (("voltage0", False), ("altvoltage0", True))
        return lo if output else rx

    phy = SimpleNamespace(find_channel=physical)
    context = SimpleNamespace(
        attrs={"hw_serial": SERIAL},
        close=lambda: None,
        find_device=lambda name: {"ad9361-phy": phy, "cf-ad9361-lpc": adc}[name],
    )
    monkeypatch.setitem(sys.modules, "iio", SimpleNamespace(Context=lambda uri: context))
    radio = ProcessedRadio(URI, SERIAL)
    original = radio.snapshot(PLAN)
    configured, profiles = radio.prepare(PLAN, 42, "manual")
    assert len(original["slots"]) == 8 and len(profiles) == 3 and len(set(profiles)) == 3
    assert configured["fpga_rate_hz"] == configured["rate_hz"] == 60_000_000
    restored = radio.restore(original)
    assert restored["settings"] == original["settings"] and restored["slots"] == original["slots"]
