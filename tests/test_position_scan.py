from __future__ import annotations

import dataclasses
import json
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_adaptive_scan_radio import Radio
from test_continuous_scan import Socket

from pluto_plus import adaptive_scan as old
from pluto_plus.adaptive_scan_client import AdaptiveScanTransportError
from pluto_plus.continuous_scan import ContinuousSetup, ContinuousVisit
from pluto_plus.position_scan import (
    PositionCapabilities,
    PositionClient,
    PositionSession,
    PositionSetup,
    PositionTerminal,
    PositionVisit,
    VariableScanClient,
    build_position_setup,
)
from pluto_plus.position_scan_radio import PositionRadioOwner, prepare_position_scan_radio
from pluto_plus.position_scan_record import FREQUENCIES, record_position_scan
from pluto_plus.position_scan_verify import verify_position_scan
from pluto_plus.radio_lock import RadioLockError, acquire_radio_lock


def test_recorder_holds_station_lock_and_cleanup_runs_on_start_failure(tmp_path):
    output = tmp_path / "capture"
    with acquire_radio_lock("serial"), pytest.raises(RadioLockError):
        record_position_scan("ip:192.168.1.15", "serial", output)
    assert not output.exists()
    cleaned = []

    def fail(*args, **kwargs):
        raise RuntimeError("START failed")

    def cleanup():
        with pytest.raises(RadioLockError), acquire_radio_lock("serial"):
            pytest.fail("cleanup ran outside lock")
        cleaned.append(True)

    with pytest.raises(RuntimeError, match="START failed"):
        record_position_scan(
            "ip:192.168.1.15", "serial", output, owner_factory=fail, after_close_hook=cleanup
        )
    assert cleaned == [True]
    assert json.loads((output / "capture.json").read_text())["error"]


def setup(digest=b"a" * 32, *, frequencies=FREQUENCIES, version=6, dwells=None, rx_mask=3):
    value = build_position_setup(
        session=1,
        generation=2,
        seed=3,
        frequencies_hz=frequencies,
        analysis_digest=digest,
        protocol_version=version,
        dwell_ms=dwells,
        rx_mask=rx_mask,
    )
    return dataclasses.replace(
        value,
        targets=tuple(
            dataclasses.replace(
                t,
                profile_image=bytes([t.channel]) * 16,
                profile_crc32=zlib.crc32(bytes([t.channel]) * 16),
            )
            for t in value.targets
        ),
    )


def test_failed_device_terminal_preserves_evidence_and_restores(tmp_path):
    @dataclasses.dataclass
    class Preparation:
        setup: PositionSetup

    class Owner:
        def __init__(self, uri, serial, plan, **kwargs):
            self.preparation = Preparation(dataclasses.replace(plan, targets=setup().targets))
            kwargs["before_start_hook"](self.preparation)
            self.session = SimpleNamespace(
                terminal=PositionTerminal(
                    session=plan.session,
                    generation=plan.generation,
                    final_counter=0,
                    restore_before=0,
                    restore_after=1,
                    planned=0,
                    delivered=0,
                    skipped=0,
                    invalid=0,
                    cancelled=0,
                    iq_bytes=0,
                    state=old.TerminalState.FAILED,
                    reason=1,
                    error=-5,
                )
            )

        def visits(self):
            return iter(())

        def close(self):
            return SimpleNamespace(restoration={"fastlock_inactive": True})

    output = tmp_path / "failed"
    with pytest.raises(RuntimeError, match="device scan failed"):
        record_position_scan("ip:192.168.1.15", "serial", output, owner_factory=Owner)
    report = json.loads((output / "capture.json").read_text())
    assert report["terminal"]["error"] == -5
    assert report["host_restoration"]["fastlock_inactive"]
    assert (output / "visits.bin").stat().st_size == 140


def visit(sequence=0, plan=None, slot_generation=None):
    plan = plan or setup()
    n = len(plan.targets)
    target = plan.targets[sequence % n]
    start = (
        (1 << 32)
        - 100_000
        + sequence * 250_000
        + sequence // n * sum(t.dwell_ms for t in plan.targets) * 10_000
        + sum(t.dwell_ms for t in plan.targets[: sequence % n]) * 10_000
    )
    return PositionVisit(
        session=plan.session,
        generation=plan.generation,
        protocol_version=plan.protocol_version,
        target_count=n,
        visit=sequence,
        selection_counter=start - 220_000,
        transition_before=start - 220_000,
        load_after=start - 210_000,
        recall_before=start - 209_000,
        transition_after=start - 200_000,
        valid_start=start,
        valid_end=start + target.dwell_ms * 10_000,
        frequency_hz=target.frequency_hz,
        verified_frequency_hz=target.frequency_hz - 2,
        iq_bytes=target.dwell_ms * 40_000 * plan.rx_mask.bit_count(),
        rx_mask=plan.rx_mask,
        requested_dwell_ms=target.dwell_ms,
        missing_samples_before=0,
        analog_bandwidth_hz=8_000_000,
        source_rate_hz=10_000_000,
        target=target.channel,
        profile=target.profile,
        result=old.VisitResult.COMPLETE,
        eligible_mask=(1 << target.channel) if plan.protocol_version >= 7 else 0xFF_FFFF,
        effective_weight=65536,
        profile_crc32=123,
        original_profile_crc32=target.profile_crc32,
        slot_generation=sequence // 8 + 1 if slot_generation is None else slot_generation,
        sweep=sequence // n,
        plan_digest=plan.analysis_digest,
    )


@pytest.mark.parametrize(
    "record,codec",
    [
        (PositionCapabilities(), PositionCapabilities),
        (setup(), PositionSetup),
        (visit(23), PositionVisit),
    ],
)
def test_v6_canonical_round_trip_corruption_and_legacy_rejection(record, codec):
    raw = record.pack()
    assert codec.unpack(raw) == record
    for broken in old.corruptions(raw):
        with pytest.raises(old.AdaptiveScanProtocolError):
            codec.unpack(broken)
    if isinstance(record, PositionSetup):
        with pytest.raises(old.AdaptiveScanProtocolError):
            ContinuousSetup.unpack(raw)
    if isinstance(record, PositionVisit):
        with pytest.raises(old.AdaptiveScanProtocolError):
            ContinuousVisit.unpack(raw)


def test_multiple_wraps_rollover_delayed_receipts_and_bound_slot_state():
    session = PositionSession(PositionClient("fixture"), Socket(), "device", setup())
    delayed = [PositionVisit.unpack(visit(i).pack()) for i in range(96)]
    for item in delayed:
        session._validate_visit(item)
    assert session._last_valid_end > 1 << 32
    assert session._slot_generations == list(range(12, 13)) * 8
    wrong = dataclasses.replace(visit(96), slot_generation=1)
    with pytest.raises(AdaptiveScanTransportError, match="generation"):
        session._validate_visit(wrong)
    wrong = dataclasses.replace(visit(96), plan_digest=b"b" * 32)
    with pytest.raises(AdaptiveScanTransportError, match="plan"):
        session._validate_visit(wrong)


@pytest.mark.parametrize("partial_samples", [0, 100])
def test_cancelled_guard_terminal_bounds_actual_iq_not_planned_interval(partial_samples):
    session = PositionSession(PositionClient("fixture"), Socket(), "device", setup())
    first = visit()
    session._validate_visit(first)
    planned = visit(1)
    cancelled = dataclasses.replace(
        planned,
        result=old.VisitResult.CANCELLED,
        valid_end=planned.valid_start + partial_samples,
        iq_bytes=partial_samples * 8,
    )
    session._validate_visit(PositionVisit.unpack(cancelled.pack()))
    actual_end = cancelled.valid_end if partial_samples else cancelled.transition_after
    terminal = PositionTerminal(
        session=1,
        generation=2,
        final_counter=actual_end,
        restore_before=actual_end + 1,
        restore_after=actual_end + 2,
        planned=2,
        delivered=1,
        skipped=0,
        invalid=0,
        cancelled=1,
        iq_bytes=first.iq_bytes + cancelled.iq_bytes,
        state=old.TerminalState.CANCELLED,
        reason=2,
        error=0,
    )
    session._validate_terminal(PositionTerminal.unpack(terminal.pack()))
    if not partial_samples:
        assert terminal.final_counter < cancelled.valid_start
        assert cancelled.valid_start == cancelled.valid_end
    with pytest.raises(AdaptiveScanTransportError, match="regressed"):
        session._validate_terminal(dataclasses.replace(terminal, final_counter=actual_end - 1))


def test_old_device_rejected_before_radio_mutation():
    client = PositionClient("fixture", connector=lambda *_: Socket(b"-38\n"))
    with pytest.raises(AdaptiveScanTransportError):
        PositionRadioOwner.start(
            "ip:192.168.1.15",
            "serial",
            setup(),
            client_factory=lambda _: client,
            radio_factory=lambda *_: pytest.fail("radio mutated"),
        )


def test_prepare_24_immutable_profiles_and_failure_restore():
    radio = Radio("ip:192.168.1.15", "serial")
    receipt = prepare_position_scan_radio(
        "ip:192.168.1.15", "serial", setup(), radio_factory=lambda *_: radio
    )
    assert len(receipt.profile_words) == 24
    assert PositionSetup.unpack(receipt.setup.pack()) == receipt.setup
    assert radio.active is None
    for target in receipt.setup.targets[:8]:
        assert bytes(radio.profiles[target.profile]) == target.profile_image
    failed = Radio("ip:192.168.1.15", "serial", bad_recall=True)
    with pytest.raises(Exception, match="recall"):
        prepare_position_scan_radio(
            "ip:192.168.1.15", "serial", setup(), radio_factory=lambda *_: failed
        )
    assert failed.restored and failed.closed


@pytest.mark.parametrize("guard_cancel", [False, True])
def test_saved_iq_independent_verifier_rejects_rehashed_mislabel(tmp_path, guard_cancel):
    @dataclasses.dataclass
    class Preparation:
        setup: PositionSetup

    class Owner:
        def __init__(self, uri, serial, plan, **kwargs):
            # Bind exactly the recorder's generated session/plan identity.
            prepared = dataclasses.replace(plan, targets=setup().targets)
            self.preparation = Preparation(prepared)
            kwargs["before_start_hook"](self.preparation)
            self.session = SimpleNamespace(terminal=None)
            self.prepared = prepared

        def visits(self):
            for sequence in range(48):
                yield SimpleNamespace(record=visit(sequence, self.prepared), iq=bytes(1_600_000))
            last = visit(47, self.prepared)
            final_counter = last.valid_end
            if guard_cancel:
                planned = visit(48, self.prepared)
                empty = dataclasses.replace(
                    planned,
                    result=old.VisitResult.CANCELLED,
                    valid_end=planned.valid_start,
                    iq_bytes=0,
                )
                yield SimpleNamespace(record=empty, iq=b"")
                final_counter = empty.transition_after + 1
                assert final_counter < empty.valid_start
            self.session.terminal = PositionTerminal(
                session=self.prepared.session,
                generation=self.prepared.generation,
                final_counter=final_counter,
                restore_before=final_counter,
                restore_after=final_counter + 1,
                planned=48 + int(guard_cancel),
                delivered=48,
                skipped=0,
                invalid=0,
                cancelled=int(guard_cancel),
                iq_bytes=48 * 1_600_000,
                state=old.TerminalState.COMPLETED,
                reason=2,
                error=0,
            )

        def close(self):
            return SimpleNamespace(restoration={"fastlock_inactive": True})

    output = tmp_path / "recording"
    record_position_scan("ip:192.168.1.15", "serial", output, owner_factory=Owner)
    result = verify_position_scan(output)
    assert result["complete"] == 48 and result["verified"]
    with (output / "visits.bin").open("r+b") as stream:
        stream.seek(4)
        raw = bytearray(stream.read(224))
        struct.pack_into("<I", raw, 112, 1)
        struct.pack_into("<I", raw, 220, zlib.crc32(raw[:220]))
        stream.seek(4)
        stream.write(raw)
    with pytest.raises(ValueError, match="identity/order"):
        verify_position_scan(output)


def frequencies(count):
    return tuple(1_100_000_000 + 1_000_000 * i for i in range(count))


def sequence_records(plan, sweeps):
    # Mirror a radio with the first eight targets resident. Compute the fixture
    # mapping independently and carry it across partial wraps.
    resident = list(range(8))
    generations = [1] * 8
    for i in range(len(plan.targets) * sweeps):
        target = plan.targets[i % len(plan.targets)]
        slot = target.profile
        if resident[slot] != target.channel:
            generations[slot] += 1
            resident[slot] = target.channel
        yield visit(i, plan, generations[slot])


@pytest.mark.parametrize("count", [1, 2, 7, 8, 9, 21, 24, 32, 33, 48])
def test_variable_counts_and_generation_skip_replacement(count):
    plan = setup(frequencies=frequencies(count), version=7)
    raw = plan.pack()
    assert len(raw) == 2080
    assert struct.unpack_from("<I", raw, 96)[0] == count
    assert not any(raw[144 + count * 40 : 2076])
    assert PositionSetup.unpack(raw, 7) == plan
    with pytest.raises(old.AdaptiveScanProtocolError):
        PositionSetup.unpack(raw, 6)
    session = PositionSession(VariableScanClient("fixture"), Socket(), "device", plan)
    for record in sequence_records(plan, 3):
        data = record.pack()
        assert len(data) == 232
        assert struct.unpack_from("<II", data, 220) == (record.eligible_mask >> 32, count)
        parsed = PositionVisit.unpack(data, 7)
        assert parsed == record
        session._validate_visit(parsed)
    if count <= 8:
        assert session._slot_generations == [1] * 8


def test_single_if_releases_fastlock_and_prepares_only_the_active_slot():
    radio = Radio("ip:192.168.1.15", "serial")
    preparation = prepare_position_scan_radio(
        "ip:192.168.1.15",
        "serial",
        setup(frequencies=frequencies(1), version=7),
        radio_factory=lambda *_: radio,
    )
    assert len(preparation.profile_words) == 1 and radio.active is None
    assert PositionSetup.unpack(preparation.setup.pack(), 7) == preparation.setup


class RFPLLRadio(Radio):
    """Model the Linux half-rate clock and full-Hz profile word decoder separately."""

    def __init__(self):
        super().__init__("ip:192.168.1.15", "serial")
        self.calibrations = []

    @staticmethod
    def achieved(command):
        reference, modulus = 80_000_000, 8_388_593
        vco = command & ~1
        divisor = 1
        while vco <= 6_000_000_000:
            vco *= 2
            divisor *= 2
        integer, remainder = divmod(vco, reference)
        fraction = (remainder * modulus + reference // 2) // reference
        return (reference * integer + reference * fraction // modulus) // divisor

    def write_center_frequency_bufferless(self, command):
        if (command & ~1) != self.cached_frequency:
            self.frequency = self.achieved(command)
            self.cached_frequency = self.frequency & ~1
            self.active = None

    def read_center_frequency(self):
        return self.frequency & ~1

    def store_rx_fastlock_profile(self, profile):
        assert self.active is None
        self.calibrations.append(self.frequency)
        return super().store_rx_fastlock_profile(profile)


def test_v7_half_rate_calibration_preserves_all_48_nominal_ifs():
    nominal = FREQUENCIES + tuple(hz + 7_500_000 for hz in FREQUENCIES)
    radio = RFPLLRadio()
    assert [i for i, hz in enumerate(nominal) if abs(radio.achieved(hz) - hz) > 2] == [
        32,
        33,
        41,
        42,
        47,
    ]
    preparation = prepare_position_scan_radio(
        radio.identity.uri,
        "serial",
        setup(frequencies=nominal, version=7),
        radio_factory=lambda *_: radio,
    )
    assert tuple(t.frequency_hz for t in preparation.setup.targets) == nominal
    pairs = zip(radio.calibrations, nominal, strict=True)
    assert all(abs(actual - hz) <= 2 for actual, hz in pairs)
    assert radio.active is None


@pytest.mark.parametrize(
    "nominal",
    [
        (3_100_000_023,),  # Upper even reads +3; lower neighbor satisfies the strict check.
        (3_100_000_014,),  # Even command reads -4; upper neighbor satisfies it.
        (3_100_000_013,),  # Even readback is -3 while the full-Hz profile is good at -2.
        (70_000_000, 70_000_001, 6_000_000_000, 5_999_999_999, 70_000_000),
        (1_234_567_891, 1_234_567_892, 1_234_567_891, 1_234_567_891),
    ],
)
def test_v7_half_rate_neighbors_repeated_endpoints_and_single_if_restore(nominal):
    from pluto_plus.adaptive_scan_radio import restore_adaptive_scan_radio

    radio = RFPLLRadio()
    plan = setup(frequencies=nominal, version=7)
    preparation = prepare_position_scan_radio(
        radio.identity.uri, "serial", plan, radio_factory=lambda *_: radio
    )
    assert tuple(t.frequency_hz for t in preparation.setup.targets) == nominal
    pairs = zip(radio.calibrations, nominal, strict=True)
    assert all(abs(actual - hz) <= 2 for actual, hz in pairs)
    assert len(radio.profiles) == len(nominal) and radio.active is None
    restored = restore_adaptive_scan_radio(preparation, radio_factory=lambda *_: radio)
    assert restored.fastlock_inactive and restored.observed == preparation.original


def test_v7_immutable_tuning_miss_aborts_and_restores():
    class StuckRadio(RFPLLRadio):
        def read_center_frequency(self):
            return super().read_center_frequency() + 50

    radio = StuckRadio()
    with pytest.raises(Exception, match="cannot meet profile tolerance"):
        prepare_position_scan_radio(
            radio.identity.uri,
            "serial",
            setup(frequencies=frequencies(1), version=7),
            radio_factory=lambda *_: radio,
        )
    assert radio.restored and radio.closed and not radio.calibrations


def test_variable_plan_negotiation_and_wire_rejections():
    plan = setup(frequencies=frequencies(48), version=7)
    caps = PositionCapabilities(protocol_version=7, maximum_targets=48)
    assert PositionCapabilities.unpack(caps.pack(), 7) == caps
    with pytest.raises(old.AdaptiveScanProtocolError):
        PositionCapabilities.unpack(caps.pack())
    for invalid in (0, 49):
        with pytest.raises(ValueError):
            setup(frequencies=frequencies(invalid), version=7)
    for n in (1, 21, 48):
        with pytest.raises(ValueError):
            setup(frequencies=frequencies(n))
    first = next(sequence_records(plan, 1))
    with pytest.raises(old.AdaptiveScanProtocolError, match="identity"):
        dataclasses.replace(first, eligible_mask=1 << 32).pack()
    altered = bytearray(setup(frequencies=frequencies(21), version=7).pack())
    altered[144 + 21 * 40] = 1
    with pytest.raises(old.AdaptiveScanProtocolError, match="reserved"):
        PositionSetup.unpack(old._finish(altered), 7)
    unknown = VariableScanClient("fixture", connector=lambda *_: Socket(b"-38\n"))
    with pytest.raises(AdaptiveScanTransportError):
        PositionRadioOwner.start(
            "ip:192.168.1.15",
            "serial",
            plan,
            client_factory=lambda _: unknown,
            radio_factory=lambda *_: pytest.fail("mutated unsupported peer"),
        )
    conn = Socket(b"96\n" + caps.pack())
    assert VariableScanClient("fixture", connector=lambda *_: conn).capabilities() == caps
    assert conn.sent == b"SCANCAPS7 96\n"


def test_saved_variable_high_mask_and_generations(tmp_path):
    @dataclasses.dataclass
    class Preparation:
        setup: PositionSetup

    class Owner:
        def __init__(self, uri, serial, plan, **kwargs):
            assert kwargs["samples_per_block"] == 200_000
            self.plan = dataclasses.replace(
                plan, targets=setup(frequencies=frequencies(33), version=7).targets
            )
            self.preparation = Preparation(self.plan)
            kwargs["before_start_hook"](self.preparation)
            self.session = SimpleNamespace(terminal=None)

        def visits(self):
            iq = bytes(1_600_000)
            for record in sequence_records(self.plan, 2):
                yield SimpleNamespace(record=record, iq=iq)
            self.session.terminal = PositionTerminal(
                protocol_version=7,
                session=self.plan.session,
                generation=self.plan.generation,
                final_counter=record.valid_end,
                restore_before=record.valid_end,
                restore_after=record.valid_end + 1,
                planned=66,
                delivered=66,
                skipped=0,
                invalid=0,
                cancelled=0,
                iq_bytes=66 * len(iq),
                state=old.TerminalState.COMPLETED,
                reason=2,
                error=0,
            )

        def close(self):
            return SimpleNamespace(restoration={"fastlock_inactive": True})

    path = tmp_path / "scan"
    record_position_scan(
        "ip:192.168.1.15", "serial", path, frequencies_hz=frequencies(33), owner_factory=Owner
    )
    checked = verify_position_scan(path)
    assert checked["complete_by_target"] == dict.fromkeys(range(33), 2)
    assert checked["timing"]["revisit"]["count"] == 33
    with (path / "visits.bin").open("r+b") as records:
        address = 32 * (4 + 232 + 8 + 1_600_000) + 4
        records.seek(address)
        damaged = bytearray(records.read(232))
        struct.pack_into("<I", damaged, 220, 0)
        records.seek(address)
        records.write(old._finish(damaged))
    with pytest.raises(ValueError, match="mask"):
        verify_position_scan(path)


def test_variable_status_control_terminal_stream():
    from pluto_plus.continuous_scan import ContinuousState
    from pluto_plus.position_scan import PositionControl, PositionStatus

    plan = setup(version=7, frequencies=frequencies(1))
    rec = next(sequence_records(plan, 1))
    terminal = PositionTerminal(
        session=1,
        generation=2,
        final_counter=rec.valid_end,
        restore_before=rec.valid_end,
        restore_after=rec.valid_end + 1,
        planned=1,
        delivered=1,
        skipped=0,
        invalid=0,
        cancelled=0,
        iq_bytes=1_600_000,
        state=old.TerminalState.COMPLETED,
        reason=2,
        error=0,
        protocol_version=7,
    )
    response = (
        b"0\n232\n"
        + rec.pack()
        + b"1600000\n"
        + bytes(1_600_000)
        + b"128\n"
        + terminal.pack()
        + b"0\n"
    )
    conn = Socket(response)
    client = VariableScanClient("fixture", connector=lambda *_: conn)
    session = client.start(plan)
    assert [v.record for v in session.visits()] == [rec] and session.terminal == terminal
    assert (
        conn.sent
        == b"OPENM cf-ad9361-lpc 100000 0000000f 2080\n" + plan.pack() + b"READSCAN cf-ad9361-lpc\n"
    )

    ctrl = PositionControl(7, 1, 2, False, 7)
    status = PositionStatus(
        request=7,
        session=1,
        generation=2,
        planned=50,
        delivered=48,
        counter=1000,
        valid_start=1,
        valid_end=500,
        sweep=1,
        state=ContinuousState.RUNNING,
        target=40,
        queued_visits=0,
        error=0,
        terminal_state=0,
        reason=0,
        restore_after=0,
        restored_flags=0,
        protocol_version=7,
    )
    assert PositionStatus.unpack(status.pack(), 7) == status
    assert PositionControl.unpack(ctrl.pack(), 7) == ctrl
    for command, stop in (("SCANSTATUS7", False), ("SCANSTOP7", True)):
        conn = Socket(b"128\n" + status.pack())
        client = VariableScanClient("fixture", connector=lambda *_, conn=conn: conn)
        assert client.control("adc", ctrl, stop=stop) == status
        assert conn.sent == f"{command} adc 48\n".encode() + ctrl.pack()


def test_v7_firmware_golden_frames_round_trip_without_byte_changes():
    # These packets come from the iiOD C session harness on an actual 48-target plan.
    directory = Path(__file__).parent / "data" / "ordered-scan-v7"
    raw = (directory / "setup7.bin").read_bytes()
    plan = PositionSetup.unpack(raw, 7)
    assert len(plan.targets) == 48 and plan.pack() == raw
    raw = (directory / "visit7.bin").read_bytes()
    record = PositionVisit.unpack(raw, 7)
    assert record.target == 47 and record.eligible_mask == 1 << 47 and record.pack() == raw
    raw = (directory / "terminal7.bin").read_bytes()
    terminal = PositionTerminal.unpack(raw, 7)
    assert terminal.planned == 97 and terminal.pack() == raw


@pytest.mark.parametrize("dwells", [(20, 100) * 24, (100,) * 48, (20, 33, 99)])
def test_v8_plan_receipts_negotiate_target_specific_counter_support(dwells):
    from pluto_plus.position_scan import DwellScanClient

    plan = setup(frequencies=frequencies(len(dwells)), version=8, dwells=dwells)
    assert plan.dwell_ms == max(dwells)
    assert plan.maximum_revisit_ms >= sum(dwells) + 20 * len(dwells)
    assert plan.maximum_queue_bytes == 51_200_000
    raw = plan.pack()
    assert len(raw) == 2272
    assert struct.unpack_from("<I", raw, 52)[0] == max(dwells)
    assert [
        struct.unpack_from("<I", raw, 144 + i * 44 + 40)[0] for i in range(len(dwells))
    ] == list(dwells)
    assert PositionSetup.unpack(raw, 8) == plan
    for offset, wrong in [(52, 10), (184, 0), (2264, 1)]:
        malformed = bytearray(raw)
        struct.pack_into("<I", malformed, offset, wrong)
        with pytest.raises(old.AdaptiveScanProtocolError):
            PositionSetup.unpack(old._finish(malformed), 8)
    caps = PositionCapabilities(maximum_targets=48, maximum_dwell_ms=100, protocol_version=8)
    sock = Socket(b"96\n" + caps.pack())
    client = DwellScanClient("fixture", connector=lambda *_: sock)
    assert client.capabilities() == caps
    assert sock.sent == b"SCANCAPS8 96\n"
    session = PositionSession(client, sock, "device", plan)
    for rec in sequence_records(plan, 2):
        payload = rec.pack()
        assert (
            len(payload) == 236 and struct.unpack_from("<I", payload, 228)[0] == dwells[rec.target]
        )
        assert rec.iq_bytes == dwells[rec.target] * 80_000
        parsed = PositionVisit.unpack(payload, 8)
        assert parsed == rec
        session._validate_visit(parsed)
    last = rec
    failed_gap = dataclasses.replace(last, missing_samples_before=1)
    with pytest.raises(old.AdaptiveScanProtocolError, match="outcome"):
        failed_gap.pack()
    for result in (old.VisitResult.SKIP_CAPACITY, old.VisitResult.SKIP_AGE):
        with pytest.raises(old.AdaptiveScanProtocolError, match="outcome"):
            dataclasses.replace(last, result=result).pack()
    wrong_dwell = 100 if last.requested_dwell_ms != 100 else 20
    forged = dataclasses.replace(
        last,
        requested_dwell_ms=wrong_dwell,
        valid_end=last.valid_start + wrong_dwell * 10_000,
        iq_bytes=wrong_dwell * 80_000,
    )
    with pytest.raises(old.AdaptiveScanProtocolError, match="queue budget"):
        dataclasses.replace(plan, maximum_queue_bytes=max(dwells) * 80_000 - 1).validate()
    with pytest.raises(AdaptiveScanTransportError, match="dwell"):
        session._validate_visit(forged)
    for samples in (0, 327_681):
        if samples > last.requested_dwell_ms * 10_000:
            continue
        partial = dataclasses.replace(
            last,
            result=old.VisitResult.CANCELLED,
            valid_end=last.valid_start + samples,
            iq_bytes=samples * 8,
        )
        assert PositionVisit.unpack(partial.pack(), 8) == partial


@pytest.mark.parametrize("bad", [(), (20, 100, 20), (19,), (101,), (True,), (20.5,)])
def test_v8_invalid_dwell_fails_before_acquisition(tmp_path, bad):
    path = tmp_path / "capture"
    with pytest.raises(ValueError, match="one per IF"):
        record_position_scan(
            "ip:192.168.1.15", "serial", path, frequencies_hz=frequencies(2), dwell_ms=bad
        )
    assert not path.exists()


@pytest.mark.parametrize("rx_mask", [1, 3])
def test_v8_archive_verifies_each_dwell_and_rejects_rehashed_wrong_receipt(tmp_path, rx_mask):
    from pluto_plus.position_scan import DwellScanClient

    @dataclasses.dataclass
    class Preparation:
        setup: PositionSetup

    class Owner:
        def __init__(self, uri, serial, plan, **kwargs):
            assert kwargs["samples_per_block"] == 200_000
            self.plan = setup(
                plan.analysis_digest,
                frequencies=frequencies(2),
                version=8,
                dwells=(20, 100),
                rx_mask=plan.rx_mask,
            )
            self.plan = dataclasses.replace(
                self.plan, session=plan.session, generation=plan.generation, seed=plan.seed
            )
            self.preparation = Preparation(self.plan)
            self.session = PositionSession(
                DwellScanClient("fixture"), Socket(), "device", self.plan
            )
            kwargs["before_start_hook"](self.preparation)

        def visits(self):
            for record in sequence_records(self.plan, 2):
                self.session._validate_visit(record)
                yield SimpleNamespace(record=record, iq=bytes(record.iq_bytes))
            self.session.terminal = PositionTerminal(
                protocol_version=8,
                session=self.plan.session,
                generation=self.plan.generation,
                final_counter=record.valid_end,
                restore_before=record.valid_end,
                restore_after=record.valid_end + 1,
                planned=4,
                delivered=4,
                skipped=0,
                invalid=0,
                cancelled=0,
                iq_bytes=9_600_000 * rx_mask.bit_count(),
                state=old.TerminalState.COMPLETED,
                reason=2,
                error=0,
            )

        def close(self):
            return SimpleNamespace(restoration={"fastlock_inactive": True})

    path = tmp_path / "archive"
    record_position_scan(
        "ip:192.168.1.15",
        "serial",
        path,
        frequencies_hz=frequencies(2),
        dwell_ms=(20, 100),
        rx_mask=rx_mask,
        owner_factory=Owner,
    )
    report = verify_position_scan(path)
    assert report["window_samples"] == [200_000, 1_000_000]
    assert report["complete_by_target"] == {0: 2, 1: 2}
    assert report["rx_mask"] == rx_mask
    assert report["iq_bytes"] == 9_600_000 * rx_mask.bit_count()
    with (path / "visits.bin").open("r+b") as stream:
        stream.seek(4 + 236 + 8 + 800_000 * rx_mask.bit_count() + 4)
        raw = bytearray(stream.read(236))
        malformed = bytearray(raw)
        struct.pack_into("<I", malformed, 184, 1 if rx_mask == 3 else 3)
        stream.seek(-236, 1)
        stream.write(old._finish(malformed))
        stream.flush()
        with pytest.raises(ValueError, match="visit geometry"):
            verify_position_scan(path)
        malformed = bytearray(raw)
        struct.pack_into("<I", malformed, 120, int(old.VisitResult.SKIP_AGE))
        stream.seek(-236, 1)
        stream.write(old._finish(malformed))
        stream.flush()
        with pytest.raises(ValueError, match="skipped visit contains IQ"):
            verify_position_scan(path)
        struct.pack_into("<I", raw, 228, 20)
        stream.seek(-236, 1)
        stream.write(old._finish(raw))
    with pytest.raises(ValueError, match="receipt dwell"):
        verify_position_scan(path)


def test_v8_firmware_golden_packets_round_trip():
    directory = Path(__file__).parent / "data" / "ordered-scan-v8"
    for name, cls in (
        ("caps", PositionCapabilities),
        ("setup", PositionSetup),
        ("visit", PositionVisit),
        ("terminal", PositionTerminal),
    ):
        raw = (directory / f"{name}8.bin").read_bytes()
        assert cls.unpack(raw, 8).pack() == raw
    plan = PositionSetup.unpack((directory / "setup8.bin").read_bytes(), 8)
    assert len(plan.targets) == 48
    assert [row.dwell_ms for row in plan.targets[:4]] == [20, 100, 37, 100]
    record = PositionVisit.unpack((directory / "visit8.bin").read_bytes(), 8)
    assert (record.target, record.requested_dwell_ms, record.iq_bytes) == (47, 100, 8_000_000)


def test_v8_negotiation_rejects_v7_before_any_hardware_change():
    from pluto_plus.position_scan import DwellScanClient

    caps = PositionCapabilities(maximum_targets=48, protocol_version=7)
    sock = Socket(b"96\n" + caps.pack())
    with pytest.raises(old.AdaptiveScanProtocolError):
        PositionRadioOwner.start(
            "ip:192.168.1.15",
            "serial",
            setup(frequencies=frequencies(2), version=8, dwells=100),
            client_factory=lambda host: DwellScanClient(host, connector=lambda *_: sock),
            radio_factory=lambda *_: pytest.fail("unexpected RF access"),
        )
    assert sock.sent == b"SCANCAPS8 96\n"


def test_v8_cli_preserves_frequency_and_dwell_order(monkeypatch, tmp_path):
    import sys

    from pluto_plus import position_scan_record as recorder

    seen = {}

    def record(*args, **kwargs):
        seen.update(kwargs)
        return {}

    monkeypatch.setattr(recorder, "record_position_scan", record)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "scan",
            "--uri",
            "ip:192.168.1.15",
            "--serial",
            "test",
            "--output",
            str(tmp_path),
            "--rx1-only",
            "--if-hz",
            "1250000000",
            "--dwell-ms",
            "20",
            "--if-hz",
            "1500000000",
            "--dwell-ms",
            "100",
        ],
    )
    recorder.main()
    assert seen["frequencies_hz"] == (1_250_000_000, 1_500_000_000)
    assert seen["dwell_ms"] == [20, 100]
    assert seen["rx_mask"] == 1


@pytest.mark.parametrize("version,expected", [(6, 16), (7, 16), (8, 24)])
def test_position_dma_depth_and_restore(version, expected):
    from pluto_plus.adaptive_scan_radio import restore_adaptive_scan_radio

    class RecordingRadio(Radio):
        def configure_kernel_buffers(self, count):
            calls.append(count)
            return super().configure_kernel_buffers(count)

    calls = []
    radio = RecordingRadio("ip:192.168.1.15", "serial")
    baseline = radio.read_kernel_buffers_count()
    plan = setup(version=version, dwells=(37, 99) * 12 if version == 8 else None)
    prepared = prepare_position_scan_radio(
        radio.identity.uri, "serial", plan, radio_factory=lambda *_: radio
    )
    assert prepared.configured_kernel_buffers == expected == radio.read_kernel_buffers_count()
    restored = restore_adaptive_scan_radio(prepared, radio_factory=lambda *_: radio)
    assert calls == [expected, baseline]
    assert restored.observed_kernel_buffers == baseline == radio.read_kernel_buffers_count()


def test_v8_rejects_partial_kernel_buffer_allocation_and_restores():
    class ShortRadio(Radio):
        def configure_kernel_buffers(self, count):
            self.kernel_buffers = 16 if count == 24 else count
            return count

    radio = ShortRadio("ip:192.168.1.15", "serial")
    baseline = radio.read_kernel_buffers_count()
    from pluto_plus.errors import RadioConfigurationError

    with pytest.raises(RadioConfigurationError, match="variable-dwell RX kernel buffer count"):
        prepare_position_scan_radio(
            radio.identity.uri,
            "serial",
            setup(frequencies=frequencies(2), version=8, dwells=(37, 99)),
            radio_factory=lambda *_: radio,
        )
    assert radio.read_kernel_buffers_count() == baseline and not radio.profiles


def test_rx1_negotiation_lease_and_payload_geometry():
    from pluto_plus.position_scan import DwellScanClient

    directory = Path(__file__).parent / "data" / "ordered-scan-v8"
    caps = (directory / "caps8rx1.bin").read_bytes()
    plan = PositionSetup.unpack((directory / "setup8rx1.bin").read_bytes(), 8)
    visit = PositionVisit.unpack((directory / "visit8rx1.bin").read_bytes(), 8)
    assert plan.rx_mask == visit.rx_mask == 1
    assert visit.iq_bytes == 4 * (visit.valid_end - visit.valid_start)
    cap_sock, scan_sock = Socket(b"96\n" + caps), Socket(b"0\n")
    sockets = iter((cap_sock, scan_sock))
    client = DwellScanClient("fixture", connector=lambda *_: next(sockets))
    assert client.capabilities(rx_mask=1).rx_mask == 1
    assert cap_sock.sent == b"SCANCAPS8RX1 96\n"
    client.start(plan)
    assert scan_sock.sent.startswith(b"OPENM cf-ad9361-lpc 200000 00000003 2272\n" + plan.pack())
    with pytest.raises(old.AdaptiveScanProtocolError):
        dataclasses.replace(visit, iq_bytes=2 * visit.iq_bytes).pack()


@pytest.mark.parametrize("unsupported", [False, True])
def test_rx1_rejects_legacy_dual_caps_before_radio_access(unsupported):
    from pluto_plus.position_scan import DwellScanClient

    legacy = (Path(__file__).parent / "data" / "ordered-scan-v8" / "caps8.bin").read_bytes()
    sock = Socket(b"-38\n" if unsupported else b"96\n" + legacy)
    with pytest.raises(AdaptiveScanTransportError):
        PositionRadioOwner.start(
            "ip:192.168.1.15",
            "serial",
            setup(version=8, dwells=20, rx_mask=1),
            client_factory=lambda host: DwellScanClient(host, connector=lambda *_: sock),
            radio_factory=lambda *_: pytest.fail("unexpected RF access"),
        )
    assert sock.sent == b"SCANCAPS8RX1 96\n"


def test_rx1_default_plan_uses_v8_and_20ms(tmp_path):
    def capture_setup(uri, serial, plan, **kwargs):
        assert plan.protocol_version == 8 and plan.rx_mask == 1
        assert [row.frequency_hz for row in plan.targets] == list(FREQUENCIES)
        assert all(row.dwell_ms == 20 for row in plan.targets)
        raise RuntimeError("observed setup")

    with pytest.raises(RuntimeError, match="observed setup"):
        record_position_scan(
            "ip:192.168.1.15", "serial", tmp_path / "scan", rx_mask=1, owner_factory=capture_setup
        )


def test_rx1_prepares_single_receiver_and_restores_state(monkeypatch):
    from pluto_plus import position_scan_radio
    from pluto_plus.adaptive_scan_radio import restore_adaptive_scan_radio

    radio = Radio("ip:192.168.1.15", "serial")
    before = radio.read_receiver_settings_readback()
    buffers = radio.read_kernel_buffers_count()

    def factory(uri, serial, rx_mask):
        assert (uri, serial, rx_mask) == (radio.identity.uri, radio.identity.serial, 1)
        return radio

    monkeypatch.setattr(position_scan_radio, "_default_factory", factory)
    prepared = prepare_position_scan_radio(
        radio.identity.uri,
        "serial",
        setup(version=8, frequencies=frequencies(2), dwells=20, rx_mask=1),
    )
    assert prepared.configured.channels == (0,)
    assert prepared.configured.gain_db == (40.0,)
    assert radio.read_kernel_buffers_count() == 24
    restore_adaptive_scan_radio(prepared, radio_factory=lambda *_: radio)
    assert radio.read_receiver_settings_readback() == before
    assert radio.read_kernel_buffers_count() == buffers
