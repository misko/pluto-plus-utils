"""Negotiated ordered scans with fixed or per-target dwell."""

from __future__ import annotations

import dataclasses
import struct
import zlib
from collections.abc import Iterator, Sequence
from contextlib import suppress
from typing import NamedTuple

from . import adaptive_scan as wire
from .adaptive_scan_client import (
    AdaptiveScanClient,
    AdaptiveScanSession,
    AdaptiveScanTransportError,
    AdaptiveScanVisit,
    SocketLike,
    _exact,
    _integer,
    _require_success,
)
from .continuous_scan import (
    ContinuousControl,
    ContinuousControlError,
    ContinuousStatus,
    _fields,
)

VERSION = 6
SETUP_BYTES = 1120
VISIT_BYTES = 224
TARGETS = 24
SLOTS = 8
VARIABLE_VERSION = 7
DWELL_VERSION = 8
MIN_DWELL_MS = 20
MAX_DWELL_MS = 100


class BankLayout(NamedTuple):
    minimum: int
    maximum: int
    setup_bytes: int
    visit_bytes: int
    target_bytes: int


def bank_layout(version: int) -> BankLayout:
    if version == VERSION:
        return BankLayout(TARGETS, TARGETS, SETUP_BYTES, VISIT_BYTES, 40)
    if version == VARIABLE_VERSION:
        return BankLayout(1, 48, 2080, 232, 40)
    if version == DWELL_VERSION:
        return BankLayout(1, 48, 2272, 236, 44)
    raise wire.AdaptiveScanProtocolError(f"unsupported banked scan version {version}")


def _check_rx_mask(version: int, rx_mask: int) -> None:
    if type(rx_mask) is not int or (rx_mask != 3 and (version != DWELL_VERSION or rx_mask != 1)):
        raise wire.AdaptiveScanProtocolError("unsupported ordered scan RX mask")


def _reheader(raw: bytes, version: int) -> bytes:
    result = bytearray(raw)
    struct.pack_into("<H", result, 4, version)
    return wire._finish(result)


@dataclasses.dataclass(frozen=True, slots=True)
class PositionCapabilities(wire.ScanCapabilities):
    """Separate logical capacity from the fixed eight physical slots."""

    maximum_targets: int = TARGETS
    maximum_fastlock_profiles: int = SLOTS
    rate_mask: int = 1
    rx_mask: int = 3
    minimum_dwell_ms: int = 20
    maximum_dwell_ms: int = 20
    maximum_duration_ms: int = 0
    protocol_version: int = VERSION

    def validate(self) -> None:
        _check_rx_mask(self.protocol_version, self.rx_mask)
        if self != PositionCapabilities(
            rx_mask=self.rx_mask,
            maximum_targets=bank_layout(self.protocol_version).maximum,
            maximum_dwell_ms=MAX_DWELL_MS if self.protocol_version == DWELL_VERSION else 20,
            protocol_version=self.protocol_version,
        ):
            raise wire.AdaptiveScanProtocolError("unsupported ordered scan capabilities")

    def pack(self) -> bytes:
        self.validate()
        from .continuous_scan import ContinuousCapabilities

        packet = bytearray(ContinuousCapabilities(rate_mask=1 | 0x10).pack())
        struct.pack_into("<H", packet, 4, self.protocol_version)
        struct.pack_into("<II", packet, 16, self.rate_mask, self.rx_mask)
        struct.pack_into("<I", packet, 28, self.maximum_targets)
        struct.pack_into("<I", packet, 40, self.maximum_dwell_ms)
        return wire._finish(packet)

    @classmethod
    def unpack(
        cls, raw: bytes | bytearray | memoryview, version: int = VERSION
    ) -> PositionCapabilities:
        packet = wire._check(raw, b"SPCP", wire.CAPS_BYTES, 0, versions=(version,))
        result = cls(
            rx_mask=struct.unpack_from("<I", packet, 20)[0],
            maximum_targets=bank_layout(version).maximum,
            protocol_version=version,
            maximum_dwell_ms=MAX_DWELL_MS if version == DWELL_VERSION else 20,
        )
        if result.pack() != packet:
            raise wire.AdaptiveScanProtocolError("ordered scan capabilities are not canonical")
        return result


@dataclasses.dataclass(frozen=True, slots=True)
class PositionTarget(wire.ScanTarget):
    profile_image: bytes = b""
    dwell_ms: int = 20

    def validate(self) -> None:
        if (
            not 0 <= self.channel < bank_layout(VARIABLE_VERSION).maximum
            or self.profile != self.channel % SLOTS
        ):
            raise wire.AdaptiveScanProtocolError(
                "ordered scan logical target/physical slot changed"
            )
        wire.ScanTarget.validate(dataclasses.replace(self, channel=self.channel % SLOTS))
        if self.profile_image and (
            len(self.profile_image) != 16
            or zlib.crc32(self.profile_image) & 0xFFFF_FFFF != self.profile_crc32
        ):
            raise wire.AdaptiveScanProtocolError("ordered scan profile image CRC mismatch")


@dataclasses.dataclass(frozen=True, slots=True)
class PositionSetup(wire.ScanSetup):
    targets: tuple[PositionTarget, ...]
    protocol_version: int = VERSION

    def _first_slots(self) -> wire.ScanSetup:
        # The common radio and bounded queue fields use the original setup codec.
        fields = _fields(self)
        fields.update(
            protocol_version=2, duration_ms=120, dwell_ms=20, targets=self.targets[:SLOTS]
        )
        return wire.ScanSetup(**fields)

    def validate(self) -> None:
        layout = bank_layout(self.protocol_version)
        n = len(self.targets)
        _check_rx_mask(self.protocol_version, self.rx_mask)
        if (
            not layout.minimum <= n <= layout.maximum
            or self.source_rate_hz != 10_000_000
            or self.analog_bandwidth_hz != 8_000_000
            or self.transition_budget_ms != 20
            or self.duration_ms != 0
            or self.maximum_boost != 1
            or tuple(t.channel for t in self.targets) != tuple(range(n))
            or any(t.baseline_weight != 1 for t in self.targets)
        ):
            raise wire.AdaptiveScanProtocolError("invalid ordered scan count, geometry or targets")
        upper = MAX_DWELL_MS if self.protocol_version == DWELL_VERSION else MIN_DWELL_MS
        for target in self.targets:
            target.validate()
            if type(target.dwell_ms) is not int or not MIN_DWELL_MS <= target.dwell_ms <= upper:
                raise wire.AdaptiveScanProtocolError(
                    f"target dwell outside {MIN_DWELL_MS}..{upper} ms"
                )
        if self.dwell_ms != max(t.dwell_ms for t in self.targets):
            raise wire.AdaptiveScanProtocolError("setup dwell differs from maximum target dwell")
        if (
            self.protocol_version == DWELL_VERSION
            and self.maximum_queue_bytes < self.dwell_ms * 10_000 * 4 * self.rx_mask.bit_count()
        ):
            raise wire.AdaptiveScanProtocolError("queue budget cannot hold the longest visit")
        if self.dwell_ms + self.transition_budget_ms > self.application_delay_ms:
            raise wire.AdaptiveScanProtocolError("application delay cannot cover longest target")
        self._first_slots().validate()
        if (
            sum(t.dwell_ms + self.transition_budget_ms for t in self.targets)
            > self.maximum_revisit_ms
        ):
            raise wire.AdaptiveScanProtocolError("maximum revisit cannot cover plan")

    def pack(self) -> bytes:
        self.validate()
        if any(len(t.profile_image) != 16 or not t.profile_crc32 for t in self.targets):
            raise wire.AdaptiveScanProtocolError("scan needs all prepared profile images")
        layout = bank_layout(self.protocol_version)
        packet = bytearray(layout.setup_bytes)
        packet[:144] = self._first_slots().pack()[:144]
        wire._header(packet, b"SPSQ", 1, self.protocol_version)
        struct.pack_into("<II", packet, 48, 0, self.dwell_ms)
        struct.pack_into("<I", packet, 96, len(self.targets))
        for index, target in enumerate(self.targets):
            struct.pack_into(
                "<IIQII16s",
                packet,
                144 + index * layout.target_bytes,
                target.channel,
                target.profile,
                target.frequency_hz,
                target.baseline_weight,
                target.profile_crc32,
                target.profile_image,
            )
            if self.protocol_version == DWELL_VERSION:
                struct.pack_into(
                    "<I", packet, 144 + index * layout.target_bytes + 40, target.dwell_ms
                )
        return wire._finish(packet)

    @classmethod
    def unpack(cls, raw: bytes | bytearray | memoryview, version: int = VERSION) -> PositionSetup:
        layout = bank_layout(version)
        packet = wire._check(raw, b"SPSQ", layout.setup_bytes, 1, versions=(version,))
        n = struct.unpack_from("<I", packet, 96)[0]
        if not layout.minimum <= n <= layout.maximum:
            raise wire.AdaptiveScanProtocolError("setup target count outside capacity")
        wire._require_zero(packet, 144 + n * layout.target_bytes, len(packet) - 4)
        target_format = "<IIQII16sI" if version == DWELL_VERSION else "<IIQII16s"
        targets = tuple(
            PositionTarget(
                *struct.unpack_from(target_format, packet, 144 + i * layout.target_bytes)
            )
            for i in range(n)
        )
        legacy = bytearray(wire.SETUP_BYTES)
        legacy[:144] = packet[:144]
        wire._header(legacy, b"SPSQ", 1, 2)
        struct.pack_into("<II", legacy, 48, 120, 20)
        struct.pack_into("<I", legacy, 96, min(n, SLOTS))
        for index, target in enumerate(targets[:SLOTS]):
            struct.pack_into(
                "<IIQII",
                legacy,
                144 + index * 24,
                target.channel,
                target.profile,
                target.frequency_hz,
                target.baseline_weight,
                target.profile_crc32,
            )
        base = wire.ScanSetup.unpack(wire._finish(legacy))
        result = cls(
            **(
                _fields(base)
                | {
                    "targets": targets,
                    "protocol_version": version,
                    "duration_ms": 0,
                    "dwell_ms": struct.unpack_from("<I", packet, 52)[0],
                }
            )
        )
        if result.pack() != packet:
            raise wire.AdaptiveScanProtocolError("ordered scan setup is not canonical")
        return result


def expand_dwell_ms(dwell_ms: int | Sequence[int], count: int) -> tuple[int, ...]:
    values = (dwell_ms,) if isinstance(dwell_ms, int) else tuple(dwell_ms)
    if len(values) == 1:
        values *= count
    if (
        not count
        or len(values) != count
        or any(
            type(value) is not int or not MIN_DWELL_MS <= value <= MAX_DWELL_MS for value in values
        )
    ):
        raise ValueError(
            "supply one dwell or one per IF, in whole milliseconds from 20 through 100"
        )
    return values


def build_position_setup(
    *,
    session: int,
    generation: int,
    seed: int,
    frequencies_hz: tuple[int, ...],
    analysis_digest: bytes,
    protocol_version: int | None = None,
    dwell_ms: int | Sequence[int] | None = None,
    rx_mask: int = 3,
) -> PositionSetup:
    from .continuous_scan import _continuous_setup

    if protocol_version is None:
        protocol_version = DWELL_VERSION if dwell_ms is not None else VERSION
    _check_rx_mask(protocol_version, rx_mask)
    count = len(frequencies_hz)
    layout = bank_layout(protocol_version)
    if not layout.minimum <= count <= layout.maximum:
        raise ValueError(f"expected {layout.minimum}..{layout.maximum} IFs")
    base = _continuous_setup(
        session=session,
        generation=generation,
        seed=seed,
        frequencies_hz=frequencies_hz[:SLOTS],
        analysis_digest=analysis_digest,
        rx_mask=rx_mask,
        source_rate_hz=10_000_000,
        analog_bandwidth_hz=8_000_000,
    )
    if (dwell_ms is not None) != (protocol_version == DWELL_VERSION):
        raise ValueError("explicit per-target dwell requires protocol 8")
    dwells = expand_dwell_ms(dwell_ms, count) if dwell_ms is not None else (20,) * count
    result = PositionSetup(
        **(
            _fields(base)
            | {
                "protocol_version": protocol_version,
                "dwell_ms": max(dwells),
                # Include time for each recall and slot replacement at long dwell.
                "maximum_revisit_ms": max(base.maximum_revisit_ms, sum(dwells) + count * 40),
                "targets": tuple(
                    PositionTarget(i, i % SLOTS, hz, 1, 0, dwell_ms=dwells[i])
                    for i, hz in enumerate(frequencies_hz)
                ),
            }
        )
    )
    result.validate()
    return result


@dataclasses.dataclass(frozen=True, slots=True)
class PositionVisit(wire.ScanVisit):
    protocol_version: int = VERSION
    load_after: int = 0
    recall_before: int = 0
    sweep: int = 0
    slot_generation: int = 0
    verified_frequency_hz: int = 0
    original_profile_crc32: int = 0
    rx_mask: int = 3
    plan_digest: bytes = bytes(32)
    target_count: int = TARGETS
    requested_dwell_ms: int = 20

    def pack(self) -> bytes:
        from .continuous_scan import ContinuousVisit

        layout = bank_layout(self.protocol_version)
        _check_rx_mask(self.protocol_version, self.rx_mask)
        if (
            not layout.minimum <= self.target_count <= layout.maximum
            or not 0 <= self.target < self.target_count
            or self.target != self.visit % self.target_count
            or self.profile != self.target % SLOTS
            or self.sweep != self.visit // self.target_count
            or (
                self.protocol_version >= VARIABLE_VERSION and self.eligible_mask != 1 << self.target
            )
            or type(self.requested_dwell_ms) is not int
            or not MIN_DWELL_MS
            <= self.requested_dwell_ms
            <= (MAX_DWELL_MS if self.protocol_version == DWELL_VERSION else MIN_DWELL_MS)
            or self.iq_bytes != (self.valid_end - self.valid_start) * 4 * self.rx_mask.bit_count()
            or not self.transition_before
            <= self.load_after
            <= self.recall_before
            <= self.transition_after
            <= self.valid_start
            or self.source_rate_hz != 10_000_000
            or self.analog_bandwidth_hz != 8_000_000
            or len(self.plan_digest) != 32
            or not any(self.plan_digest)
        ):
            raise wire.AdaptiveScanProtocolError("ordered scan visit identity or timing changed")
        if self.protocol_version == DWELL_VERSION and (
            (self.result is wire.VisitResult.COMPLETE and self.missing_samples_before)
            or (
                self.result in (wire.VisitResult.SKIP_CAPACITY, wire.VisitResult.SKIP_AGE)
                and self.iq_bytes
            )
        ):
            raise wire.AdaptiveScanProtocolError("ordered scan IQ contradicts the visit outcome")
        if self.result is wire.VisitResult.COMPLETE and (
            not self.slot_generation
            or not self.original_profile_crc32
            or not self.profile_crc32
            or abs(self.verified_frequency_hz - self.frequency_hz) > 2
        ):
            raise wire.AdaptiveScanProtocolError(
                "ordered scan complete visit lacks verified tuning"
            )
        names = {field.name for field in dataclasses.fields(wire.ScanVisit)}
        values = {key: value for key, value in _fields(self).items() if key in names}
        values.update(protocol_version=5, target=self.target % SLOTS, eligible_mask=255)
        legacy = ContinuousVisit(**values)._pack_dwell(self.requested_dwell_ms)
        packet = bytearray(layout.visit_bytes)
        packet[:140] = legacy[:140]
        wire._header(packet, b"SPVR", self.flags, self.protocol_version)
        struct.pack_into("<I", packet, 112, self.target)
        struct.pack_into("<I", packet, 124, self.eligible_mask & 0xFFFF_FFFF)
        if self.protocol_version >= VARIABLE_VERSION:
            struct.pack_into("<II", packet, 220, self.eligible_mask >> 32, self.target_count)
        if self.protocol_version == DWELL_VERSION:
            struct.pack_into("<I", packet, 228, self.requested_dwell_ms)
        struct.pack_into(
            "<QQQQQII32s",
            packet,
            140,
            self.load_after,
            self.recall_before,
            self.sweep,
            self.slot_generation,
            self.verified_frequency_hz,
            self.original_profile_crc32,
            self.rx_mask,
            self.plan_digest,
        )
        return wire._finish(packet)

    @classmethod
    def unpack(cls, raw: bytes | bytearray | memoryview, version: int = VERSION) -> PositionVisit:
        layout = bank_layout(version)
        if len(raw) != layout.visit_bytes:
            raise wire.AdaptiveScanProtocolError("ordered scan visit size changed")
        flags = struct.unpack_from("<I", raw, 12)[0]
        packet = wire._check(raw, b"SPVR", layout.visit_bytes, flags, versions=(version,))
        target = struct.unpack_from("<I", packet, 112)[0]
        eligible = struct.unpack_from("<I", packet, 124)[0]
        n = TARGETS
        if version >= VARIABLE_VERSION:
            upper, n = struct.unpack_from("<II", packet, 220)
            eligible |= upper << 32
        if not layout.minimum <= n <= layout.maximum or eligible >> n:
            raise wire.AdaptiveScanProtocolError("ordered scan eligibility outside plan")
        legacy = bytearray(wire.VISIT_BYTES)
        legacy[:140] = packet[:140]
        wire._header(legacy, b"SPVR", flags, 5)
        struct.pack_into("<I", legacy, 112, target % SLOTS)
        struct.pack_into("<I", legacy, 124, 255)
        from .continuous_scan import ContinuousVisit

        dwell = struct.unpack_from("<I", packet, 228)[0] if version == DWELL_VERSION else 20
        base = ContinuousVisit._unpack_dwell(wire._finish(legacy), dwell)
        extension = struct.unpack_from("<QQQQQII32s", packet, 140)
        result = cls(
            **(
                _fields(base)
                | {
                    "protocol_version": version,
                    "target_count": n,
                    "requested_dwell_ms": dwell,
                    "target": target,
                    "eligible_mask": eligible,
                    **dict(
                        zip(
                            (
                                "load_after",
                                "recall_before",
                                "sweep",
                                "slot_generation",
                                "verified_frequency_hz",
                                "original_profile_crc32",
                                "rx_mask",
                                "plan_digest",
                            ),
                            extension,
                            strict=True,
                        )
                    ),
                }
            )
        )
        if result.pack() != packet:
            raise wire.AdaptiveScanProtocolError("ordered scan visit is not canonical")
        return result


@dataclasses.dataclass(frozen=True, slots=True)
class PositionControl(ContinuousControl):
    protocol_version: int = VERSION

    def pack(self) -> bytes:
        bank_layout(self.protocol_version)
        return _reheader(ContinuousControl.pack(self), self.protocol_version)

    @classmethod
    def unpack(cls, raw: bytes, version: int = VERSION) -> PositionControl:
        flags = struct.unpack_from("<I", raw, 12)[0] if len(raw) == 48 else 0
        wire._check(raw, b"SPCQ", 48, flags, versions=(version,))
        base = ContinuousControl.unpack(_reheader(raw, 5))
        return cls(base.request, base.session, base.generation, base.forced, version)


@dataclasses.dataclass(frozen=True, slots=True)
class PositionStatus(ContinuousStatus):
    protocol_version: int = VERSION

    def pack(self) -> bytes:
        if self.target not in (*range(bank_layout(self.protocol_version).maximum), 0xFFFF_FFFF):
            raise wire.AdaptiveScanProtocolError("ordered scan status target outside plan")
        legacy = dataclasses.replace(self, target=self.target % SLOTS)
        raw = bytearray(ContinuousStatus.pack(legacy))
        struct.pack_into("<H", raw, 4, self.protocol_version)
        struct.pack_into("<I", raw, 92, self.target)
        return wire._finish(raw)

    @classmethod
    def unpack(cls, raw: bytes, version: int = VERSION) -> PositionStatus:
        wire._check(raw, b"SPCS", 128, 1, versions=(version,))
        target = struct.unpack_from("<I", raw, 92)[0]
        legacy = bytearray(raw)
        struct.pack_into("<H", legacy, 4, 5)
        struct.pack_into("<I", legacy, 92, target % SLOTS)
        base = ContinuousStatus.unpack(wire._finish(legacy))
        result = cls(
            **(
                {field.name: getattr(base, field.name) for field in dataclasses.fields(base)}
                | {"target": target, "protocol_version": version}
            )
        )
        if result.pack() != raw:
            raise wire.AdaptiveScanProtocolError("ordered scan status is not canonical")
        return result


@dataclasses.dataclass(frozen=True, slots=True)
class PositionTerminal(wire.ScanTerminal):
    protocol_version: int = VERSION

    def pack(self) -> bytes:
        bank_layout(self.protocol_version)
        return _reheader(wire.ScanTerminal.pack(self), self.protocol_version)

    @classmethod
    def unpack(
        cls, raw: bytes | bytearray | memoryview, version: int = VERSION
    ) -> PositionTerminal:
        raw = bytes(raw)
        wire._check(raw, b"SPFT", wire.TERMINAL_BYTES, wire.TERMINAL_FLAGS, versions=(version,))
        base = wire.ScanTerminal.unpack(_reheader(raw, 1))
        result = cls(**(_fields(base) | {"protocol_version": version}))
        if result.pack() != raw:
            raise wire.AdaptiveScanProtocolError("ordered scan terminal is not canonical")
        return result


class PositionClient(AdaptiveScanClient):
    protocol_version = VERSION

    def capabilities(self, *, rx_mask: int = 3) -> PositionCapabilities:
        _check_rx_mask(self.protocol_version, rx_mask)
        connection = self._connection()
        try:
            command = f"SCANCAPS{self.protocol_version}"
            if rx_mask == 1:
                command += "RX1"
            connection.sendall(f"{command} 96\n".encode())
            size = _require_success(_integer(connection), command)
            if size != wire.CAPS_BYTES:
                raise AdaptiveScanTransportError("ordered scan capability size changed")
            caps = PositionCapabilities.unpack(_exact(connection, size), self.protocol_version)
            if caps.rx_mask != rx_mask:
                raise AdaptiveScanTransportError("radio did not confirm requested RX layout")
            return caps
        finally:
            connection.close()

    def start(
        self,
        setup: wire.ScanSetup,
        *,
        device: str = "cf-ad9361-lpc",
        samples_per_block: int | None = None,
        scan_mask: str | None = None,
    ) -> PositionSession:
        if not isinstance(setup, PositionSetup) or setup.protocol_version != self.protocol_version:
            raise ValueError("ordered scan client requires separate position setup")
        if samples_per_block is None:
            samples_per_block = 200_000 if self.protocol_version == DWELL_VERSION else 100_000
        session = AdaptiveScanClient.start(
            self, setup, device=device, samples_per_block=samples_per_block, scan_mask=scan_mask
        )
        return PositionSession(self, session._connection, session.device, setup)

    def control(
        self, device: str, request: PositionControl, *, stop: bool = False
    ) -> PositionStatus:
        command = ("SCANSTOP" if stop else "SCANSTATUS") + str(self.protocol_version)
        if request.protocol_version != self.protocol_version:
            raise ValueError("scan control version differs from negotiated protocol")
        connection = self._connection()
        try:
            connection.sendall(f"{command} {device} 48\n".encode() + request.pack())
            size = _integer(connection)
            if size < 0:
                raise ContinuousControlError(command, -size)
            if size != 128:
                raise AdaptiveScanTransportError("ordered scan status size changed")
            result = PositionStatus.unpack(_exact(connection, size), self.protocol_version)
            if (result.request, result.session, result.generation) != (
                request.request,
                request.session,
                request.generation,
            ):
                raise AdaptiveScanTransportError("stale ordered scan status identity")
            return result
        finally:
            connection.close()


class VariableScanClient(PositionClient):
    protocol_version = VARIABLE_VERSION


class DwellScanClient(PositionClient):
    protocol_version = DWELL_VERSION


class PositionSession(AdaptiveScanSession):
    _owner: PositionClient
    setup: PositionSetup

    def __init__(
        self, owner: PositionClient, connection: SocketLike, device: str, setup: PositionSetup
    ) -> None:
        super().__init__(owner, connection, device, setup)
        self._slot_generations = [1] * SLOTS
        self._slot_targets = list(range(SLOTS))

    def _validate_visit(self, record: wire.ScanVisit) -> None:
        if not isinstance(record, PositionVisit):
            raise AdaptiveScanTransportError("ordered scan visit type changed")
        record.pack()
        n = len(self.setup.targets)
        if (
            record.target_count != n
            or record.target != record.visit % n
            or record.sweep != record.visit // n
        ):
            raise AdaptiveScanTransportError("ordered scan target order changed")
        target = self.setup.targets[record.target]
        if record.rx_mask != self.setup.rx_mask:
            raise AdaptiveScanTransportError("ordered scan visit RX mask differs from setup")
        if record.requested_dwell_ms != target.dwell_ms:
            raise AdaptiveScanTransportError(
                "ordered scan visit dwell differs from selected target"
            )
        if record.plan_digest != self.setup.analysis_digest:
            raise AdaptiveScanTransportError("ordered scan visit plan digest changed")
        if record.result is wire.VisitResult.COMPLETE:
            if record.original_profile_crc32 != target.profile_crc32:
                raise AdaptiveScanTransportError("ordered scan immutable profile CRC changed")
            if abs(record.verified_frequency_hz - target.frequency_hz) > 2:
                raise AdaptiveScanTransportError("ordered scan verified IF changed")
            previous = self._slot_generations[record.profile]
            if record.slot_generation != previous + int(
                self._slot_targets[record.profile] != record.target
            ):
                raise AdaptiveScanTransportError("ordered scan slot generation regressed")
            if (
                record.valid_start
                < max(record.selection_counter, record.transition_after) + 200_000
            ):
                raise AdaptiveScanTransportError("ordered scan post-recall guard too short")
        if record.slot_generation:
            self._slot_generations[record.profile] = record.slot_generation
            self._slot_targets[record.profile] = record.target
        AdaptiveScanSession._validate_visit(self, record)
        # An empty cancelled guard keeps its planned future valid interval in
        # the immutable receipt. Only acquired IQ and observed transition
        # counters constrain subsequent visits and the terminal source counter.
        self._last_valid_end = max(
            record.selection_counter,
            record.transition_after,
            record.valid_end if record.iq_bytes else record.transition_before,
        )

    def visits(self) -> Iterator[AdaptiveScanVisit]:
        if self._iterated or self._closed:
            raise AdaptiveScanTransportError("ordered scan stream is single-use")
        self._iterated = True
        try:
            while True:
                size = _require_success(_integer(self._connection), "READSCAN")
                version = self.setup.protocol_version
                if size == bank_layout(version).visit_bytes:
                    record = PositionVisit.unpack(_exact(self._connection, size), version)
                    self._validate_visit(record)
                    count = _require_success(_integer(self._connection), "READSCAN IQ")
                    if count != record.iq_bytes:
                        raise AdaptiveScanTransportError("ordered scan IQ length changed")
                    yield AdaptiveScanVisit(record, _exact(self._connection, count))
                elif size == wire.TERMINAL_BYTES:
                    terminal = PositionTerminal.unpack(_exact(self._connection, size), version)
                    if _require_success(_integer(self._connection), "terminal IQ"):
                        raise AdaptiveScanTransportError("ordered scan terminal has IQ")
                    if (terminal.session, terminal.generation) != (
                        self.setup.session,
                        self.setup.generation,
                    ):
                        raise AdaptiveScanTransportError("ordered scan terminal identity changed")
                    self._validate_terminal(terminal)
                    self.terminal = terminal
                    return
                else:
                    raise AdaptiveScanTransportError("ordered scan READSCAN size changed")
        finally:
            if self.terminal is None:
                self._connection.close()
                self._closed = True

    def request_stop(self, request: int, *, forced: bool = False) -> PositionStatus:
        return self._owner.control(
            self.device,
            PositionControl(
                request,
                self.setup.session,
                self.setup.generation,
                forced,
                self.setup.protocol_version,
            ),
            stop=True,
        )

    def abort_read(self) -> None:
        shutdown = getattr(self._connection, "shutdown", None)
        if shutdown is not None:
            with suppress(OSError):
                shutdown(2)
        self._connection.close()
        self._closed = True
