"""Plan and request an autonomous 60 MS/s FPGA result scan."""

from __future__ import annotations

import errno
import hashlib
import json
import secrets
import struct
import time
import zlib
from dataclasses import asdict, dataclass

from .adaptive_scan_client import (
    AdaptiveScanClient,
    AdaptiveScanTransportError,
    SocketLike,
    _exact,
    _integer,
    _require_success,
)

RATE = 60_000_000
GUARD = 1_200_000
DEFAULT_QUEUE = 4 * 1024 * 1024
READERS = {"xyz": 1, "code5-low15": 2, "fullsamp-d24": 4, "id": 6, "edge-lower": 8, "edge-upper": 8}


@dataclass(frozen=True, slots=True)
class ProcessedTarget:
    channel: int
    reader: str
    dwell_ms: int
    if_hz: int

    @classmethod
    def for_channel(cls, channel: int, reader: str, dwell_ms: int) -> ProcessedTarget:
        """Return the nominal 9.75 GHz LNB IF for the requested decoder geometry."""
        if (
            type(channel) is not int
            or type(dwell_ms) is not int
            or reader not in READERS
            or not 1 <= channel <= 8
            or not 20 <= dwell_ms <= 100
        ):
            raise ValueError("expected channel 1–8, a known reader, and 20–100 ms of dwell")
        center = 1_075_000_000 + (channel - 1) * 250_000_000
        if reader == "xyz":
            offset = 16_810_376
        elif reader.startswith("edge-"):
            offset = -115_312_500 if reader == "edge-lower" else 115_312_500
        else:
            offset = -16_523_437  # k = -71, measured from the channel's half-bin origin.
        return cls(channel, reader, dwell_ms, center + offset)

    def pack(self, profile: bytes) -> bytes:
        type(self).for_channel(self.channel, self.reader, self.dwell_ms)
        if (
            type(self.if_hz) is not int
            or not 70_000_000 <= self.if_hz <= 6_000_000_000
            or len(profile) != 16
            or not zlib.crc32(profile)
        ):
            raise ValueError("invalid IF or Fast Lock image")
        side = {"edge-lower": 1, "edge-upper": 2}.get(self.reader, 0)
        return struct.pack(
            "<IIIIQI16s",
            self.channel,
            READERS[self.reader],
            self.dwell_ms * 60_000,
            side,
            self.if_hz,
            zlib.crc32(profile),
            profile,
        )


@dataclass(frozen=True, slots=True)
class ProcessedPlan:
    targets: tuple[ProcessedTarget, ...]
    sweeps: int = 1
    queue_bytes: int = DEFAULT_QUEUE

    def __post_init__(self) -> None:
        if not isinstance(self.targets, tuple) or not 1 <= len(self.targets) <= 48:
            raise ValueError("an immutable tuple of 1–48 ordered targets is required")
        if type(self.sweeps) is not int or not 1 <= self.sweeps <= 256 // len(self.targets):
            raise ValueError("a scan may run at most 256 visits")
        if type(self.queue_bytes) is not int or not 396 <= self.queue_bytes <= DEFAULT_QUEUE:
            raise ValueError("queue size must fit one visit and 248 bytes of framing")
        for target in self.targets:
            target.pack(bytes(16))

    def description(self) -> bytes:
        payload = dict(
            schema="pluto.processed-scan-plan/v1",
            source_rate_hz=RATE,
            rx_mask=1,
            guard_samples=GUARD,
            sweeps=self.sweeps,
            queue_bytes=self.queue_bytes,
            rf_bandwidth_hz=56_000_000,
            decoder_geometry="SCN1-v1",
            targets=[asdict(t) for t in self.targets],
        )
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

    def request(self, session: int, generation: int, profiles: tuple[bytes, ...]) -> bytes:
        if not 1 <= len(self.targets) <= 48 or not 1 <= self.sweeps <= 256 // len(self.targets):
            raise ValueError("expected 1–48 targets and at most 256 total visits")
        if not 1 <= session < 2**64 or not 1 <= generation < 2**64:
            raise ValueError("session and generation must be nonzero u64 values")
        if not 1 <= self.queue_bytes <= DEFAULT_QUEUE:
            raise ValueError("processed result queue exceeds device limit")
        header = struct.pack(
            "<4sHHQQIIII32s",
            b"P60Q",
            1,
            72,
            session,
            generation,
            len(self.targets),
            self.sweeps,
            self.queue_bytes,
            GUARD,
            hashlib.sha256(self.description()).digest(),
        )
        packet = header + b"".join(t.pack(p) for t, p in zip(self.targets, profiles, strict=True))
        return packet + struct.pack("<I", zlib.crc32(packet))


class ProcessedClient(AdaptiveScanClient):
    def discovery(self) -> dict[str, int]:
        conn = self._connection()
        try:
            conn.sendall(b"PROC60CAPS\n")
            size = _require_success(_integer(conn), "PROC60CAPS")
            if size != 32:
                raise ValueError("incorrect processed scan discovery length")
            body = _exact(conn, size)
        finally:
            conn.close()
        magic, abi, length, rate, roles, targets, visits, queue, crc = struct.unpack(
            "<4sHH6I", body
        )
        if (
            (magic, abi, length, rate) != (b"P60C", 1, 32, RATE)
            or crc != zlib.crc32(body[:-4])
            or roles & ~15
            or targets > 48
            or visits > 256
            or queue > DEFAULT_QUEUE
        ):
            raise ValueError("malformed processed scan discovery")
        return dict(readers=roles, max_targets=targets, max_visits=visits, max_queue=queue)

    def geometry(self) -> dict[str, int | list[int]]:
        connection = self._connection()
        try:
            connection.sendall(b"PROC60GEOM\n")
            if _require_success(_integer(connection), "PROC60GEOM") != 40:
                raise ValueError("incorrect processed geometry length")
            raw = _exact(connection, 40)
        finally:
            connection.close()
        magic, version, size, recorder, fmt, flags, *rest = struct.unpack("<4sHH8I", raw)
        masks, crc = rest[:4], rest[4]
        if (
            (magic, version, size) != (b"P60G", 1, 40)
            or recorder not in (0x42495431, 0x53434E31)
            or fmt != 0x00010001
            or flags & ~1
            or any(m & ~255 for m in masks)
            or zlib.crc32(raw[:-4]) != crc
        ):
            raise ValueError("malformed processed geometry")
        return {
            "recorder_magic": recorder,
            "record_format": fmt,
            "flags": flags,
            "channel_masks": masks,
        }

    def check(self, request: bytes) -> None:
        connection = self._connection()
        try:
            connection.sendall(f"PROC60CHECK {len(request)}\n".encode() + request)
            if _require_success(_integer(connection), "PROC60CHECK") != 0:
                raise AdaptiveScanTransportError("unexpected PROC60CHECK response")
        finally:
            connection.close()

    def idle(self, lease: ProcessedLease, *, deadline_s: float = 90.0) -> None:
        """Independently fence an interrupted or completed RUN before host restoration."""
        deadline = time.monotonic() + deadline_s
        while True:
            try:
                status = self._credential_command("IDLE", lease)
            except (OSError, AdaptiveScanTransportError):
                if time.monotonic() >= deadline:
                    raise
            else:
                if status == 0:
                    return
                if status != -errno.EINPROGRESS:
                    raise AdaptiveScanTransportError(f"PROC60IDLE rejected the fence: {status}")
            if time.monotonic() >= deadline:
                raise TimeoutError("processed scan did not acknowledge the idle fence")
            time.sleep(0.1)

    def _credential_command(self, action: str, lease: ProcessedLease) -> int:
        connection = self._connection()
        try:
            connection.sendall(lease.command(action))
            return _integer(connection)
        finally:
            connection.close()

    def release(self, lease: ProcessedLease) -> None:
        status = self._credential_command("RELEASE", lease)
        if status != 0:
            raise AdaptiveScanTransportError(f"PROC60RELEASE returned {status}")

    def claim(self, lease: ProcessedLease) -> SocketLike:
        connection = self._connection()
        try:
            connection.sendall(lease.command("CLAIM"))
            if _require_success(_integer(connection), "PROC60CLAIM") != 0:
                raise AdaptiveScanTransportError("unexpected PROC60CLAIM response")
            return connection
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def run(connection: SocketLike, request: bytes, queue_bytes: int) -> bytes:
        # A lost reply is ambiguous. Never retransmit a RUN.
        connection.sendall(f"PROC60RUN {len(request)}\n".encode() + request)
        size = _require_success(_integer(connection), "PROC60RUN")
        if not 248 <= size <= queue_bytes:
            raise AdaptiveScanTransportError("invalid processed scan response length")
        return _exact(connection, size)


@dataclass(frozen=True, slots=True)
class ProcessedLease:
    session: int
    generation: int
    secret: str

    @classmethod
    def fresh(cls) -> ProcessedLease:
        return cls(
            secrets.randbelow(2**64 - 1) + 1,
            secrets.randbelow(2**64 - 1) + 1,
            secrets.token_hex(16),
        )

    def command(self, action: str) -> bytes:
        if (
            action not in ("CLAIM", "IDLE", "RELEASE")
            or not 0 < self.session < 2**64
            or not 0 < self.generation < 2**64
            or len(self.secret) != 32
            or any(c not in "0123456789abcdef" for c in self.secret)
        ):
            raise ValueError("invalid processed lease credentials")
        return f"PROC60{action} {self.session} {self.generation} {self.secret}\n".encode()
