from __future__ import annotations

import errno
import json
import struct
import sys
import zlib
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from pluto_plus import scan_capabilities as caps
from pluto_plus.adaptive_scan_client import AdaptiveScanCommandError, AdaptiveScanTransportError
from pluto_plus.cli import app
from pluto_plus.position_scan import DWELL_VERSION, DwellScanClient, PositionCapabilities
from pluto_plus.processed_scan import ProcessedClient


class Field:
    def __init__(self, value):
        self._v = str(value)

    @property
    def value(self):
        return self._v


class Device:
    def __init__(self, lanes, output, dual=None):
        self.channels = [
            SimpleNamespace(id=f"voltage{i}", output=output, scan_element=True)
            for i in reversed(range(lanes))
        ]
        self.debug_attrs = {}
        if dual is not None:
            self.debug_attrs = {
                "adi,2rx-2tx-mode-enable": Field(int(dual)),
                "adi,1rx-1tx-mode-use-rx-num": Field(1),
                "adi,1rx-1tx-mode-use-tx-num": Field(2),
            }

    def find_channel(self, name, output):
        assert name == "voltage0" and not output
        return SimpleNamespace(attrs={"sampling_frequency": Field(2500000)})


class Context:
    def __init__(self, dual, *, debug=True):
        self.attrs = {"fw_version": "fake-v070", "hw_serial": "test-unit"}
        n = 4 if dual else 2
        self.devs = {
            "ad9361-phy": Device(0, False, dual if debug else None),
            "cf-ad9361-lpc": Device(n, False),
            "cf-ad9361-dds-core-lpc": Device(n, True),
        }
        self.closed = False

    def find_device(self, name):
        return self.devs.get(name)

    def close(self):
        self.closed = True


def packet(blob):
    return blob + struct.pack("<I", zlib.crc32(blob))


def response(command, dual):
    if command in ("SCANCAPS8RX1 96", "SCANCAPS8 96"):
        rx = 1 if "RX1" in command else 3
        if dual != (rx == 3):
            return -errno.EOPNOTSUPP
        return PositionCapabilities(
            maximum_targets=48, maximum_dwell_ms=100, protocol_version=DWELL_VERSION, rx_mask=rx
        ).pack()
    if dual:
        return -errno.EINVAL
    if command == "PROC60CAPS":
        return packet(struct.pack("<4sHH5I", b"P60C", 1, 32, 60_000_000, 15, 48, 256, 4194304))
    if command == "PROC60GEOM":
        return packet(struct.pack("<4sHH7I", b"P60G", 1, 40, 0x53434E31, 0x10001, 1, 255, 3, 6, 8))
    raise AssertionError(command)


def install(monkeypatch, dual, respond=None):
    context = Context(dual)
    monkeypatch.setitem(sys.modules, "iio", SimpleNamespace(Context=lambda uri: context))
    commands = []

    class Socket:
        def sendall(self, message):
            command = message.decode().rstrip()
            commands.append(command)
            value = (respond or response)(command, dual)
            if isinstance(value, bytes):
                self.data = str(len(value)).encode() + b"\n" + value
            else:
                self.data = str(value).encode() + b"\n"

        def recv(self, count):
            data, self.data = self.data[:count], self.data[count:]
            return data

        def close(self):
            pass

    def factory(cls):
        def connect(host, port):
            assert (host, port) == ("192.168.1.15", 30431)
            return cls(host, port=port, connector=lambda *args: Socket())

        return connect

    monkeypatch.setattr(caps, "DwellScanClient", factory(DwellScanClient))
    monkeypatch.setattr(caps, "ProcessedClient", factory(ProcessedClient))
    return context, commands


@pytest.mark.parametrize("dual", [False, True])
def test_cli_reads_running_topology_and_queries_without_arming(monkeypatch, dual):
    context, commands = install(monkeypatch, dual)
    result = CliRunner().invoke(
        app, ["scan", "capabilities", "--uri", "ip:192.168.1.15", "--serial", "test-unit"]
    )
    assert result.exit_code == 0, result.output
    body = json.loads(result.output)
    assert body["topology"] == ("2r2t" if dual else "1r1t") and context.closed
    assert body["current_sample_rates_hz"] == {"rfic_rx": 2500000, "fpga_rx": 2500000}
    assert body["ordered_raw_v8"]["rx1"]["available"] != dual
    assert body["ordered_raw_v8"]["rx1_rx2"]["available"] == dual
    expected = ["SCANCAPS8RX1 96", "SCANCAPS8 96", "PROC60CAPS"]
    if dual:
        assert not body["autonomous_processed"]["available"]
    else:
        expected.append("PROC60GEOM")
        assert (body["physical_rx"], body["physical_tx"]) == (1, 2)
        assert body["autonomous_processed"]["channels_by_reader"] == {
            "xyz": list(range(1, 9)),
            "code5-low15": [1, 2],
            "fullsamp-d24": [2, 3],
            "edge-lower": [4],
            "edge-upper": [4],
        }
    assert commands == expected


def test_paired_boot_can_offer_both_v8_receive_layouts(monkeypatch):
    def both(command, dual):
        if command == "SCANCAPS8RX1 96":
            return response(command, False)
        return response(command, dual)

    install(monkeypatch, True, both)
    r = caps.scan_capabilities("ip:192.168.1.15", "test-unit")
    assert r["topology"] == "2r2t"
    assert all(c["available"] for c in r["ordered_raw_v8"].values())


def test_missing_geometry_keeps_advertised_reader_with_unknown_channels(monkeypatch):
    def older(command, dual):
        return -errno.ENOSYS if command == "PROC60GEOM" else response(command, dual)

    install(monkeypatch, False, older)
    r = caps.scan_capabilities("ip:192.168.1.15", "test-unit")
    assert r["autonomous_processed"]["available"]
    assert set(r["autonomous_processed"]["channels_by_reader"].values()) == {None}


@pytest.mark.parametrize("error", [-errno.EIO, b"bad"])
def test_malformed_or_io_error_is_visible(monkeypatch, error):
    def fault(command, dual):
        return error if command == "SCANCAPS8RX1 96" else response(command, dual)

    context, calls = install(monkeypatch, False, fault)
    with pytest.raises((AdaptiveScanCommandError, AdaptiveScanTransportError)):
        caps.scan_capabilities("ip:192.168.1.15", "test-unit")
    assert context.closed and calls == ["SCANCAPS8RX1 96"]


def test_serial_mismatch_does_not_issue_extension_queries(monkeypatch):
    context, calls = install(monkeypatch, False)
    with pytest.raises(ValueError, match="serial mismatch"):
        caps.scan_capabilities("ip:192.168.1.15", "different")
    assert context.closed and not calls


def test_legacy_fallback_needs_both_data_layouts():
    c = Context(True, debug=False)
    assert caps._identity(c, "test-unit")["topology_source"] == "adc-and-dac-scan-layout"
    del c.devs["cf-ad9361-dds-core-lpc"]
    assert caps._identity(c, "test-unit")["topology"] is None
