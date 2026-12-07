"""Read the running radio topology, sample clocks and negotiated scan capabilities."""

from __future__ import annotations

import errno
from typing import Any

from .adaptive_scan_client import AdaptiveScanCommandError
from .hardware.pss_iio import _close_iio_context
from .persistent_hop import require_allowed_serial, require_physical_lan_uri
from .position_scan import DwellScanClient
from .processed_scan import RATE, ProcessedClient

_UNSUPPORTED = {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, errno.EPROTONOSUPPORT}
_CHANNELS = ("xyz", "code5-low15", "fullsamp-d24", "edge-lower", "edge-upper")


def _lanes(device: Any, output: bool) -> list[str]:
    if device is None:
        return []
    return sorted(c.id for c in device.channels if c.scan_element and c.output == output)


def _lane_count(ids: list[str]) -> int | None:
    if len(ids) not in (2, 4) or ids != [f"voltage{i}" for i in range(len(ids))]:
        return None
    return len(ids) // 2


def _debug(phy: Any, attribute: str) -> int | None:
    field = phy.debug_attrs.get("adi," + attribute)
    if field is None:
        return None
    return int(field.value.strip(), 0)


def _current_rate(device: Any) -> int | None:
    if device is not None:
        channel = device.find_channel("voltage0", False)
        attr = channel.attrs.get("sampling_frequency") if channel is not None else None
        if attr is not None:
            return int(attr.value)
    return None


def _identity(ctx: Any, serial: str) -> dict[str, Any]:
    if ctx.attrs.get("hw_serial") != serial:
        raise ValueError("scan capability query serial mismatch")
    phy = ctx.find_device("ad9361-phy")
    adc = ctx.find_device("cf-ad9361-lpc")
    if phy is None or adc is None:
        raise ValueError("missing AD9361 PHY or ADC")
    rx_lanes = _lanes(adc, False)
    tx_lanes = _lanes(ctx.find_device("cf-ad9361-dds-core-lpc"), True)
    rx, tx = _lane_count(rx_lanes), _lane_count(tx_lanes)
    dual = _debug(phy, "2rx-2tx-mode-enable")
    if dual is not None and dual not in (0, 1):
        raise ValueError("invalid RFIC topology readback")
    mode = None
    source = None
    if dual is not None:
        mode, source = ("2r2t" if dual else "1r1t"), "ad9361-phy"
    elif rx == tx and rx is not None:
        mode, source = ("2r2t" if rx == 2 else "1r1t"), "adc-and-dac-scan-layout"
    return {
        "serial": serial,
        "firmware": ctx.attrs.get("fw_version"),
        "topology": mode,
        "topology_source": source,
        "adc_scan_lanes": rx_lanes,
        "dac_scan_lanes": tx_lanes,
        "physical_rx": _debug(phy, "1rx-1tx-mode-use-rx-num") if dual == 0 else None,
        "physical_tx": _debug(phy, "1rx-1tx-mode-use-tx-num") if dual == 0 else None,
        "current_sample_rates_hz": {"rfic_rx": _current_rate(phy), "fpga_rx": _current_rate(adc)},
    }


def _raw(client: DwellScanClient, rx_mask: int) -> dict[str, Any]:
    try:
        caps = client.capabilities(rx_mask=rx_mask)
    except AdaptiveScanCommandError as exc:
        if exc.errno not in _UNSUPPORTED:
            raise
        return {"available": False, "errno": exc.errno}
    # PositionCapabilities.unpack validates the v8 canonical 10 MS/s capability.
    return {
        "available": True,
        "source_rate_hz": 10_000_000,
        "rx_mask": caps.rx_mask,
        "max_targets": caps.maximum_targets,
        "hardware_profiles": caps.maximum_fastlock_profiles,
        "min_dwell_ms": caps.minimum_dwell_ms,
        "max_dwell_ms": caps.maximum_dwell_ms,
    }


def _processed(client: ProcessedClient) -> dict[str, Any]:
    try:
        caps = client.discovery()
    except AdaptiveScanCommandError as exc:
        if exc.errno not in _UNSUPPORTED:
            raise
        return {"available": False, "errno": exc.errno}
    masks: list[int] | None = None
    geometry_error = None
    try:
        geometry = client.geometry()
    except AdaptiveScanCommandError as exc:
        if exc.errno not in _UNSUPPORTED:
            raise
        geometry_error = exc.errno
    else:
        advertised = geometry["channel_masks"]
        if (
            not isinstance(advertised, list)
            or len(advertised) != 4
            or any(
                bool(mask) != bool(caps["readers"] & (1 << i)) for i, mask in enumerate(advertised)
            )
        ):
            raise ValueError("processed discovery reader and geometry masks disagree")
        masks = advertised
    readers = {}
    for name, bit in zip(_CHANNELS, (0, 1, 2, 3, 3), strict=True):
        if caps["readers"] & (1 << bit):
            readers[name] = (
                [ch for ch in range(1, 9) if masks[bit] & (1 << (ch - 1))] if masks else None
            )
    return {
        "available": bool(readers),
        "source_rate_hz": RATE,
        "channels_by_reader": readers,
        "max_targets": caps["max_targets"],
        "max_visits": caps["max_visits"],
        "geometry_errno": geometry_error,
    }


def scan_capabilities(uri: str, serial: str) -> dict[str, Any]:
    """Read one exact LAN endpoint. This operation requires no scan claim or DMA buffer."""
    import iio

    uri = require_physical_lan_uri(uri)
    serial = require_allowed_serial(serial)
    host, _, port = uri.removeprefix("ip:").partition(":")
    iio_port = int(port or "30431")
    ctx = iio.Context(uri)
    try:
        result = _identity(ctx, serial)
        raw = DwellScanClient(host, port=iio_port)
        result.update(
            uri=uri,
            schema="pluto.scan-capabilities/v1",
            ordered_raw_v8={"rx1": _raw(raw, 1), "rx1_rx2": _raw(raw, 3)},
            autonomous_processed=_processed(ProcessedClient(host, port=iio_port)),
        )
    finally:
        _close_iio_context(iio, ctx)
    return result
