"""Direct bufferless libiio RX calibration and reversible frontend setup for P60."""

from __future__ import annotations

import errno
import math
from typing import Any

from .hardware.iio import ADC_GP_CONTROL_REG
from .position_scan_radio import _calibrate_v7_lo, _ordinary_v7_tune
from .processed_scan import RATE, ProcessedPlan


class ProcessedRadio:
    """Open the physical RX channels without pyadi opening/altering TX or creating DMA buffers."""

    def __init__(self, uri: str, serial: str) -> None:
        import iio

        self.ctx = iio.Context(uri)
        try:
            if not serial or self.ctx.attrs.get("hw_serial") != serial:
                raise ValueError("processed radio serial mismatch")
            self.adc = self.ctx.find_device("cf-ad9361-lpc")
            phy = self.ctx.find_device("ad9361-phy")
            if self.adc is None or phy is None:
                raise ValueError("missing native ADC or RFIC")
            channels = sorted(
                (c.index, c.id) for c in self.adc.channels if c.scan_element and not c.output
            )
            if channels != [(0, "voltage0"), (1, "voltage1")]:
                raise ValueError("60 MS/s processing requires physical 1R1T RX0 I/Q")
            self.rx = phy.find_channel("voltage0", False)
            self.lo = phy.find_channel("altvoltage0", True)
            self.capture = self.adc.find_channel("voltage0", False)
            if self.lo is None or self.rx is None or self.capture is None:
                raise ValueError("missing native frequency or gain attributes")
            self.serial = serial
            self.identity = {
                "uri": uri,
                "hw_serial": serial,
                "firmware": self.ctx.attrs.get("fw_version"),
                "adc_scan_channels": [name for _, name in channels],
            }
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        self.ctx.close()

    def read_active_rx_fastlock_profile(self) -> int | None:
        try:
            return int(self.lo.attrs["fastlock_recall"].value)
        except OSError as error:
            if error.errno in (errno.EINVAL, -errno.EINVAL):
                return None
            raise

    def write_center_frequency_bufferless(self, center_frequency_hz: float) -> None:
        self.lo.attrs["frequency"].value = str(round(center_frequency_hz))

    def read_center_frequency(self) -> int:
        return int(self.lo.attrs["frequency"].value)

    def _save(self, slot: int) -> bytes:
        attr = self.lo.attrs["fastlock_save"]
        attr.value = str(slot)
        number, data = str(attr.value).strip().split(maxsplit=1)
        image = bytes(int(x) for x in data.split(","))
        if int(number) != slot or len(image) != 16:
            raise ValueError(f"invalid RX Fast Lock image in slot {slot}")
        return image

    def settings(self) -> dict[str, Any]:
        return dict(
            lo_hz=self.read_center_frequency(),
            rate_hz=int(self.rx.attrs["sampling_frequency"].value),
            fpga_rate_hz=int(self.capture.attrs["sampling_frequency"].value),
            bandwidth_hz=int(self.rx.attrs["rf_bandwidth"].value),
            fir=int(self.rx.attrs["filter_fir_en"].value),
            powerdown=int(self.lo.attrs["powerdown"].value),
            gain_mode=self.rx.attrs["gain_control_mode"].value,
            gain_db=float(str(self.rx.attrs["hardwaregain"].value).split()[0]),
            decimation=int(self.adc.reg_read(ADC_GP_CONTROL_REG)) & 1,
        )

    def snapshot(self, plan: ProcessedPlan) -> dict[str, Any]:
        if self.read_active_rx_fastlock_profile() is not None:
            raise ValueError("release the active RX Fast Lock before starting a processed scan")
        return dict(
            serial=self.serial,
            identity=self.identity,
            settings=self.settings(),
            slots=[self._save(i).hex() for i in range(8)],
        )

    def prepare(
        self, plan: ProcessedPlan, gain_db: float, gain_mode: str
    ) -> tuple[dict[str, Any], tuple[bytes, ...]]:
        if gain_mode not in ("manual", "slow_attack") or not math.isfinite(gain_db):
            raise ValueError("invalid processed RX gain")
        self.rx.attrs["filter_fir_en"].value = "0"
        self.rx.attrs["sampling_frequency"].value = str(RATE)
        self.capture.attrs["sampling_frequency"].value = str(RATE)
        self.rx.attrs["rf_bandwidth"].value = "56000000"
        self.rx.attrs["gain_control_mode"].value = gain_mode
        if gain_mode == "manual":
            self.rx.attrs["hardwaregain"].value = str(gain_db)
        self.lo.attrs["powerdown"].value = "0"
        current = self.settings()
        if (
            current["rate_hz"] != RATE
            or current["fpga_rate_hz"] != RATE
            or current["decimation"]
            or current["bandwidth_hz"] != 56_000_000
            or current["powerdown"]
            or current["fir"]
            or current["gain_mode"] != gain_mode
            or (gain_mode == "manual" and current["gain_db"] != gain_db)
        ):
            raise ValueError("60 MS/s RFIC/FPGA/gain geometry did not read back")
        profiles = {}
        for idx, t in enumerate(plan.targets):
            if t.if_hz in profiles:
                continue
            slot = idx % 8
            _calibrate_v7_lo(self, t.if_hz)
            self.lo.attrs["fastlock_store"].value = str(slot)
            image = self._save(slot)
            if self._save(slot) != image:
                raise ValueError("unstable Fast Lock calibration")
            self.lo.attrs["fastlock_recall"].value = str(slot)
            if self.read_active_rx_fastlock_profile() != slot:
                raise ValueError("calibration recall failed")
            profiles[t.if_hz] = image
        _ordinary_v7_tune(self, plan.targets[0].if_hz)
        return self.settings(), tuple(profiles[t.if_hz] for t in plan.targets)

    def restore(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        if snapshot["serial"] != self.serial:
            raise ValueError("host snapshot belongs to another radio")
        original = snapshot["settings"]
        _ordinary_v7_tune(self, original["lo_hz"])
        for i, saved in enumerate(snapshot["slots"]):
            image = bytes.fromhex(saved)
            if self._save(i) != image:
                self.lo.attrs["fastlock_load"].value = f"{i} " + ",".join(map(str, image))
            if self._save(i) != image:
                raise ValueError(f"unable to restore RX Fast Lock slot {i}")
        self.rx.attrs["filter_fir_en"].value = "0"
        self.rx.attrs["sampling_frequency"].value = str(original["rate_hz"])
        self.capture.attrs["sampling_frequency"].value = str(original["fpga_rate_hz"])
        self.rx.attrs["filter_fir_en"].value = str(original["fir"])
        self.rx.attrs["rf_bandwidth"].value = str(original["bandwidth_hz"])
        self.rx.attrs["gain_control_mode"].value = original["gain_mode"]
        if original["gain_mode"] == "manual":
            self.rx.attrs["hardwaregain"].value = str(original["gain_db"])
        for offset in (0, -1, 1, -2, 2, -3, 3, -4, 4):
            if _ordinary_v7_tune(self, original["lo_hz"] + offset) == original["lo_hz"]:
                break
        self.lo.attrs["powerdown"].value = str(original["powerdown"])
        restored = self.settings()
        for key, value in original.items():
            if key == "gain_db" and original["gain_mode"] != "manual":
                continue
            if restored[key] != value:
                raise ValueError(f"processed RX restoration mismatch for {key}")
        if self.read_active_rx_fastlock_profile() is not None:
            raise ValueError("processed RX Fast Lock remained active")
        return dict(
            serial=self.serial,
            settings=restored,
            slots=[self._save(i).hex() for i in range(len(snapshot["slots"]))],
            fastlock_inactive=True,
        )
