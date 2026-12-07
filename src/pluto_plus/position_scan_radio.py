"""Prepare immutable RX profiles and own one negotiated ordered scan session."""

from __future__ import annotations

import dataclasses
import zlib
from collections.abc import Callable, Iterator
from typing import Protocol

from .adaptive_scan_client import AdaptiveScanVisit
from .adaptive_scan_radio import (
    ADAPTIVE_SCAN_KERNEL_BUFFERS,
    AdaptiveScanRadioPreparation,
    AdaptiveScanRadioRestoration,
    RadioFactory,
    _attest_identity,
    _default_factory,
    restore_adaptive_scan_radio,
)
from .continuous_scan_radio import ContinuousRadioReceipt
from .errors import RadioConfigurationError
from .models import GainMode
from .persistent_hop import require_physical_lan_uri
from .position_scan import (
    DWELL_VERSION,
    VARIABLE_VERSION,
    VERSION,
    DwellScanClient,
    PositionClient,
    PositionControl,
    PositionSession,
    PositionSetup,
    PositionStatus,
    VariableScanClient,
)

DWELL_SCAN_KERNEL_BUFFERS = 24


class FastLockTuner(Protocol):
    def read_center_frequency(self) -> float: ...
    def write_center_frequency_bufferless(self, center_frequency_hz: float) -> None: ...
    def read_active_rx_fastlock_profile(self) -> int | None: ...


def _ordinary_v7_tune(radio: FastLockTuner, frequency_hz: int) -> int:
    radio.write_center_frequency_bufferless(frequency_hz)
    if radio.read_active_rx_fastlock_profile() is not None:
        # clk_set_rate can skip a cached rate while the synthesizer is in Fast Lock.
        step = 1_000_000 if frequency_hz < 5_000_000_000 else -1_000_000
        radio.write_center_frequency_bufferless(frequency_hz + step)
        radio.write_center_frequency_bufferless(frequency_hz)
        if radio.read_active_rx_fastlock_profile() is not None:
            raise RadioConfigurationError("ordered scan calibration did not exit Fast Lock")
    return round(radio.read_center_frequency())


def _calibrate_v7_lo(radio: FastLockTuner, nominal_hz: int) -> None:
    # The 32-bit driver programs a half-rate clock. Odd inputs truncate to the
    # lower even frequency; decoding the fractional-N profile rounds down again.
    command_hz = nominal_hz + (nominal_hz & 1)
    observed = _ordinary_v7_tune(radio, command_hz)
    # Clock readback is the even floor of the full profile frequency. Move to
    # the neighboring command if this observation proves a miss on either side.
    if observed > nominal_hz + 2 and command_hz >= 70_000_002:
        observed = _ordinary_v7_tune(radio, command_hz - 2)
    elif observed < nominal_hz - 3 and command_hz <= 5_999_999_998:
        observed = _ordinary_v7_tune(radio, command_hz + 2)
    if not nominal_hz - 3 <= observed <= nominal_hz + 2:
        raise RadioConfigurationError(
            f"ordered scan LO cannot meet profile tolerance: requested={nominal_hz} "
            f"clock_readback={observed}"
        )


def prepare_position_scan_radio(
    uri: str,
    serial: str,
    setup: PositionSetup,
    *,
    manual_gain_db: float = 40.0,
    radio_factory: RadioFactory | None = None,
) -> AdaptiveScanRadioPreparation:
    """Compile all profiles before streaming; kernel owns subsequent slot reuse."""
    setup.validate()
    selected = require_physical_lan_uri(uri)
    radio = (
        _default_factory(selected, serial, setup.rx_mask)
        if radio_factory is None
        else radio_factory(selected, serial)
    )
    original = None
    buffers = None
    try:
        radio.open()
        _attest_identity(radio, selected, serial)
        original = radio.read_receiver_settings_readback()
        buffers = radio.read_kernel_buffers_count()
        if radio.read_active_rx_fastlock_profile() is not None:
            raise RadioConfigurationError("ordered scan preparation found active Fast Lock")
        configured = radio.configure_adaptive_scan_geometry(
            sample_rate_hz=setup.source_rate_hz,
            rf_bandwidth_hz=setup.analog_bandwidth_hz,
            manual_gain_db=manual_gain_db,
            rx_mask=setup.rx_mask,
        )
        if configured.sample_rate_hz != setup.source_rate_hz or configured.gain_modes != (
            GainMode.MANUAL,
        ) * len(configured.channels):
            raise RadioConfigurationError("ordered scan geometry did not read back exactly")
        requested_buffers = (
            DWELL_SCAN_KERNEL_BUFFERS
            if setup.protocol_version == DWELL_VERSION
            else ADAPTIVE_SCAN_KERNEL_BUFFERS
        )
        configured_buffers = radio.configure_kernel_buffers(requested_buffers)
        if setup.protocol_version == DWELL_VERSION and (
            configured_buffers != requested_buffers
            or radio.read_kernel_buffers_count() != requested_buffers
        ):
            raise RadioConfigurationError("variable-dwell RX kernel buffer count did not read back")

        targets = []
        words = []
        for target in setup.targets:
            if setup.protocol_version >= VARIABLE_VERSION:
                _calibrate_v7_lo(radio, target.frequency_hz)
            else:
                radio.write_center_frequency_bufferless(target.frequency_hz)
                observed = round(radio.read_center_frequency())
                # Preserve the v6 preparation tolerance. The kernel checks the full profile.
                if abs(observed - target.frequency_hz) > 4:
                    raise RadioConfigurationError("ordered scan LO did not read back exactly")
            saved = radio.store_rx_fastlock_profile(target.profile)
            if len(saved) != 16 or radio.save_rx_fastlock_profile(target.profile) != saved:
                raise RadioConfigurationError("ordered scan profile save changed")
            radio.recall_rx_fastlock_profile(target.profile)
            if radio.read_active_rx_fastlock_profile() != target.profile:
                raise RadioConfigurationError("ordered scan calibration recall was not attested")
            image = bytes(saved)
            crc = zlib.crc32(image) & 0xFFFF_FFFF
            if not crc:
                raise RadioConfigurationError("ordered scan profile CRC is zero")
            targets.append(dataclasses.replace(target, profile_image=image, profile_crc32=crc))
            words.append(saved)
        first_hz = setup.targets[0].frequency_hz
        if setup.protocol_version >= VARIABLE_VERSION:
            _ordinary_v7_tune(radio, first_hz)
        else:
            last_hz = setup.targets[-1].frequency_hz
            if last_hz == first_hz:
                last_hz = first_hz + (1_000_000 if first_hz < 5_000_000_000 else -1_000_000)
            radio.write_center_frequency_bufferless(last_hz)
            radio.write_center_frequency_bufferless(first_hz)
        if radio.read_active_rx_fastlock_profile() is not None:
            raise RadioConfigurationError("ordered scan preparation did not exit Fast Lock")
        for target in targets[:8]:
            saved = tuple(target.profile_image)
            radio.load_rx_fastlock_profile(target.profile, saved)
            if radio.save_rx_fastlock_profile(target.profile) != saved:
                raise RadioConfigurationError("ordered scan initial slot reload changed")
        prepared = dataclasses.replace(setup, targets=tuple(targets))
        prepared.pack()
        return AdaptiveScanRadioPreparation(
            selected,
            serial,
            original,
            configured,
            buffers,
            configured_buffers,
            prepared,
            tuple(words),
        )
    except BaseException as failure:
        if original is not None:
            try:
                radio.restore_receiver_settings_readback(original)
                if buffers is not None:
                    radio.configure_kernel_buffers(buffers)
            except BaseException as cleanup:
                failure.add_note(f"ordered scan preparation restoration failed: {cleanup!r}")
        raise
    finally:
        radio.close()


class PositionRadioOwner:
    def __init__(
        self,
        client: PositionClient,
        preparation: AdaptiveScanRadioPreparation,
        session: PositionSession,
        *,
        radio_factory: RadioFactory | None = None,
    ) -> None:
        self.client = client
        self.preparation = preparation
        self.session = session
        self.radio_factory = radio_factory
        self._request = 0
        self._closed = False
        self.restoration: AdaptiveScanRadioRestoration | None = None

    def visits(self) -> Iterator[AdaptiveScanVisit]:
        yield from self.session.visits()

    def stop(self, *, forced: bool = False) -> PositionStatus:
        self._request += 1
        return self.session.request_stop(self._request, forced=forced)

    def abort_read(self) -> None:
        self.session.abort_read()

    def close(self) -> ContinuousRadioReceipt:
        if not self._closed:
            failure = None
            try:
                self.session.close()
            except BaseException as error:
                failure = error
            try:
                self.restoration = restore_adaptive_scan_radio(
                    self.preparation, radio_factory=self.radio_factory
                )
            except BaseException as cleanup:
                if failure is not None:
                    failure.add_note(f"ordered scan restoration failed: {cleanup!r}")
                else:
                    failure = cleanup
            self._closed = True
            if failure is not None:
                raise failure
        if self.restoration is None:
            raise RuntimeError("ordered scan restoration has not completed")
        return ContinuousRadioReceipt(self.preparation, self.session.terminal, self.restoration)

    @classmethod
    def start(
        cls,
        uri: str,
        serial: str,
        setup: PositionSetup,
        *,
        gain_db: float = 40.0,
        radio_factory: RadioFactory | None = None,
        client_factory: Callable[[str], PositionClient] | None = None,
        before_start_hook: Callable[[AdaptiveScanRadioPreparation], None] | None = None,
        samples_per_block: int | None = None,
    ) -> PositionRadioOwner:
        selected = require_physical_lan_uri(uri)
        if client_factory is None:
            client_factory = {
                VERSION: PositionClient,
                VARIABLE_VERSION: VariableScanClient,
                DWELL_VERSION: DwellScanClient,
            }[setup.protocol_version]
        client = client_factory(selected.removeprefix("ip:"))
        setup.validate()
        client.capabilities(rx_mask=setup.rx_mask)
        preparation = prepare_position_scan_radio(
            selected,
            serial,
            setup,
            manual_gain_db=gain_db,
            radio_factory=radio_factory,
        )
        try:
            if before_start_hook is not None:
                before_start_hook(preparation)
            session = client.start(preparation.setup, samples_per_block=samples_per_block)
        except BaseException as failure:
            try:
                restore_adaptive_scan_radio(preparation, radio_factory=radio_factory)
            except BaseException as cleanup:
                failure.add_note(f"ordered scan START restoration failed: {cleanup!r}")
            raise
        return cls(client, preparation, session, radio_factory=radio_factory)

    def status(self) -> PositionStatus:
        self._request += 1
        return self.client.control(
            self.session.device,
            PositionControl(
                self._request,
                self.session.setup.session,
                self.session.setup.generation,
                protocol_version=self.session.setup.protocol_version,
            ),
        )
