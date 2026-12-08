"""Guarded standalone firmware workflows for local and LAN Pluto radios.

This module deliberately does not provide a generic safety bypass. Blank-serial
recovery accepts only the hardware-qualified canonical DFU and one direct USB
sysfs node. LAN flashing requires a literal private address, exact IIOD serial,
hardware-qualified persistent profile, pinned pre-reboot SSH key, post-reboot
IIOD attestation, and explicit ephemeral-key rotation.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, cast

from pluto_plus.diagnostic_profiles import DIAGNOSTIC_PROFILES, SUPPORTED_AD936X_PHY_MODELS
from pluto_plus.doctor import (
    CANONICAL_POLICY,
    COUNTER_RX_V1_1R1T_PERSISTENT_POLICY,
    COUNTER_RX_V1_1R1T_RAM_POLICY,
    COUNTER_RX_V1_RELEASE_PERSISTENT_POLICY,
    COUNTER_RX_V1_RELEASE_RAM_POLICY,
    DDR_BURST_V1_RC1_RAM_POLICY,
    DDR_BURST_V1_RC2_RAM_POLICY,
    DDR_BURST_V1_RC3_RAM_POLICY,
    DDR_BURST_V1_RC5_RAM_POLICY,
    DDR_BURST_V1_RELEASE_PERSISTENT_POLICY,
    DDR_BURST_V1_RELEASE_RAM_POLICY,
    DDR_BURST_V2_RC1_RAM_POLICY,
    DDR_BURST_V2_RC2_RAM_POLICY,
    DDR_BURST_V2_RC3_RAM_POLICY,
    DDR_BURST_V2_RELEASE_PERSISTENT_POLICY,
    DDR_BURST_V2_RELEASE_RAM_POLICY,
    DDR_CAPACITY_TEST_RC1_RAM_POLICY,
    DDR_RING_PREFILL_V1_RC1_RAM_POLICY,
    DDR_RING_PREFILL_V1_RELEASE_PERSISTENT_POLICY,
    DDR_RING_PREFILL_V1_RELEASE_RAM_POLICY,
    DDR_RING_V1_RC1_RAM_POLICY,
    DDR_RING_V1_RC2_RAM_POLICY,
    DDR_RING_V1_RELEASE_PERSISTENT_POLICY,
    DDR_RING_V1_RELEASE_RAM_POLICY,
    FEATURE_103_RC12_FULL_RAM_POLICY,
    FEATURE_103_RC12_KERNEL_RAM_POLICY,
    FEATURE_103_RC12_PARENT_RAM_POLICY,
    FEATURE_103_RC12_REPACK_RAM_POLICY,
    FEATURE_103_RC12_RX0_RAM_POLICY,
    FEATURE_103_RC13_FULL_RAM_POLICY,
    FEATURE_103_RC14_FULL_RAM_POLICY,
    FEATURE_103_V1_PERSISTENT_CANARY_POLICY,
    FEATURE_103_V1_RELEASE_PERSISTENT_POLICY,
    FEATURE_103_V1_RELEASE_RAM_POLICY,
    IIO_THROUGHPUT_AFFINITY_V1_RC1_RAM_POLICY,
    IIO_THROUGHPUT_BUFFERED_SAMPLER_V7_RC1_RAM_POLICY,
    IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RC1_RAM_POLICY,
    IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RELEASE_RAM_POLICY,
    IIO_THROUGHPUT_HOLD_V1_RC1_RAM_POLICY,
    IIO_THROUGHPUT_HOLD_V2_RC1_RAM_POLICY,
    IIO_THROUGHPUT_REFILL_SAMPLER_V4_RC1_RAM_POLICY,
    IIO_THROUGHPUT_RW_AFFINITY_V2_RC1_RAM_POLICY,
    IIO_THROUGHPUT_SAMPLER_POLL_V3_RC1_RAM_POLICY,
    IIO_THROUGHPUT_SAMPLER_WAKE_V5_RC1_RAM_POLICY,
    IIO_THROUGHPUT_TIMING_V1_RC1_RAM_POLICY,
    IQ_DIRECT_ASYNC_RING_V1_RC1_RAM_POLICY,
    IQ_DIRECT_ASYNC_RING_V1_RELEASE_PERSISTENT_POLICY,
    IQ_DIRECT_ASYNC_RING_V1_RELEASE_RAM_POLICY,
    IQ_DIRECT_ASYNC_V2_RELEASE_PERSISTENT_POLICY,
    IQ_DIRECT_ASYNC_V2_RELEASE_RAM_POLICY,
    IQ_DIRECT_ASYNC_V3_CANDIDATE_RAM_POLICY,
    IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_1R1T_ROLLBACK_POLICY,
    IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_POLICY,
    IQ_DIRECT_ASYNC_V3_RELEASE_RAM_POLICY,
    IQ_DIRECT_ASYNC_V4_CANDIDATE_RAM_POLICY,
    IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY,
    IQ_DIRECT_ASYNC_V4_RELEASE_RAM_POLICY,
    IQ_DIRECT_ASYNC_V5_CANDIDATE_RAM_POLICY,
    IQ_DIRECT_ASYNC_V5_RELEASE_PERSISTENT_POLICY,
    IQ_DIRECT_ASYNC_V5_RELEASE_RAM_POLICY,
    SINGLE_RX_METADATA_RC1_RAM_POLICY,
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_FROM_30M_IIO_CANARY_POLICY,
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_FROM_30M_IIO_PROMOTION_POLICY,
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_CANARY_POLICY,
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_PROMOTION_POLICY,
    STARLINK_PSS_30M_IIO_V1_DNM_FROM_60M_CANARY_POLICY,
    STARLINK_PSS_30M_IIO_V1_DNM_FROM_60M_PROMOTION_POLICY,
    STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_CANARY_POLICY,
    STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_PROMOTION_POLICY,
    STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_CANARY_POLICY,
    STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_PROMOTION_POLICY,
    TANDEM_AGC_V7_PERSISTENT_POLICY,
    TANDEM_AGC_V7_RAM_POLICY,
    TANDEM_V6_DEVELOPMENT_POLICY,
    TANDEM_V6_LATCH_CLEAR_PERSISTENT_POLICY,
    TANDEM_V6_LATCH_CLEAR_RAM_POLICY,
)
from pluto_plus.errors import RadioConfigurationError
from pluto_plus.firmware import FirmwareImageError, generate_frm, validate_frm
from pluto_plus.flash_safety import (
    FlashDecision,
    FlashSafetyError,
    reject_uncontrolled_persistence,
    require_same_flash,
    validate_flash,
)
from pluto_plus.flash_safety_io import FlashSession, observe_flash
from pluto_plus.hardware.discovery import _facts_from_context_xml, _inspect_iio_context
from pluto_plus.hardware.iio_metadata import require_metadata_abi_capability
from pluto_plus.hardware.preflight import inspect_iio_environment
from pluto_plus.inventory import LocalUsbPluto, scan_local_usb_plutos
from pluto_plus.ip_firmware import (
    UsbSshRouteAmbiguous,
    require_unambiguous_usb_ssh_route,
)
from pluto_plus.setup_helper import BoundSshTransport, SetupTransport

_USB_ROOT = Path("/sys/bus/usb/devices")
_BLOCK_ROOT = Path("/sys/class/block")
_IIOD_PORT = 30_431
_SERIAL_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PRIVATE_LAN_NETWORKS = tuple(
    ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_DEFAULT_PLUTO_SSH_PASSWORD = "analog"
_REMOTE_GADGET_SERIAL_COMMAND = (
    "printf 'serial='; cat /sys/kernel/config/usb_gadget/composite_gadget/"
    "strings/0x409/serialnumber"
)
_LAN_ENROLLMENT_PROFILES = {profile.profile_id: profile for profile in DIAGNOSTIC_PROFILES}
BOOTSTRAP_POLICY = CANONICAL_POLICY


@dataclass(frozen=True, slots=True)
class StandaloneIioLayout:
    """Exact IIO/TX-safety shape on either side of a persistent transition."""

    layout_id: str
    rx_scan_channels: tuple[str, ...]
    dds_present: bool
    tandem_agc: bool | None
    tx_hardwaregain_count: int
    tx_scan_count: int
    tx_dds_tone_count: int
    minimum_buffer_count: int
    tx_lo_powerdown_count: int | None = None
    device_tree_contract: Literal["ignore", "tx-capable", "rx-only", "detector-only"] = "ignore"


PAIRED_RX_TX_CAPABLE_LAYOUT = StandaloneIioLayout(
    layout_id="tx-capable-2r2t-profile-tandem-v1",
    rx_scan_channels=("voltage0", "voltage1", "voltage2", "voltage3"),
    dds_present=True,
    tandem_agc=None,
    tx_hardwaregain_count=2,
    tx_scan_count=4,
    tx_dds_tone_count=8,
    minimum_buffer_count=2,
)
SINGLE_RX_TX_CAPABLE_LAYOUT = StandaloneIioLayout(
    layout_id="tx-capable-1r1t-v1",
    rx_scan_channels=("voltage0", "voltage1"),
    dds_present=True,
    tandem_agc=True,
    tx_hardwaregain_count=1,
    tx_scan_count=2,
    tx_dds_tone_count=4,
    minimum_buffer_count=2,
    tx_lo_powerdown_count=1,
    device_tree_contract="tx-capable",
)
SINGLE_RX_RX_ONLY_LAYOUT = StandaloneIioLayout(
    layout_id="rx-only-1r1t-v1",
    rx_scan_channels=("voltage0", "voltage1"),
    dds_present=False,
    tandem_agc=False,
    tx_hardwaregain_count=1,
    tx_scan_count=0,
    tx_dds_tone_count=0,
    minimum_buffer_count=1,
    tx_lo_powerdown_count=1,
    device_tree_contract="rx-only",
)
SINGLE_RX_DETECTOR_ONLY_LAYOUT = StandaloneIioLayout(
    layout_id="detector-only-1r1t-v1",
    rx_scan_channels=(),
    dds_present=False,
    tandem_agc=False,
    tx_hardwaregain_count=1,
    tx_scan_count=0,
    tx_dds_tone_count=0,
    minimum_buffer_count=2,
    tx_lo_powerdown_count=1,
    device_tree_contract="detector-only",
)

# The stripped GLRT image exposes its samples through starlink-glrt-iq; its
# cf-ad9361-lpc device has no scan elements, although the RX DMA DT node is on.
GLRT_STRIPPED_RX_ONLY_LAYOUT = StandaloneIioLayout(
    layout_id="glrt-stripped-rx-only-v1",
    rx_scan_channels=(),
    dds_present=False,
    tandem_agc=False,
    tx_hardwaregain_count=1,
    tx_scan_count=0,
    tx_dds_tone_count=0,
    minimum_buffer_count=1,
    tx_lo_powerdown_count=1,
    device_tree_contract="rx-only",
)

_IIO_LAYOUTS = {
    layout.layout_id: layout
    for layout in (
        PAIRED_RX_TX_CAPABLE_LAYOUT,
        SINGLE_RX_TX_CAPABLE_LAYOUT,
        SINGLE_RX_RX_ONLY_LAYOUT,
        SINGLE_RX_DETECTOR_ONLY_LAYOUT,
        GLRT_STRIPPED_RX_ONLY_LAYOUT,
    )
}


@dataclass(frozen=True, slots=True)
class SameVersionSourceFit:
    """The exact installed FIT required by a same-tag LAN topology transition."""

    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{64}", self.sha256):
            raise ValueError("invalid source FIT SHA-256")
        if type(self.size_bytes) is not int or not 40 <= self.size_bytes <= 0x1000000:
            raise ValueError("invalid source FIT size for legacy readback")


@dataclass(frozen=True, slots=True)
class StandaloneFlashProfile:
    """Exact mutation policy plus required post-boot capabilities."""

    policy: Any
    metadata_abi: int
    tandem_agc: bool
    persistent_allowed: bool = True
    ddr_burst_max_iq_bytes: int | None = None
    ddr_burst_reserve_bytes: int | None = None
    ddr_ring_max_iq_bytes: int | None = None
    ddr_ring_modes: str | None = None
    buffer_metadata_status: bool = False
    buffer_metadata_timing_log: bool = False
    iiod_cpu_affinity: int | None = None
    iiod_rw_cpu_affinity: int | None = None
    required_iio_capabilities: tuple[tuple[str, str], ...] = ()
    source_iio_layout: StandaloneIioLayout = PAIRED_RX_TX_CAPABLE_LAYOUT
    return_iio_layout: StandaloneIioLayout = PAIRED_RX_TX_CAPABLE_LAYOUT
    allowed_before_firmwares: tuple[str, ...] = ()
    same_version_source_fit: SameVersionSourceFit | None = None

    def __post_init__(self) -> None:
        if self.iiod_cpu_affinity is not None and self.iiod_rw_cpu_affinity is not None:
            raise ValueError("iiOD whole-process and R/W-worker affinity are mutually exclusive")
        for cpu in (self.iiod_cpu_affinity, self.iiod_rw_cpu_affinity):
            if cpu is not None and cpu < 0:
                raise ValueError("iiOD CPU affinity must be non-negative")
        keys = tuple(key for key, _value in self.required_iio_capabilities)
        if len(keys) != len(set(keys)) or any(not key for key in keys):
            raise ValueError("required IIO capability keys must be non-empty and unique")
        if len(self.allowed_before_firmwares) != len(set(self.allowed_before_firmwares)):
            raise ValueError("allowed source firmware identities must be unique")
        if self.same_version_source_fit is not None and (
            not self.persistent_allowed
            or not self.policy.hardware_qualified
            or self.allowed_before_firmwares != (self.policy.device_firmware,)
            or self.same_version_source_fit.sha256 == self.policy.fit_body_sha256
            or self.source_iio_layout.rx_scan_channels == self.return_iio_layout.rx_scan_channels
        ):
            raise ValueError(
                "same-version LAN transitions require distinct qualified FITs and RX layouts"
            )


STANDALONE_FLASH_PROFILES = {
    CANONICAL_POLICY.profile_id: StandaloneFlashProfile(CANONICAL_POLICY, 1, False),
    TANDEM_V6_DEVELOPMENT_POLICY.profile_id: StandaloneFlashProfile(
        TANDEM_V6_DEVELOPMENT_POLICY, 2, True
    ),
    TANDEM_V6_LATCH_CLEAR_RAM_POLICY.profile_id: StandaloneFlashProfile(
        TANDEM_V6_LATCH_CLEAR_RAM_POLICY, 2, True, persistent_allowed=False
    ),
    TANDEM_V6_LATCH_CLEAR_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        TANDEM_V6_LATCH_CLEAR_PERSISTENT_POLICY, 2, True
    ),
    TANDEM_AGC_V7_RAM_POLICY.profile_id: StandaloneFlashProfile(
        TANDEM_AGC_V7_RAM_POLICY, 2, True, persistent_allowed=False
    ),
    TANDEM_AGC_V7_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        TANDEM_AGC_V7_PERSISTENT_POLICY, 2, True
    ),
    SINGLE_RX_METADATA_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        SINGLE_RX_METADATA_RC1_RAM_POLICY, 3, True, persistent_allowed=False
    ),
    DDR_CAPACITY_TEST_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_CAPACITY_TEST_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=300_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_RING_V1_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_RING_V1_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    DDR_RING_V1_RC2_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_RING_V1_RC2_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    DDR_RING_PREFILL_V1_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_RING_PREFILL_V1_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    DDR_RING_PREFILL_V1_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_RING_PREFILL_V1_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    IIO_THROUGHPUT_HOLD_V1_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_HOLD_V1_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    IIO_THROUGHPUT_HOLD_V2_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_HOLD_V2_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    IIO_THROUGHPUT_TIMING_V1_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_TIMING_V1_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
    ),
    IIO_THROUGHPUT_AFFINITY_V1_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_AFFINITY_V1_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_cpu_affinity=1,
    ),
    IIO_THROUGHPUT_RW_AFFINITY_V2_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_RW_AFFINITY_V2_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IIO_THROUGHPUT_SAMPLER_POLL_V3_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_SAMPLER_POLL_V3_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IIO_THROUGHPUT_REFILL_SAMPLER_V4_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_REFILL_SAMPLER_V4_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IIO_THROUGHPUT_SAMPLER_WAKE_V5_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_SAMPLER_WAKE_V5_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IIO_THROUGHPUT_BUFFERED_SAMPLER_V7_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IIO_THROUGHPUT_BUFFERED_SAMPLER_V7_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IQ_DIRECT_ASYNC_RING_V1_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_RING_V1_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IQ_DIRECT_ASYNC_RING_V1_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_RING_V1_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
    ),
    IQ_DIRECT_ASYNC_RING_V1_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_RING_V1_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-ring", "1"),
        ),
    ),
    IQ_DIRECT_ASYNC_V2_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V2_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            ("iio,buffer-direct-async-overrun-policies", "drop-backlog,preserve-backlog"),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V2_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V2_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            ("iio,buffer-direct-async-overrun-policies", "drop-backlog,preserve-backlog"),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V3_CANDIDATE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V3_CANDIDATE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V3_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V3_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V4_CANDIDATE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V4_CANDIDATE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-exact-kernel-queue", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V4_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V4_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-exact-kernel-queue", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-exact-kernel-queue", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V5_CANDIDATE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V5_CANDIDATE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-max-frames", "8192"),
            ("iio,buffer-direct-async-exact-kernel-queue", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V5_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V5_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-max-frames", "8192"),
            ("iio,buffer-direct-async-exact-kernel-queue", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    IQ_DIRECT_ASYNC_V5_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        IQ_DIRECT_ASYNC_V5_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
        buffer_metadata_timing_log=True,
        iiod_rw_cpu_affinity=1,
        required_iio_capabilities=(
            ("iio,buffer-direct-async", "1"),
            ("iio,buffer-direct-async-max-frames", "8192"),
            ("iio,buffer-direct-async-exact-kernel-queue", "1"),
            ("iio,buffer-direct-async-ring", "1"),
            (
                "iio,buffer-direct-async-overrun-policies",
                "drop-backlog,preserve-backlog",
            ),
            ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
        ),
    ),
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_CANARY_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_CANARY_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_TX_CAPABLE_LAYOUT,
            return_iio_layout=SINGLE_RX_RX_ONLY_LAYOUT,
            allowed_before_firmwares=(
                IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_POLICY.device_firmware,
                IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY.device_firmware,
                IQ_DIRECT_ASYNC_V5_RELEASE_PERSISTENT_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_PROMOTION_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_PROMOTION_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_TX_CAPABLE_LAYOUT,
            return_iio_layout=SINGLE_RX_RX_ONLY_LAYOUT,
            allowed_before_firmwares=(
                IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_POLICY.device_firmware,
                IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY.device_firmware,
                IQ_DIRECT_ASYNC_V5_RELEASE_PERSISTENT_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_CANARY_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_CANARY_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_RX_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_FROM_30M_IIO_CANARY_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_15M_RX_ONLY_DNM_V7_FROM_30M_IIO_CANARY_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_RX_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_PROMOTION_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_PROMOTION_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_RX_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_15M_RX_ONLY_DNM_V7_FROM_30M_IIO_PROMOTION_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_15M_RX_ONLY_DNM_V7_FROM_30M_IIO_PROMOTION_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_RX_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_CANARY_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_CANARY_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_30M_IIO_V1_DNM_FROM_60M_CANARY_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_30M_IIO_V1_DNM_FROM_60M_CANARY_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_PROMOTION_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_PROMOTION_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_30M_IIO_V1_DNM_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    STARLINK_PSS_30M_IIO_V1_DNM_FROM_60M_PROMOTION_POLICY.profile_id: (
        StandaloneFlashProfile(
            STARLINK_PSS_30M_IIO_V1_DNM_FROM_60M_PROMOTION_POLICY,
            3,
            False,
            source_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_DETECTOR_ONLY_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_60M_IIO_V5_DNM_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_1R1T_ROLLBACK_POLICY.profile_id: (
        StandaloneFlashProfile(
            IQ_DIRECT_ASYNC_V3_RELEASE_PERSISTENT_1R1T_ROLLBACK_POLICY,
            3,
            True,
            ddr_burst_max_iq_bytes=200_000_000,
            ddr_burst_reserve_bytes=128 * 1024 * 1024,
            ddr_ring_max_iq_bytes=200_000_000,
            ddr_ring_modes="finite,continuous",
            buffer_metadata_status=True,
            buffer_metadata_timing_log=True,
            iiod_rw_cpu_affinity=1,
            required_iio_capabilities=(
                ("iio,buffer-direct-async", "1"),
                ("iio,buffer-direct-async-ring", "1"),
                (
                    "iio,buffer-direct-async-overrun-policies",
                    "drop-backlog,preserve-backlog",
                ),
                ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
            ),
            source_iio_layout=SINGLE_RX_RX_ONLY_LAYOUT,
            return_iio_layout=SINGLE_RX_TX_CAPABLE_LAYOUT,
            allowed_before_firmwares=(
                STARLINK_PSS_15M_RX_ONLY_DNM_V7_PERSISTENT_CANARY_POLICY.device_firmware,
            ),
        )
    ),
    DDR_RING_PREFILL_V1_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        DDR_RING_PREFILL_V1_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    DDR_RING_V1_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_RING_V1_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    DDR_RING_V1_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        DDR_RING_V1_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
        ddr_ring_max_iq_bytes=200_000_000,
        ddr_ring_modes="finite,continuous",
        buffer_metadata_status=True,
    ),
    DDR_BURST_V1_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V1_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V1_RC2_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V1_RC2_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V1_RC3_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V1_RC3_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V1_RC5_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V1_RC5_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V2_RC1_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V2_RC1_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V2_RC2_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V2_RC2_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V2_RC3_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V2_RC3_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V1_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V1_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V1_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V1_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V2_RELEASE_RAM_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V2_RELEASE_RAM_POLICY,
        3,
        True,
        persistent_allowed=False,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
    DDR_BURST_V2_RELEASE_PERSISTENT_POLICY.profile_id: StandaloneFlashProfile(
        DDR_BURST_V2_RELEASE_PERSISTENT_POLICY,
        3,
        True,
        ddr_burst_max_iq_bytes=200_000_000,
        ddr_burst_reserve_bytes=128 * 1024 * 1024,
    ),
}


# Preserve every v0.49 return requirement and add exact counter discovery.
# Physical topology is explicit: a one-receiver transfer mask is not 1R1T.
for _counter_policy, _counter_layout, _counter_persistent in (
    (COUNTER_RX_V1_RELEASE_RAM_POLICY, PAIRED_RX_TX_CAPABLE_LAYOUT, False),
    (COUNTER_RX_V1_RELEASE_PERSISTENT_POLICY, PAIRED_RX_TX_CAPABLE_LAYOUT, True),
    (COUNTER_RX_V1_1R1T_RAM_POLICY, SINGLE_RX_TX_CAPABLE_LAYOUT, False),
    (COUNTER_RX_V1_1R1T_PERSISTENT_POLICY, SINGLE_RX_TX_CAPABLE_LAYOUT, True),
):
    _counter_base = STANDALONE_FLASH_PROFILES[
        IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY.profile_id
    ]
    STANDALONE_FLASH_PROFILES[_counter_policy.profile_id] = replace(
        _counter_base,
        policy=_counter_policy,
        persistent_allowed=_counter_persistent,
        source_iio_layout=_counter_layout,
        return_iio_layout=_counter_layout,
        required_iio_capabilities=_counter_base.required_iio_capabilities
        + (
            ("iio,buffer-counter-metadata", "1"),
            ("iio,buffer-counter-metadata-profile", "ad9361:1r1t:rx0:manual:decimation1:spfc1"),
            (
                "iio,buffer-counter-metadata-topology-supported",
                "1" if _counter_layout == SINGLE_RX_TX_CAPABLE_LAYOUT else "0",
            ),
        ),
    )


# RC1--RC11 are deliberately absent from the executable profile registry after
# the provenance/container/topology, cached-RFPLL, and feedback-lock RCAs.
for _feature_103_policy, _feature_103_counter_policy, _adaptive in (
    (FEATURE_103_RC12_PARENT_RAM_POLICY, COUNTER_RX_V1_RELEASE_RAM_POLICY, False),
    (FEATURE_103_RC12_REPACK_RAM_POLICY, COUNTER_RX_V1_RELEASE_RAM_POLICY, False),
    (FEATURE_103_RC12_KERNEL_RAM_POLICY, COUNTER_RX_V1_RELEASE_RAM_POLICY, True),
    (FEATURE_103_RC12_RX0_RAM_POLICY, COUNTER_RX_V1_1R1T_RAM_POLICY, True),
    (FEATURE_103_RC12_FULL_RAM_POLICY, COUNTER_RX_V1_1R1T_RAM_POLICY, True),
    (FEATURE_103_RC13_FULL_RAM_POLICY, COUNTER_RX_V1_1R1T_RAM_POLICY, True),
    (FEATURE_103_RC14_FULL_RAM_POLICY, COUNTER_RX_V1_1R1T_RAM_POLICY, True),
):
    _feature_103_base = STANDALONE_FLASH_PROFILES[_feature_103_counter_policy.profile_id]
    STANDALONE_FLASH_PROFILES[_feature_103_policy.profile_id] = replace(
        _feature_103_base,
        policy=_feature_103_policy,
        persistent_allowed=False,
        required_iio_capabilities=_feature_103_base.required_iio_capabilities
        + ((("iio,adaptive-scan", "1"),) if _adaptive else ()),
    )


# The final candidate starts from either authorized radio's qualified 2R2T
# persistent image and returns as the one-RX/TX2 adaptive topology.  RAM and
# local-QSPI authority are separate exact profile names; the canary remains
# ineligible for LAN flashing while hardware_qualified is false, while the
# promotion is the same qualified byte identity with network authority.
for _feature_103_v1_policy, _feature_103_v1_persistent in (
    (FEATURE_103_V1_RELEASE_RAM_POLICY, False),
    (FEATURE_103_V1_PERSISTENT_CANARY_POLICY, True),
    (FEATURE_103_V1_RELEASE_PERSISTENT_POLICY, True),
):
    _feature_103_v1_base = STANDALONE_FLASH_PROFILES[
        COUNTER_RX_V1_1R1T_RAM_POLICY.profile_id
    ]
    STANDALONE_FLASH_PROFILES[_feature_103_v1_policy.profile_id] = replace(
        _feature_103_v1_base,
        policy=_feature_103_v1_policy,
        persistent_allowed=_feature_103_v1_persistent,
        source_iio_layout=PAIRED_RX_TX_CAPABLE_LAYOUT,
        return_iio_layout=SINGLE_RX_TX_CAPABLE_LAYOUT,
        required_iio_capabilities=_feature_103_v1_base.required_iio_capabilities
        + (("iio,adaptive-scan", "1"),),
    )


# Reuse the qualified v0.49 bytes and every return-side capability requirement.
# This distinct transition authorizes only the observed stripped source, without
# relaxing the ordinary v0.49 promotion profile or qualifying new firmware bytes.
_GLRT_V049_RESTORE_ID = "iq-direct-async-v4-from-glrt-stripped-restore"
STANDALONE_FLASH_PROFILES[_GLRT_V049_RESTORE_ID] = replace(
    STANDALONE_FLASH_PROFILES[IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY.profile_id],
    policy=IQ_DIRECT_ASYNC_V4_RELEASE_PERSISTENT_POLICY.model_copy(
        update={"profile_id": _GLRT_V049_RESTORE_ID}
    ),
    source_iio_layout=GLRT_STRIPPED_RX_ONLY_LAYOUT,
    allowed_before_firmwares=("glrt-native-exact-r60000000-stripped-v1",),
)


_V065_TO_DUAL_ID = "wideband-v065-1r1t-to-2r2t"
_V065_VERSION = "v0.65-plutoplus-spf-wideband-fixed"
_v065_policy = FEATURE_103_V1_RELEASE_RAM_POLICY.model_copy(update={
    "profile_id": _V065_TO_DUAL_ID,
    "release_tag": _V065_VERSION,
    "device_firmware": _V065_VERSION,
    "asset_name": "plutoplus-spf-wideband-fixed-v065-pluto.dfu",
    "asset_sha256": "0fb9b51813a2a7273604ee7a13efcfce85e673165f67b8b003b73d45574888cc",
    "source_commit": "f9146994df24a28ee7cd0aa24832170b566fcb84",
    "release_url": "https://github.com/misko/plutosdr-fw/tree/f9146994df24a28ee7cd0aa24832170b566fcb84",
    "fit_body_sha256": "c7797b1c1b24c95e6f74c9191c60b3e99d3f14392735884360c60305c066e118",
    "fit_body_size": 12_817_083,
    "hardware_qualified": True,
    "published_at": datetime(2026, 12, 6, tzinfo=UTC),
})
STANDALONE_FLASH_PROFILES[_V065_TO_DUAL_ID] = replace(
    STANDALONE_FLASH_PROFILES[FEATURE_103_V1_RELEASE_RAM_POLICY.profile_id],
    policy=_v065_policy,
    persistent_allowed=True,
    allowed_before_firmwares=(_V065_VERSION,),
    source_iio_layout=SINGLE_RX_TX_CAPABLE_LAYOUT,
    return_iio_layout=PAIRED_RX_TX_CAPABLE_LAYOUT,
    same_version_source_fit=SameVersionSourceFit(
        "9e76e90de7ef50c07663677f438334dea8dd554088e31d435c2b8eeed991c13b", 12_817_335
    ),
)


_V071_SINGLE_ID = "unified-v071-from-v070-1r1t"
_V071_VERSION = "v0.71-plutoplus-spf-unified"
STANDALONE_FLASH_PROFILES[_V071_SINGLE_ID] = replace(
    STANDALONE_FLASH_PROFILES[FEATURE_103_V1_RELEASE_RAM_POLICY.profile_id],
    policy=FEATURE_103_V1_RELEASE_RAM_POLICY.model_copy(update={
        "profile_id": _V071_SINGLE_ID,
        "release_tag": _V071_VERSION,
        "device_firmware": _V071_VERSION,
        "asset_name": "plutoplus-spf-unified-v071-pluto.dfu",
        "asset_sha256": "134dd28fb6036b4cc9058801a0fe55b28e45d46d660c1758285a22b0963c6db8",
        "source_commit": "28c5e4765523d9db0e2e9eec251eb8a9c5033e8c",
        "release_url": "https://github.com/misko/plutosdr-fw/releases/tag/" + _V071_VERSION,
        "fit_body_sha256": "295d4fd3126107c057b448b4579101d778fcf8e7eafc3d39b042854c2f069007",
        "fit_body_size": 14_025_917,
        "hardware_qualified": True,
        "published_at": datetime(2026, 12, 8, tzinfo=UTC),
    }),
    persistent_allowed=True,
    source_iio_layout=SINGLE_RX_TX_CAPABLE_LAYOUT,
    return_iio_layout=SINGLE_RX_TX_CAPABLE_LAYOUT,
    allowed_before_firmwares=("v0.70-plutoplus-spf-unified",),
)


def _layout_tandem(profile: StandaloneFlashProfile, layout: StandaloneIioLayout) -> bool:
    return profile.tandem_agc if layout.tandem_agc is None else layout.tandem_agc


def _require_allowed_before_firmware(before_firmware: str, profile: StandaloneFlashProfile) -> None:
    allowed = profile.allowed_before_firmwares
    if allowed and before_firmware not in allowed:
        raise BootstrapFirmwareError(
            f"source firmware is {before_firmware!r}, expected one of {allowed!r}"
        )


def _require_iio_layout(
    facts: Mapping[str, Any],
    profile: StandaloneFlashProfile,
    layout: StandaloneIioLayout,
    *,
    transport: str,
) -> None:
    _require_iio_layout_shape(
        facts,
        layout,
        expected_tandem=_layout_tandem(profile, layout),
        transport=transport,
    )


def _require_iio_layout_shape(
    facts: Mapping[str, Any],
    layout: StandaloneIioLayout,
    *,
    expected_tandem: bool,
    transport: str,
) -> None:
    raw_names = facts.get("device_names", ())
    names = (
        {str(value) for value in raw_names}
        if isinstance(raw_names, (tuple, list, set, frozenset))
        else set()
    )
    if not {"ad9361-phy", "cf-ad9361-lpc"} <= names:
        raise BootstrapFirmwareError(
            f"{transport} runtime lacks the required AD936x PHY/RX IIO devices"
        )
    if layout is GLRT_STRIPPED_RX_ONLY_LAYOUT and "starlink-glrt-iq" not in names:
        raise BootstrapFirmwareError(f"{transport} runtime lacks the GLRT IQ device")
    raw_scan = facts.get("cf-ad9361-lpc,scan_channels", ())
    scan = (
        {str(value) for value in raw_scan}
        if isinstance(raw_scan, (tuple, list, set, frozenset))
        else set()
    )
    expected_scan = set(layout.rx_scan_channels)
    scan_matches = (
        expected_scan <= scan if layout is PAIRED_RX_TX_CAPABLE_LAYOUT else scan == expected_scan
    )
    if not scan_matches:
        raise BootstrapFirmwareError(
            f"{transport} runtime RX scan layout is {tuple(sorted(scan))!r}, "
            f"expected {tuple(sorted(expected_scan))!r} for {layout.layout_id}"
        )
    dds_present = "cf-ad9361-dds-core-lpc" in names
    if layout is not PAIRED_RX_TX_CAPABLE_LAYOUT and dds_present is not layout.dds_present:
        raise BootstrapFirmwareError(
            f"{transport} runtime DDS presence is {dds_present}, "
            f"expected {layout.dds_present} for {layout.layout_id}"
        )
    tandem_present = "tandem-agc" in names
    if tandem_present is not expected_tandem:
        raise BootstrapFirmwareError(
            f"{transport} runtime tandem capability is {tandem_present}, "
            f"expected {expected_tandem} for {layout.layout_id}"
        )


class BootstrapFirmwareError(RuntimeError):
    """A bootstrap precondition or execution failed."""


@dataclass(frozen=True, slots=True)
class LanSshHostKeyEnrollmentPlan:
    """Read-only identity evidence required before explicit LAN SSH TOFU."""

    serial: str
    host: str
    known_hosts_file: str
    profile_id: str
    expected_firmware: str
    expected_metadata_abi: int
    expected_tandem_agc: bool
    iio_layout: str
    observed_model: str
    confirmation_phrase: str
    trust_model: str = "explicit_lan_tofu"


UdisksFailureKind = Literal[
    "daemon_unavailable",
    "daemon_timeout",
    "authorization_denied",
    "already_mounted",
    "device_disappeared",
    "drive_mapping_invalid",
    "composite_disappeared",
    "media_removal_timeout",
    "operation_failed",
]


class UdisksFailure(BootstrapFirmwareError):
    """A classified, fail-closed udisks operation failure."""

    def __init__(
        self,
        classification: UdisksFailureKind,
        message: str,
        remediation: str,
    ) -> None:
        super().__init__(f"udisks {classification}: {message} Remediation: {remediation}")
        self.classification = classification
        self.remediation = remediation


class BootstrapSshTransport(SetupTransport, Protocol):
    """Fixed remote commands plus an exact binary FRM upload operation."""

    def upload_frm(self, data: bytes, *, timeout_s: float = 120) -> None: ...


class BoundSshBootstrapTransport:
    """Password SSH/SCP pinned to one known host and one USB network interface."""

    def __init__(
        self,
        *,
        interface: str | None,
        password: str,
        known_hosts_file: Path,
        host: str = "192.168.2.1",
        username: str = "root",
        scp_binary: str = "scp",
        route_preflight: Callable[[], None] | None = None,
    ) -> None:
        selected_route_preflight = route_preflight or (
            (lambda: _require_usb_ssh_route(interface, host))
            if interface is not None
            else (lambda: None)
        )
        selected_route_preflight()
        self._commands = BoundSshTransport(
            host=host,
            interface=interface,
            password=password,
            known_hosts_file=known_hosts_file,
            username=username,
            route_preflight=lambda: None,
        )
        self._interface = interface
        self._password = password
        self._known_hosts_file = known_hosts_file
        self._host = host
        self._username = username
        self._scp_binary = scp_binary
        self._route_preflight = selected_route_preflight

    def run(
        self,
        command: str,
        *,
        stdin: bytes | None = None,
        timeout_s: float = 15,
    ) -> str:
        self._route_preflight()
        return self._commands.run(command, stdin=stdin, timeout_s=timeout_s)

    def upload_frm(self, data: bytes, *, timeout_s: float = 120) -> None:
        """Upload binary bytes with SCP; the PTY carries only the password prompt."""

        self._route_preflight()
        try:
            import pexpect
        except ImportError as error:  # pragma: no cover - composition guard
            raise BootstrapFirmwareError("bound SSH flashing requires pexpect") from error
        local_path: Path | None = None
        try:
            descriptor, name = tempfile.mkstemp(prefix="pluto-plus-", suffix=".frm")
            local_path = Path(name)
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            arguments = [
                "-O",
                "-o",
                "BatchMode=no",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                f"UserKnownHostsFile={self._known_hosts_file}",
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                str(local_path),
                f"{self._username}@{self._host}:/tmp/pluto-plus-utils/pluto.frm",
            ]
            if self._interface is not None:
                arguments[1:1] = ["-o", f"BindInterface={self._interface}"]
            child = pexpect.spawn(
                self._scp_binary,
                arguments,
                encoding=None,
                timeout=timeout_s,
            )
            transcript = bytearray()
            password_sent = False
            try:
                while True:
                    matched = child.expect(
                        [b"[Pp]assword:", pexpect.EOF, pexpect.TIMEOUT],
                        timeout=timeout_s,
                    )
                    transcript.extend(cast(bytes, child.before or b""))
                    if matched == 0:
                        if password_sent:
                            raise BootstrapFirmwareError("radio SCP authentication failed")
                        child.sendline(self._password.encode())
                        password_sent = True
                        continue
                    if matched == 1:
                        break
                    raise BootstrapFirmwareError("radio SCP upload timed out")
            finally:
                child.close(force=True)
            if child.exitstatus != 0 or child.signalstatus is not None:
                output = bytes(transcript).decode(errors="replace").replace("\r", "")
                raise BootstrapFirmwareError(
                    "radio SCP upload failed "
                    f"({child.exitstatus=}, {child.signalstatus=}): {output[-500:]}"
                )
        except OSError as error:
            raise BootstrapFirmwareError(f"cannot stage FRM for SCP: {error}") from error
        finally:
            if local_path is not None:
                local_path.unlink(missing_ok=True)


def enroll_bound_usb_ssh_host_key(
    *,
    serial: str,
    usb_sysfs_path: Path,
    known_hosts_file: Path,
    password: str,
    host: str = "192.168.2.1",
    timeout_s: float = 15,
    route_preflight: Callable[[], None] | None = None,
) -> dict[str, str]:
    """Pin one host key only after a USB-selected serial attestation."""

    target = _direct_usb_path(usb_sysfs_path)
    local = _one_local_target(target)
    if local.serial != serial or not serial.strip():
        raise BootstrapFirmwareError("USB path does not match the requested stable serial")
    if len(local.host_network_interfaces) != 1:
        raise BootstrapFirmwareError("SSH enrollment requires one exact USB network interface")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise BootstrapFirmwareError("SSH host must be a literal IP address") from error
    if address.version != 4 or not address.is_private:
        raise BootstrapFirmwareError("SSH host must be a private IPv4 address")
    interface = local.host_network_interfaces[0].name if host == "192.168.2.1" else None
    if route_preflight is not None and interface is None:
        raise BootstrapFirmwareError(
            "a custom USB route preflight requires the default gadget endpoint"
        )
    if interface is not None:
        if route_preflight is None:
            _require_usb_ssh_route(interface, host)
        else:
            route_preflight()
    destination = known_hosts_file.expanduser().resolve()
    if destination.exists():
        raise BootstrapFirmwareError("known-hosts destination already exists; refusing overwrite")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    temporary.chmod(0o600)
    try:
        import pexpect

        arguments = [
            "-o",
            "BatchMode=no",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={temporary}",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            f"root@{host}",
            _REMOTE_GADGET_SERIAL_COMMAND,
        ]
        if interface is not None:
            arguments[0:0] = ["-o", f"BindInterface={interface}"]
        child = pexpect.spawn(
            "ssh",
            arguments,
            encoding=None,
            timeout=timeout_s,
        )
        transcript = bytearray()
        password_sent = False
        try:
            while True:
                matched = child.expect([b"[Pp]assword:", pexpect.EOF, pexpect.TIMEOUT])
                transcript.extend(cast(bytes, child.before or b""))
                if matched == 0:
                    if password_sent:
                        raise BootstrapFirmwareError("USB-bound SSH authentication failed")
                    child.sendline(password.encode())
                    password_sent = True
                    continue
                if matched == 1:
                    break
                raise BootstrapFirmwareError("USB-bound SSH enrollment timed out")
        finally:
            child.close(force=True)
        output = bytes(transcript).decode(errors="replace").replace("\r", "")
        serial_lines = [
            line.removeprefix("serial=").strip()
            for line in output.splitlines()
            if line.startswith("serial=")
        ]
        if child.exitstatus != 0:
            raise BootstrapFirmwareError(
                f"USB-bound SSH serial attestation exited with status {child.exitstatus}"
            )
        if serial_lines != [serial]:
            observed = serial_lines[0] if len(serial_lines) == 1 else None
            raise BootstrapFirmwareError(
                f"USB-bound SSH endpoint attested serial {observed!r}, expected {serial!r}"
            )
        if not temporary.is_file() or temporary.stat().st_size == 0:
            raise BootstrapFirmwareError("SSH did not record a host key")
        temporary.replace(destination)
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        fingerprint = _run_output(
            ("ssh-keygen", "-lf", str(destination), "-E", "sha256"), timeout_s=10
        ).strip()
        return {
            "serial": serial,
            "usb_sysfs_path": str(target),
            "usb_interface": local.host_network_interfaces[0].name,
            "ssh_host": host,
            "known_hosts_file": str(destination),
            "fingerprint": fingerprint,
        }
    except ImportError as error:
        raise BootstrapFirmwareError("USB-bound SSH enrollment requires pexpect") from error
    finally:
        temporary.unlink(missing_ok=True)


def prepare_lan_ssh_host_key_enrollment(
    *,
    serial: str,
    host: str,
    known_hosts_file: Path,
    profile_id: str,
    iio_layout: str = PAIRED_RX_TX_CAPABLE_LAYOUT.layout_id,
) -> LanSshHostKeyEnrollmentPlan:
    """Attest one exact LAN IIOD endpoint without creating SSH trust."""

    normalized_host = _literal_private_lan_ipv4(host)
    if _SERIAL_PATTERN.fullmatch(serial) is None:
        raise BootstrapFirmwareError("LAN SSH enrollment requires one exact stable serial")
    profile = _LAN_ENROLLMENT_PROFILES.get(profile_id)
    if profile is None:
        raise BootstrapFirmwareError(f"unknown metadata firmware profile {profile_id!r}")
    if len(profile.metadata_abis) != 1:  # pragma: no cover - immutable profile invariant
        raise BootstrapFirmwareError("LAN SSH enrollment profile must select one metadata ABI")
    expected_metadata_abi = profile.metadata_abis[0]
    layout = _IIO_LAYOUTS.get(iio_layout)
    if layout is None:
        raise BootstrapFirmwareError(f"unknown LAN SSH enrollment IIO layout {iio_layout!r}")
    if layout.tandem_agc is not None and layout.tandem_agc is not profile.tandem_agc_required:
        raise BootstrapFirmwareError(
            f"metadata firmware profile {profile_id!r} is incompatible with IIO layout "
            f"{iio_layout!r}"
        )
    destination = known_hosts_file.expanduser().resolve()
    if destination.exists() or destination.is_symlink():
        raise BootstrapFirmwareError("known-hosts destination already exists; refusing overwrite")
    try:
        facts = _inspect_iio_context(normalized_host)
    except (OSError, RuntimeError, ValueError) as error:
        raise BootstrapFirmwareError(
            f"cannot attest LAN IIOD identity at {normalized_host}: {error}"
        ) from error
    observed_serial = str(facts.get("hw_serial") or "").strip()
    if observed_serial != serial:
        raise BootstrapFirmwareError(
            f"LAN IIOD endpoint {normalized_host} attested serial {observed_serial!r}, "
            f"expected {serial!r}"
        )
    observed_model = str(facts.get("hw_model") or "").strip()
    if "plutosdr" not in observed_model.lower():
        raise BootstrapFirmwareError("LAN IIOD endpoint is not an attested PlutoSDR model")
    expected_firmware = profile.firmware_version
    observed_firmware = str(facts.get("fw_version") or "").strip()
    if observed_firmware != expected_firmware:
        raise BootstrapFirmwareError(
            f"LAN IIOD firmware is {observed_firmware!r}, expected {expected_firmware!r}"
        )
    observed_phy = str(facts.get("ad9361-phy,model") or "").strip()
    if observed_phy not in SUPPORTED_AD936X_PHY_MODELS:
        raise BootstrapFirmwareError(
            f"LAN IIOD PHY is {observed_phy!r}, expected one of {SUPPORTED_AD936X_PHY_MODELS!r}"
        )
    try:
        require_metadata_abi_capability(facts, expected_metadata_abi)
    except ValueError as error:
        raise BootstrapFirmwareError(
            f"LAN IIOD metadata ABI does not provide expected ABI {expected_metadata_abi}"
        ) from error
    _require_iio_layout_shape(
        facts,
        layout,
        expected_tandem=profile.tandem_agc_required,
        transport="LAN SSH enrollment",
    )
    return LanSshHostKeyEnrollmentPlan(
        serial=serial,
        host=normalized_host,
        known_hosts_file=str(destination),
        profile_id=profile_id,
        expected_firmware=expected_firmware,
        expected_metadata_abi=expected_metadata_abi,
        expected_tandem_agc=profile.tandem_agc_required,
        iio_layout=layout.layout_id,
        observed_model=observed_model,
        confirmation_phrase=f"TRUST LAN SSH {serial} {normalized_host}",
    )


def execute_lan_ssh_host_key_enrollment(
    plan: LanSshHostKeyEnrollmentPlan,
    *,
    confirmation: str,
    timeout_s: float = 15,
) -> dict[str, str | int | bool]:
    """Create one LAN-TOFU trust file using only the Pluto default password."""

    if confirmation != plan.confirmation_phrase:
        raise BootstrapFirmwareError(f"confirmation must be exactly {plan.confirmation_phrase!r}")
    if timeout_s <= 0 or timeout_s > 60:
        raise BootstrapFirmwareError(
            "LAN SSH enrollment timeout must be greater than 0 and at most 60 seconds"
        )
    fresh = prepare_lan_ssh_host_key_enrollment(
        serial=plan.serial,
        host=plan.host,
        known_hosts_file=Path(plan.known_hosts_file),
        profile_id=plan.profile_id,
        iio_layout=plan.iio_layout,
    )
    if fresh != plan:
        raise BootstrapFirmwareError("LAN SSH enrollment identity plan changed before execution")
    destination = Path(fresh.known_hosts_file)
    _prepare_private_known_hosts_parent(destination)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    temporary.chmod(0o600)
    try:
        _run_lan_default_password_ssh(
            host=fresh.host,
            known_hosts_file=temporary,
            strict_host_key_checking="accept-new",
            command="/bin/true",
            timeout_s=timeout_s,
        )
        if not temporary.is_file() or temporary.is_symlink() or temporary.stat().st_size == 0:
            raise BootstrapFirmwareError("LAN SSH did not record a new host key")
        output = _run_lan_default_password_ssh(
            host=fresh.host,
            known_hosts_file=temporary,
            strict_host_key_checking="yes",
            command=_REMOTE_GADGET_SERIAL_COMMAND,
            timeout_s=timeout_s,
        )
        serial_lines = [
            line.removeprefix("serial=").strip()
            for line in output.splitlines()
            if line.startswith("serial=")
        ]
        if serial_lines != [fresh.serial]:
            observed = serial_lines[0] if len(serial_lines) == 1 else None
            raise BootstrapFirmwareError(
                f"pinned LAN SSH endpoint attested serial {observed!r}, expected {fresh.serial!r}"
            )
        fingerprint = _run_output(
            ("ssh-keygen", "-lf", str(temporary), "-E", "sha256"), timeout_s=10
        ).strip()
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        try:
            os.link(temporary, destination)
        except FileExistsError as error:
            raise BootstrapFirmwareError(
                "known-hosts destination already exists; refusing overwrite"
            ) from error
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return {
            "trust_model": fresh.trust_model,
            "serial": fresh.serial,
            "ssh_host": fresh.host,
            "known_hosts_file": str(destination),
            "profile_id": fresh.profile_id,
            "firmware_version": fresh.expected_firmware,
            "metadata_abi": fresh.expected_metadata_abi,
            "tandem_agc": fresh.expected_tandem_agc,
            "iio_layout": fresh.iio_layout,
            "fingerprint": fingerprint,
        }
    finally:
        temporary.unlink(missing_ok=True)


def _literal_private_lan_ipv4(host: str) -> str:
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError as error:
        raise BootstrapFirmwareError(
            "LAN SSH host must be one literal private IPv4 address"
        ) from error
    if host != str(address) or not any(address in network for network in _PRIVATE_LAN_NETWORKS):
        raise BootstrapFirmwareError("LAN SSH host must be one literal private IPv4 address")
    if address == ipaddress.IPv4Address("192.168.2.1"):
        raise BootstrapFirmwareError(
            "LAN SSH enrollment refuses the default USB-gadget endpoint; use USB enrollment"
        )
    return str(address)


def _prepare_private_known_hosts_parent(destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not destination.parent.is_dir() or destination.parent.stat().st_mode & 0o077:
        raise BootstrapFirmwareError("known-hosts parent must be a private directory")
    if destination.exists() or destination.is_symlink():
        raise BootstrapFirmwareError("known-hosts destination already exists; refusing overwrite")


def _run_lan_default_password_ssh(
    *,
    host: str,
    known_hosts_file: Path,
    strict_host_key_checking: Literal["accept-new", "yes"],
    command: str,
    timeout_s: float,
) -> str:
    try:
        import pexpect
    except ImportError as error:  # pragma: no cover - composition guard
        raise BootstrapFirmwareError("LAN SSH enrollment requires pexpect") from error
    arguments = [
        "-F",
        "/dev/null",
        "-o",
        "BatchMode=no",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "PreferredAuthentications=password",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PasswordAuthentication=yes",
        "-o",
        f"StrictHostKeyChecking={strict_host_key_checking}",
        "-o",
        f"UserKnownHostsFile={known_hosts_file}",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "UpdateHostKeys=no",
        f"root@{host}",
        command,
    ]
    child = pexpect.spawn("ssh", arguments, encoding=None, timeout=timeout_s)
    transcript = bytearray()
    password_sent = False
    try:
        while True:
            matched = child.expect([b"[Pp]assword:", pexpect.EOF, pexpect.TIMEOUT])
            transcript.extend(cast(bytes, child.before or b""))
            if matched == 0:
                if password_sent:
                    raise BootstrapFirmwareError("LAN SSH default-password authentication failed")
                child.sendline(_DEFAULT_PLUTO_SSH_PASSWORD.encode())
                password_sent = True
                continue
            if matched == 1:
                break
            raise BootstrapFirmwareError("LAN SSH enrollment timed out")
    finally:
        child.close(force=True)
    output = bytes(transcript).decode(errors="replace").replace("\r", "")
    if not password_sent:
        raise BootstrapFirmwareError(
            "LAN SSH endpoint did not request the authorized default password"
        )
    if child.exitstatus != 0 or child.signalstatus is not None:
        raise BootstrapFirmwareError(
            "LAN SSH fixed command failed "
            f"({child.exitstatus=}, {child.signalstatus=}): {output[-500:]}"
        )
    return output


def rotate_lan_ssh_host_key_after_attested_return(
    *,
    serial: str,
    host: str,
    expected_firmware: str,
    expected_metadata_abi: int,
    password: str,
    known_hosts_file: Path,
    timeout_s: float = 30,
) -> dict[str, str]:
    """Rotate an ephemeral LAN SSH key only after exact IIOD return attestation."""

    normalized_host = _literal_private_lan_ipv4(host)
    if _SERIAL_PATTERN.fullmatch(serial) is None:
        raise BootstrapFirmwareError("LAN SSH rotation requires one exact stable serial")
    if not password:
        raise BootstrapFirmwareError("LAN SSH rotation password cannot be empty")
    if timeout_s <= 0 or timeout_s > 60:
        raise BootstrapFirmwareError("LAN SSH rotation timeout must be at most 60 seconds")
    try:
        facts = _inspect_iio_context(normalized_host)
    except (OSError, RuntimeError, ValueError) as error:
        raise BootstrapFirmwareError(
            f"cannot re-attest LAN IIOD before SSH key rotation: {error}"
        ) from error
    if str(facts.get("hw_serial") or "").strip() != serial:
        raise BootstrapFirmwareError("LAN IIOD serial changed before SSH key rotation")
    if str(facts.get("fw_version") or "").strip() != expected_firmware:
        raise BootstrapFirmwareError("LAN firmware changed before SSH key rotation")
    try:
        require_metadata_abi_capability(facts, expected_metadata_abi)
    except ValueError as error:
        raise BootstrapFirmwareError("LAN metadata ABI changed before SSH key rotation") from error

    candidate = known_hosts_file.expanduser()
    if candidate.is_symlink():
        raise BootstrapFirmwareError("pre-reboot LAN known_hosts cannot be a symlink")
    destination = candidate.resolve()
    try:
        metadata = destination.stat()
        previous = destination.read_bytes()
    except OSError as error:
        raise BootstrapFirmwareError("cannot read the pre-reboot LAN known_hosts") from error
    if (
        not destination.is_file()
        or destination.is_symlink()
        or metadata.st_mode & 0o077
        or not previous
    ):
        raise BootstrapFirmwareError("pre-reboot LAN known_hosts is not one private regular file")
    previous_sha256 = hashlib.sha256(previous).hexdigest()
    previous_fingerprint = _run_output(
        ("ssh-keygen", "-lf", str(destination), "-E", "sha256"), timeout_s=10
    ).strip()
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.replacement.", dir=destination.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    temporary.chmod(0o600)
    try:
        try:
            import pexpect
        except ImportError as error:  # pragma: no cover - composition guard
            raise BootstrapFirmwareError("LAN SSH rotation requires pexpect") from error
        arguments = [
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=no",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "PasswordAuthentication=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={temporary}",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UpdateHostKeys=no",
            f"root@{normalized_host}",
            _REMOTE_GADGET_SERIAL_COMMAND,
        ]
        child = pexpect.spawn("ssh", arguments, encoding=None, timeout=timeout_s)
        transcript = bytearray()
        password_sent = False
        try:
            while True:
                matched = child.expect([b"[Pp]assword:", pexpect.EOF, pexpect.TIMEOUT])
                transcript.extend(cast(bytes, child.before or b""))
                if matched == 0:
                    if password_sent:
                        raise BootstrapFirmwareError("replacement LAN SSH authentication failed")
                    child.sendline(password.encode())
                    password_sent = True
                    continue
                if matched == 1:
                    break
                raise BootstrapFirmwareError("replacement LAN SSH enrollment timed out")
        finally:
            child.close(force=True)
        output = bytes(transcript).decode(errors="replace").replace("\r", "")
        if not password_sent or child.exitstatus != 0 or child.signalstatus is not None:
            raise BootstrapFirmwareError("replacement LAN SSH serial command failed")
        serial_lines = [
            line.removeprefix("serial=").strip()
            for line in output.splitlines()
            if line.startswith("serial=")
        ]
        if serial_lines != [serial]:
            observed = serial_lines[0] if len(serial_lines) == 1 else None
            raise BootstrapFirmwareError(
                f"replacement LAN SSH key attested serial {observed!r}, expected {serial!r}"
            )
        replacement = temporary.read_bytes()
        replacement_sha256 = hashlib.sha256(replacement).hexdigest()
        if not replacement or replacement_sha256 == previous_sha256:
            raise BootstrapFirmwareError("LAN SSH host key did not rotate after reboot")
        replacement_fingerprint = _run_output(
            ("ssh-keygen", "-lf", str(temporary), "-E", "sha256"), timeout_s=10
        ).strip()
        backup = destination.with_name(f"{destination.name}.pre-reboot-{previous_sha256[:12]}")
        try:
            os.link(destination, backup)
        except FileExistsError as error:
            raise BootstrapFirmwareError("pre-reboot LAN key backup already exists") from error
        os.replace(temporary, destination)
        with destination.open("rb") as stream:
            os.fsync(stream.fileno())
        directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return {
            "previous_known_hosts_sha256": previous_sha256,
            "replacement_known_hosts_sha256": replacement_sha256,
            "previous_fingerprint": previous_fingerprint,
            "replacement_fingerprint": replacement_fingerprint,
            "previous_known_hosts_backup": str(backup),
            "known_hosts_file": str(destination),
        }
    finally:
        temporary.unlink(missing_ok=True)


def _require_usb_ssh_route(interface: str, host: str) -> None:
    try:
        require_unambiguous_usb_ssh_route(interface, host)
    except UsbSshRouteAmbiguous as error:
        raise BootstrapFirmwareError(str(error)) from error


@dataclass(frozen=True, slots=True)
class BootstrapPlan:
    plan_id: str
    usb_sysfs_path: str
    usb_port: str
    usb_interface: str
    block_device: str
    partition: str
    before_firmware: str
    before_model: str
    before_phy: str
    image_path: str
    image_sha256: str
    fit_sha256: str
    fit_size: int
    frm_sha256: str
    expected_firmware: str
    confirmation_phrase: str
    mutation_profile_id: str = CANONICAL_POLICY.profile_id
    expected_metadata_abi: int = 1
    expected_tandem_agc: bool = False
    operation: Literal["flash", "force_flash"] = "force_flash"
    target_serial: str | None = None
    flash_safety: FlashDecision | None = None
    source_iio_layout: str = PAIRED_RX_TX_CAPABLE_LAYOUT.layout_id
    return_iio_layout: str = PAIRED_RX_TX_CAPABLE_LAYOUT.layout_id


@dataclass(frozen=True, slots=True)
class LanFlashPlan:
    """Exact-image persistent flash plan for one serial-attested LAN radio."""

    plan_id: str
    host: str
    target_serial: str
    before_firmware: str
    before_model: str
    before_phy: str
    image_path: str
    image_sha256: str
    fit_sha256: str
    fit_size: int
    frm_sha256: str
    expected_firmware: str
    mutation_profile_id: str
    expected_metadata_abi: int
    expected_tandem_agc: bool
    confirmation_phrase: str
    trust_model: str = "explicit_lan_tofu"
    flash_safety: FlashDecision | None = None
    source_iio_layout: str = PAIRED_RX_TX_CAPABLE_LAYOUT.layout_id
    return_iio_layout: str = PAIRED_RX_TX_CAPABLE_LAYOUT.layout_id
    same_version_source_fit: SameVersionSourceFit | None = None


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    receipt_id: str
    outcome: Literal["success", "failed", "unknown"]
    phases: tuple[str, ...]
    receipt_path: str
    returned_serial: str | None = None
    returned_firmware: str | None = None
    returned_phy: str | None = None
    error: str | None = None
    failure_phase: str | None = None
    failure_classification: str | None = None
    retryable: bool | None = None
    remediation: str | None = None


@dataclass(frozen=True, slots=True)
class StandaloneReconciliationResult:
    """Read-only result for one uncertain standalone persistent flash."""

    receipt_id: str
    outcome: Literal["reconciled_verified"]
    phases: tuple[str, ...]
    receipt_path: str
    returned_serial: str
    returned_firmware: str
    fit_sha256: str
    tx_safe: bool
    reconciled_at: str


def _plan_flash_safety(
    transport: BootstrapSshTransport | None, fit: bytes, serial: str | None,
) -> FlashDecision | None:
    if transport is None:
        return None  # explicitly non-executable image inspection
    observed = observe_flash(transport)
    if not serial or observed.serial != serial:
        raise FlashSafetyError("flash_identity_unknown", "flash and IIO serials differ")
    return validate_flash(observed, fit)


def prepare_bootstrap_plan(
    image: Path,
    usb_sysfs_path: Path,
) -> tuple[BootstrapPlan, bytes]:
    """Create a non-mutating plan for one blank-serial runtime Pluto."""

    return prepare_usb_flash_plan(image, usb_sysfs_path, force_blank_serial=True)


def prepare_usb_flash_plan(
    image: Path,
    usb_sysfs_path: Path,
    *,
    force_blank_serial: bool = False,
    mutation_profile_id: str = CANONICAL_POLICY.profile_id,
    flash_transport: BootstrapSshTransport | None = None,
) -> tuple[BootstrapPlan, bytes]:
    """Create an exact-profile path-bound USB flash plan without mutation."""

    target = _direct_usb_path(usb_sysfs_path)
    profile = STANDALONE_FLASH_PROFILES.get(mutation_profile_id)
    if profile is None:
        raise BootstrapFirmwareError(
            f"unknown standalone mutation profile {mutation_profile_id!r}; expected one of "
            f"{sorted(STANDALONE_FLASH_PROFILES)}"
        )
    if not profile.persistent_allowed:
        raise BootstrapFirmwareError(
            f"profile {mutation_profile_id!r} is RAM-only and cannot be written persistently"
        )
    if force_blank_serial and mutation_profile_id != CANONICAL_POLICY.profile_id:
        raise BootstrapFirmwareError("blank-serial recovery accepts only the canonical policy")
    if profile.same_version_source_fit is not None:
        raise BootstrapFirmwareError(
            "this topology transition requires a serial-attested LAN flash"
        )
    policy = (
        BOOTSTRAP_POLICY if mutation_profile_id == CANONICAL_POLICY.profile_id else profile.policy
    )
    try:
        image_data = image.read_bytes()
    except OSError as error:
        raise BootstrapFirmwareError(f"cannot read firmware image: {error}") from error
    image_sha256 = hashlib.sha256(image_data).hexdigest()
    if image_sha256 != policy.asset_sha256:
        raise BootstrapFirmwareError(
            f"profile {mutation_profile_id!r} accepts only its exact qualified DFU: "
            f"expected SHA-256 {policy.asset_sha256}, got {image_sha256}"
        )
    try:
        frm = generate_frm(image_data)
        fit = validate_frm(frm)
    except FirmwareImageError as error:
        raise BootstrapFirmwareError(f"invalid canonical DFU: {error}") from error

    local = _one_local_target(target)
    if force_blank_serial and local.serial is not None:
        raise BootstrapFirmwareError(
            "force-flash is only for a blank-serial target; use firmware flash"
        )
    if not force_blank_serial and local.serial is None:
        raise BootstrapFirmwareError(
            "target has no stable serial; use firmware force-flash with exact physical path"
        )
    if len(local.host_network_interfaces) != 1:
        raise BootstrapFirmwareError(
            "bootstrap target must expose exactly one USB network interface"
        )
    if len(local.storage_devices) != 1:
        raise BootstrapFirmwareError(
            "bootstrap target must expose exactly one mass-storage partition"
        )
    interface = local.host_network_interfaces[0].name
    facts = inspect_bound_iiod(interface)
    live_serial = str(facts.get("hw_serial") or "").strip() or None
    if force_blank_serial and live_serial is not None:
        raise BootstrapFirmwareError(
            "force-flash is only for a target whose USB and IIOD serials are both blank"
        )
    if not force_blank_serial and live_serial != local.serial:
        raise BootstrapFirmwareError("USB and IIOD serials do not match the selected target")
    model = str(facts.get("hw_model") or "").strip()
    if "plutosdr rev.c" not in model.lower():
        raise BootstrapFirmwareError(
            f"bootstrap requires a live PlutoSDR Rev.C model, got {model!r}"
        )
    before_firmware = str(facts.get("fw_version") or "").strip()
    before_phy = str(facts.get("ad9361-phy,model") or "").strip()
    if not before_firmware or before_phy not in {"ad9361", "ad9363a", "ad9364"}:
        raise BootstrapFirmwareError("target did not expose complete firmware/PHY facts")
    _require_allowed_before_firmware(before_firmware, profile)
    if not force_blank_serial and profile.source_iio_layout is not PAIRED_RX_TX_CAPABLE_LAYOUT:
        _require_iio_layout(
            facts,
            profile,
            profile.source_iio_layout,
            transport="source USB",
        )

    partition = Path(local.storage_devices[0])
    block_device = _attest_partition(target, partition)
    port = target.name
    operation: Literal["flash", "force_flash"] = "force_flash" if force_blank_serial else "flash"
    confirmation = f"BOOTSTRAP {port}" if force_blank_serial else f"FLASH {local.serial}"
    return (
        BootstrapPlan(
            plan_id=str(uuid.uuid4()),
            usb_sysfs_path=str(target),
            usb_port=port,
            usb_interface=interface,
            block_device=str(block_device),
            partition=str(partition),
            before_firmware=before_firmware,
            before_model=model,
            before_phy=before_phy,
            image_path=str(image.resolve()),
            image_sha256=image_sha256,
            fit_sha256=hashlib.sha256(fit).hexdigest(),
            fit_size=len(fit),
            flash_safety=_plan_flash_safety(flash_transport, fit, local.serial),
            frm_sha256=hashlib.sha256(frm).hexdigest(),
            expected_firmware=policy.device_firmware,
            mutation_profile_id=mutation_profile_id,
            expected_metadata_abi=profile.metadata_abi,
            expected_tandem_agc=profile.tandem_agc,
            confirmation_phrase=confirmation,
            operation=operation,
            target_serial=local.serial,
            source_iio_layout=profile.source_iio_layout.layout_id,
            return_iio_layout=profile.return_iio_layout.layout_id,
        ),
        frm,
    )


def prepare_lan_flash_plan(
    image: Path,
    *,
    serial: str,
    host: str,
    mutation_profile_id: str,
    flash_transport: BootstrapSshTransport | None = None,
) -> tuple[LanFlashPlan, bytes]:
    """Create a read-only exact-image plan for one network-only Pluto+."""

    normalized_host = _literal_private_lan_ipv4(host)
    if _SERIAL_PATTERN.fullmatch(serial) is None:
        raise BootstrapFirmwareError("LAN flash requires one exact stable serial")
    profile = STANDALONE_FLASH_PROFILES.get(mutation_profile_id)
    if profile is None:
        raise BootstrapFirmwareError(
            f"unknown standalone mutation profile {mutation_profile_id!r}; expected one of "
            f"{sorted(STANDALONE_FLASH_PROFILES)}"
        )
    if not profile.persistent_allowed or not bool(profile.policy.hardware_qualified):
        raise BootstrapFirmwareError(
            f"profile {mutation_profile_id!r} is not qualified for persistent LAN flashing"
        )
    try:
        image_data = image.read_bytes()
    except OSError as error:
        raise BootstrapFirmwareError(f"cannot read firmware image: {error}") from error
    image_sha256 = hashlib.sha256(image_data).hexdigest()
    if image_sha256 != profile.policy.asset_sha256:
        raise BootstrapFirmwareError(
            f"profile {mutation_profile_id!r} accepts only its exact qualified DFU: "
            f"expected SHA-256 {profile.policy.asset_sha256}, got {image_sha256}"
        )
    try:
        frm = generate_frm(image_data)
        fit = validate_frm(frm)
    except FirmwareImageError as error:
        raise BootstrapFirmwareError(f"invalid qualified DFU: {error}") from error
    fit_sha256 = hashlib.sha256(fit).hexdigest()
    if fit_sha256 != profile.policy.fit_body_sha256 or len(fit) != profile.policy.fit_body_size:
        raise BootstrapFirmwareError("qualified DFU FIT identity does not match its profile")

    try:
        facts = _inspect_iio_context(normalized_host)
    except (OSError, RuntimeError, ValueError) as error:
        raise BootstrapFirmwareError(
            f"cannot attest LAN IIOD identity at {normalized_host}: {error}"
        ) from error
    observed_serial = str(facts.get("hw_serial") or "").strip()
    if observed_serial != serial:
        raise BootstrapFirmwareError(
            f"LAN IIOD endpoint {normalized_host} attested serial {observed_serial!r}, "
            f"expected {serial!r}"
        )
    observed_model = str(facts.get("hw_model") or "").strip()
    if "plutosdr rev.c" not in observed_model.lower():
        raise BootstrapFirmwareError(
            f"persistent LAN flash requires a live PlutoSDR Rev.C, got {observed_model!r}"
        )
    before_firmware = str(facts.get("fw_version") or "").strip()
    before_phy = str(facts.get("ad9361-phy,model") or "").strip()
    if not before_firmware or before_phy not in SUPPORTED_AD936X_PHY_MODELS:
        raise BootstrapFirmwareError("LAN target did not expose complete firmware/PHY facts")
    source_fit = profile.same_version_source_fit
    if before_firmware == profile.policy.device_firmware and source_fit is None:
        raise BootstrapFirmwareError(
            f"LAN target already reports exact firmware {before_firmware!r}; refusing a rewrite"
        )
    _require_allowed_before_firmware(before_firmware, profile)
    try:
        observed_metadata_abi = int(str(facts.get("iio,buffer-metadata") or ""))
    except ValueError as error:
        raise BootstrapFirmwareError("LAN target metadata ABI is missing or malformed") from error
    if observed_metadata_abi < 1:
        raise BootstrapFirmwareError("LAN target metadata ABI must be positive")
    _require_iio_layout(
        facts,
        profile,
        profile.source_iio_layout,
        transport="source LAN",
    )

    decision = _plan_flash_safety(flash_transport, fit, serial)
    if source_fit is not None and flash_transport is not None:
        source_readback = flash_transport.run(
            f"sh -s -- {serial} {source_fit.size_bytes}",
            stdin=_REMOTE_RECONCILE_SCRIPT,
            timeout_s=120,
        )
        observed = _parse_reconciliation_report(source_readback)
        if (observed["serial"], observed["firmware"], observed["fit_sha256"]) != (
            serial, before_firmware, source_fit.sha256
        ):
            raise BootstrapFirmwareError(
                "installed source FIT or identity differs from topology profile"
            )
    return (
        LanFlashPlan(
            plan_id=str(uuid.uuid4()),
            host=normalized_host,
            target_serial=serial,
            before_firmware=before_firmware,
            before_model=observed_model,
            before_phy=before_phy,
            image_path=str(image.resolve()),
            image_sha256=image_sha256,
            fit_sha256=fit_sha256,
            fit_size=len(fit),
            flash_safety=decision,
            same_version_source_fit=source_fit,
            frm_sha256=hashlib.sha256(frm).hexdigest(),
            expected_firmware=profile.policy.device_firmware,
            mutation_profile_id=mutation_profile_id,
            expected_metadata_abi=profile.metadata_abi,
            expected_tandem_agc=profile.tandem_agc,
            confirmation_phrase=f"FLASH LAN {serial} {normalized_host}",
            source_iio_layout=profile.source_iio_layout.layout_id,
            return_iio_layout=profile.return_iio_layout.layout_id,
        ),
        frm,
    )


def execute_bootstrap_plan(
    plan: BootstrapPlan,
    frm: bytes,
    *,
    confirmation: str,
    receipt_directory: Path,
    return_timeout_s: float = 180,
) -> BootstrapResult:
    """Refuse legacy eject-triggered persistence before staging an actionable file."""

    _validate_plan_payload(plan, frm, confirmation)
    try:
        reject_uncontrolled_persistence()
    except FlashSafetyError as error:
        raise BootstrapFirmwareError(str(error)) from error
    raise AssertionError("unreachable")



def execute_usb_flash_plan(
    plan: BootstrapPlan,
    frm: bytes,
    *,
    confirmation: str,
    receipt_directory: Path,
    return_timeout_s: float = 180,
) -> BootstrapResult:
    """Execute either a normal or force path-bound canonical USB flash plan."""

    return execute_bootstrap_plan(
        plan,
        frm,
        confirmation=confirmation,
        receipt_directory=receipt_directory,
        return_timeout_s=return_timeout_s,
    )


def execute_usb_flash_plan_ssh(
    plan: BootstrapPlan,
    frm: bytes,
    *,
    confirmation: str,
    receipt_directory: Path,
    transport: BootstrapSshTransport,
    return_timeout_s: float = 180,
) -> BootstrapResult:
    """Flash canonical FRM through fixed, interface-bound authenticated SSH operations."""

    _validate_plan_payload(plan, frm, confirmation)
    fresh_plan, fresh_frm = prepare_usb_flash_plan(
        Path(plan.image_path),
        Path(plan.usb_sysfs_path),
        force_blank_serial=plan.operation == "force_flash",
        mutation_profile_id=plan.mutation_profile_id,
    )
    _require_same_plan(plan, fresh_plan, fresh_frm, frm)
    receipt_id = str(uuid.uuid4())
    receipt_path = receipt_directory / f"{receipt_id}.json"
    phases: list[str] = ["preflight_revalidated"]
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "receipt_id": receipt_id,
        "transport": "bound_ssh_frm",
        "outcome": "started",
        "plan": asdict(plan),
        "phases": phases,
        "error": None,
    }
    _write_receipt(receipt_path, receipt)
    updater_dispatched = False
    flash_session: FlashSession | None = None
    try:
        before = transport.run(_REMOTE_ATTEST_COMMAND, timeout_s=15)
        remote = _remote_attestation(before)
        expected_serial = plan.target_serial or ""
        if remote["serial"] != expected_serial:
            raise BootstrapFirmwareError("remote serial changed before SSH firmware staging")
        if "plutosdr rev.c" not in remote["model"].lower():
            raise BootstrapFirmwareError("remote board is not an attested PlutoSDR Rev.C")
        if remote["firmware"] != plan.before_firmware:
            raise BootstrapFirmwareError("remote firmware changed before SSH firmware staging")
        if remote["updater"] != "/sbin/update_frm.sh":
            raise BootstrapFirmwareError("fixed radio updater is unavailable")
        phases.append("remote_preflight_attested")
        _update_receipt(receipt_path, receipt, phases)

        decision = validate_flash(observe_flash(transport), validate_frm(frm))
        require_same_flash(plan.flash_safety, decision)
        if decision.observation.serial != (plan.target_serial or ""):
            raise FlashSafetyError("flash_identity_unknown", "flash and IIO serials differ")
        flash_session = FlashSession(
            transport, decision, validate_frm(frm), receipt_directory / f"{receipt_id}-recovery"
        )
        flash_session.prepare()
        receipt["flash_safety"] = asdict(decision)
        receipt["recovery_evidence"] = str(flash_session.directory)
        phases.append("physical_flash_guard_passed")
        _update_receipt(receipt_path, receipt, phases)

        transport.run(_REMOTE_STAGE_COMMAND, timeout_s=15)
        transport.upload_frm(frm, timeout_s=120)
        phases.append("pluto_frm_staged")
        _update_receipt(receipt_path, receipt, phases)
        remote_hash = _one_sha256(transport.run(_REMOTE_STAGE_HASH_COMMAND, timeout_s=30))
        if remote_hash != plan.frm_sha256:
            raise BootstrapFirmwareError("remote staged FRM hash does not match the plan")
        phases.append("staged_hash_verified")
        _update_receipt(receipt_path, receipt, phases)

        updater_dispatched = True
        update_output = flash_session.invoke(
            "/tmp/pluto-plus-utils/pluto.frm", plan.frm_sha256
        )
        if "Failed" in update_output or not re.search(r"(?m)^Done\s*$", update_output):
            raise BootstrapFirmwareError("radio updater did not report an unambiguous Done")
        phases.append("updater_reported_done")
        _update_receipt(receipt_path, receipt, phases)
        flashed_hash = _one_sha256(
            transport.run(
                f"head -c {plan.fit_size} /dev/mtdblock3 | sha256sum",
                timeout_s=120,
            )
        )
        if flashed_hash != plan.fit_sha256:
            raise BootstrapFirmwareError("flashed mtd3 FIT hash does not match the plan")
        flash_session.verify()
        phases.append("protected_regions_verified")
        phases.append("mtd3_fit_verified")
        _update_receipt(receipt_path, receipt, phases)
        transport.run(_REMOTE_CLEANUP_COMMAND, timeout_s=30)
        phases.append("remote_stage_removed")
        _update_receipt(receipt_path, receipt, phases)
        transport.run(_REMOTE_REBOOT_COMMAND, timeout_s=15)
        phases.append("reboot_dispatched")
        _update_receipt(receipt_path, receipt, phases)

        _wait_for_path(Path(plan.usb_sysfs_path), present=False, timeout_s=return_timeout_s)
        phases.append("disappeared")
        _update_receipt(receipt_path, receipt, phases)
        _wait_for_path(Path(plan.usb_sysfs_path), present=True, timeout_s=return_timeout_s)
        phases.append("reappeared")
        _update_receipt(receipt_path, receipt, phases)
        returned_serial, returned_firmware, returned_phy = _attest_return_when_ready(
            plan, timeout_s=return_timeout_s
        )
        phases.append("return_attested")
        if plan.target_serial is not None:
            phases.append("tx_safe_attested")
        result = BootstrapResult(
            receipt_id=receipt_id,
            outcome="success",
            phases=tuple(phases),
            receipt_path=str(receipt_path),
            returned_serial=returned_serial,
            returned_firmware=returned_firmware,
            returned_phy=returned_phy,
        )
    except Exception as error:
        if flash_session is not None:
            updater_dispatched = flash_session.dispatched
            try:
                flash_session.close()
            except Exception as close_error:
                receipt["safety_lock_cleanup_error"] = str(close_error)
        outcome: Literal["failed", "unknown"] = "unknown" if updater_dispatched else "failed"
        result = BootstrapResult(
            receipt_id=receipt_id,
            outcome=outcome,
            phases=tuple(phases),
            receipt_path=str(receipt_path),
            error=f"{type(error).__name__}: {error}",
            failure_classification=(error.code if isinstance(error, FlashSafetyError) else None),
            retryable=not updater_dispatched,
        )
    receipt.update(asdict(result))
    _write_receipt(receipt_path, receipt)
    return result


def execute_lan_flash_plan(
    plan: LanFlashPlan,
    frm: bytes,
    *,
    confirmation: str,
    receipt_directory: Path,
    transport: BootstrapSshTransport,
    host_key_rotator: Callable[[], dict[str, str]],
    return_timeout_s: float = 180,
) -> BootstrapResult:
    """Flash one serial-attested LAN Pluto through its fixed on-radio updater."""

    if return_timeout_s < 30 or return_timeout_s > 1800:
        raise BootstrapFirmwareError("LAN return timeout must be between 30 and 1800 seconds")
    _validate_plan_payload(plan, frm, confirmation)
    fresh_plan, fresh_frm = prepare_lan_flash_plan(
        Path(plan.image_path),
        serial=plan.target_serial,
        host=plan.host,
        mutation_profile_id=plan.mutation_profile_id,
    )
    _require_same_lan_plan(plan, fresh_plan, fresh_frm, frm)
    if plan.same_version_source_fit is not None and plan.flash_safety is None:
        raise BootstrapFirmwareError("same-version flash requires an SSH-attested source FIT plan")
    profile = STANDALONE_FLASH_PROFILES.get(plan.mutation_profile_id)
    if profile is None:  # pragma: no cover - revalidated immutable plan
        raise BootstrapFirmwareError("LAN flash plan names an unknown profile")

    receipt_id = str(uuid.uuid4())
    receipt_path = receipt_directory / f"{receipt_id}.json"
    phases: list[str] = ["preflight_revalidated"]
    receipt: dict[str, Any] = {
        "schema_version": 2,
        "receipt_id": receipt_id,
        "transport": "lan_ssh_frm",
        "outcome": "started",
        "plan": asdict(plan),
        "phases": phases,
        "error": None,
    }
    _write_receipt(receipt_path, receipt)
    updater_dispatched = False
    flash_session: FlashSession | None = None
    stage_created = False
    try:
        before = transport.run(_REMOTE_ATTEST_COMMAND, timeout_s=15)
        remote = _remote_attestation(before)
        if remote["serial"] != plan.target_serial:
            raise BootstrapFirmwareError("remote serial changed before LAN firmware staging")
        if "plutosdr rev.c" not in remote["model"].lower():
            raise BootstrapFirmwareError("remote board is not an attested PlutoSDR Rev.C")
        if remote["firmware"] != plan.before_firmware:
            raise BootstrapFirmwareError("remote firmware changed before LAN firmware staging")
        if remote["updater"] != "/sbin/update_frm.sh":
            raise BootstrapFirmwareError("fixed radio updater is unavailable")
        phases.append("remote_preflight_attested")
        _update_receipt(receipt_path, receipt, phases)
        if profile.source_iio_layout.dds_present:
            mute_returned_radio_lan(plan.host, plan.target_serial)
            phases.append("source_tx_quiesced")
        else:
            _require_rx_only_iio_safe(f"ip:{plan.host}", plan.target_serial)
            phases.append("source_rx_only_attested")
        _update_receipt(receipt_path, receipt, phases)
        source_fit = profile.same_version_source_fit
        read_size = source_fit.size_bytes if source_fit is not None else plan.fit_size
        safe_output = transport.run(
            f"sh -s -- {plan.target_serial} {read_size}",
            stdin=_REMOTE_RECONCILE_SCRIPT,
            timeout_s=120,
        )
        safe_fields = _parse_reconciliation_report(safe_output)
        receipt["read_only_source_attestation"] = dict(safe_fields)
        _update_receipt(receipt_path, receipt, phases)
        if safe_fields["serial"] != plan.target_serial:
            raise BootstrapFirmwareError("remote TX-safe preflight serial changed")
        if safe_fields["firmware"] != plan.before_firmware:
            raise BootstrapFirmwareError("remote TX-safe preflight firmware changed")
        if source_fit is not None and safe_fields["fit_sha256"] != source_fit.sha256:
            raise BootstrapFirmwareError("installed source FIT changed before staging")
        _require_remote_tx_safe(safe_fields, profile.source_iio_layout)
        phases.append("remote_tx_safe_read_only_attested")
        _update_receipt(receipt_path, receipt, phases)

        decision = validate_flash(observe_flash(transport), validate_frm(frm))
        require_same_flash(plan.flash_safety, decision)
        if decision.observation.serial != (plan.target_serial or ""):
            raise FlashSafetyError("flash_identity_unknown", "flash and IIO serials differ")
        flash_session = FlashSession(
            transport, decision, validate_frm(frm), receipt_directory / f"{receipt_id}-recovery"
        )
        flash_session.prepare()
        receipt["flash_safety"] = asdict(decision)
        receipt["recovery_evidence"] = str(flash_session.directory)
        if source_fit is not None:
            rollback = flash_session.directory / "rollback.fit"
            with rollback.open("rb") as saved_fit:
                if (
                    rollback.stat().st_size != source_fit.size_bytes
                    or hashlib.file_digest(saved_fit, "sha256").hexdigest() != source_fit.sha256
                ):
                    raise BootstrapFirmwareError(
                        "locked rollback FIT differs from the topology profile"
                    )
            phases.append("same_version_source_fit_verified")
        phases.append("physical_flash_guard_passed")
        _update_receipt(receipt_path, receipt, phases)

        transport.run(_REMOTE_STAGE_COMMAND, timeout_s=15)
        stage_created = True
        transport.upload_frm(frm, timeout_s=120)
        phases.append("pluto_frm_staged")
        _update_receipt(receipt_path, receipt, phases)
        remote_hash = _one_sha256(transport.run(_REMOTE_STAGE_HASH_COMMAND, timeout_s=30))
        if remote_hash != plan.frm_sha256:
            raise BootstrapFirmwareError("remote staged FRM hash does not match the LAN plan")
        phases.append("staged_hash_verified")
        _update_receipt(receipt_path, receipt, phases)

        updater_dispatched = True
        update_output = flash_session.invoke(
            "/tmp/pluto-plus-utils/pluto.frm", plan.frm_sha256
        )
        if "Failed" in update_output or not re.search(r"(?m)^Done\s*$", update_output):
            raise BootstrapFirmwareError("radio updater did not report an unambiguous Done")
        phases.append("updater_reported_done")
        _update_receipt(receipt_path, receipt, phases)
        flashed_hash = _one_sha256(
            transport.run(
                f"head -c {plan.fit_size} /dev/mtdblock3 | sha256sum",
                timeout_s=120,
            )
        )
        if flashed_hash != plan.fit_sha256:
            raise BootstrapFirmwareError("flashed mtd3 FIT hash does not match the LAN plan")
        flash_session.verify()
        phases.append("protected_regions_verified")
        phases.append("mtd3_fit_verified")
        _update_receipt(receipt_path, receipt, phases)
        transport.run(_REMOTE_CLEANUP_COMMAND, timeout_s=30)
        stage_created = False
        phases.append("remote_stage_removed")
        _update_receipt(receipt_path, receipt, phases)
        transport.run(_REMOTE_REBOOT_COMMAND, timeout_s=15)
        phases.append("reboot_dispatched")
        _update_receipt(receipt_path, receipt, phases)

        _wait_for_lan_iio_state(
            plan.host,
            available=False,
            timeout_s=return_timeout_s,
        )
        phases.append("lan_iio_disappeared")
        _update_receipt(receipt_path, receipt, phases)
        _wait_for_lan_iio_state(
            plan.host,
            available=True,
            timeout_s=return_timeout_s,
        )
        phases.append("lan_iio_reappeared")
        _update_receipt(receipt_path, receipt, phases)
        returned_serial, returned_firmware, returned_phy = _attest_lan_return_when_ready(
            plan,
            timeout_s=return_timeout_s,
        )
        phases.extend(("return_attested", "tx_safe_attested"))
        host_key_rotation = host_key_rotator()
        receipt["host_key_rotation"] = host_key_rotation
        phases.append("lan_ssh_host_key_rotated")
        _update_receipt(receipt_path, receipt, phases)
        returned_output = transport.run(
            f"sh -s -- {plan.target_serial} {plan.fit_size}",
            stdin=_REMOTE_RECONCILE_SCRIPT,
            timeout_s=120,
        )
        returned_fields = _parse_reconciliation_report(returned_output)
        if returned_fields["serial"] != plan.target_serial:
            raise BootstrapFirmwareError("remote return TX-safe serial changed")
        if returned_fields["firmware"] != plan.expected_firmware:
            raise BootstrapFirmwareError("remote return TX-safe firmware changed")
        if not hmac.compare_digest(returned_fields["fit_sha256"], plan.fit_sha256):
            raise BootstrapFirmwareError("remote return QSPI FIT differs from the plan")
        _require_remote_tx_safe(returned_fields, profile.return_iio_layout)
        receipt["read_only_return_attestation"] = dict(returned_fields)
        phases.append("remote_return_tx_safe_read_only_attested")
        _update_receipt(receipt_path, receipt, phases)
        result = BootstrapResult(
            receipt_id=receipt_id,
            outcome="success",
            phases=tuple(phases),
            receipt_path=str(receipt_path),
            returned_serial=returned_serial,
            returned_firmware=returned_firmware,
            returned_phy=returned_phy,
        )
    except Exception as error:
        if flash_session is not None:
            updater_dispatched = flash_session.dispatched
            try:
                flash_session.close()
            except Exception as close_error:
                receipt["safety_lock_cleanup_error"] = str(close_error)
        if stage_created and not updater_dispatched:
            try:
                transport.run(_REMOTE_CLEANUP_COMMAND, timeout_s=30)
                phases.append("cleanup_remote_stage_removed")
            except Exception:
                phases.append("cleanup_remote_stage_failed")
        classification = (
            "post_updater_uncertain" if updater_dispatched else "qspi_write_not_started"
        )
        result = BootstrapResult(
            receipt_id=receipt_id,
            outcome="unknown" if updater_dispatched else "failed",
            phases=tuple(phases),
            receipt_path=str(receipt_path),
            error=f"{type(error).__name__}: {error}",
            failure_phase=_lan_flash_failure_phase(phases),
            failure_classification=(
                error.code if isinstance(error, FlashSafetyError) else classification
            ),
            retryable=not updater_dispatched,
            remediation=(
                "Do not retry; read-only re-attest the endpoint and receipt first."
                if updater_dispatched
                else "No updater command was dispatched; correct the error and create a new plan."
            ),
        )
    receipt.update(asdict(result))
    _write_receipt(receipt_path, receipt)
    return result


def reconcile_usb_flash_receipt(
    receipt_id: str,
    *,
    receipt_directory: Path,
    usb_sysfs_path: Path,
    mutation_profile_id: str,
    transport: BootstrapSshTransport,
) -> StandaloneReconciliationResult:
    """Read-only re-attest one uncertain or successful standalone flash receipt.

    The source receipt, immutable profile, current USB/IIO identity, remote
    firmware, TX-safe state, and exact recorded FIT bytes must all agree.  This
    function never stages an image, writes QSPI, changes RF state, or reboots.
    """

    try:
        canonical_receipt_id = str(uuid.UUID(receipt_id))
    except ValueError as error:
        raise BootstrapFirmwareError("invalid standalone receipt ID") from error
    if receipt_id != canonical_receipt_id:
        raise BootstrapFirmwareError("invalid standalone receipt ID")
    receipt_path = receipt_directory / f"{receipt_id}.json"
    receipt = _read_receipt(receipt_path)
    if receipt.get("schema_version") != 1 or receipt.get("receipt_id") != receipt_id:
        raise BootstrapFirmwareError("standalone receipt identity or schema is invalid")
    if receipt.get("failure_classification") in {
        "protected_region_changed", "protected_verification_unavailable", "flash_fit_changed",
    }:
        raise BootstrapFirmwareError(
            "integrity failure requires recovery; logical FIT reconciliation is insufficient"
        )
    current_outcome = receipt.get("outcome")
    original_outcome = (
        receipt.get("original_outcome")
        if current_outcome == "reconciled_verified"
        else current_outcome
    )
    if current_outcome not in {"unknown", "success", "reconciled_verified"} or (
        original_outcome not in {"unknown", "success"}
    ):
        raise BootstrapFirmwareError(
            "only an unknown, successful, or previously reconciled standalone flash "
            "may be re-attested"
        )
    receipt_transport = receipt.get("transport")
    receipt_phases = receipt.get("phases")
    mass_storage_post_eject = (
        original_outcome == "unknown"
        and (receipt_transport is None or receipt_transport == "mass_storage")
        and isinstance(receipt_phases, list)
        and "eject_requested" in receipt_phases
        and receipt.get("failure_classification") == "post_eject_uncertain"
        and receipt.get("retryable") is False
    )
    mass_storage_success = (
        original_outcome == "success"
        and (receipt_transport is None or receipt_transport == "mass_storage")
        and isinstance(receipt_phases, list)
        and {
            "eject_requested",
            "media_ejected",
            "reappeared",
            "return_attested",
            "tx_safe_attested",
        }.issubset(receipt_phases)
        and receipt.get("error") is None
    )
    if (
        receipt_transport != "bound_ssh_frm"
        and not mass_storage_post_eject
        and not mass_storage_success
    ):
        raise BootstrapFirmwareError(
            "standalone reconciliation requires bound SSH evidence or a "
            "successful/non-retryable post-eject mass-storage receipt"
        )
    raw_plan = receipt.get("plan")
    if not isinstance(raw_plan, dict):
        raise BootstrapFirmwareError("standalone receipt has no valid plan")
    try:
        plan = BootstrapPlan(**raw_plan)
    except (TypeError, ValueError) as error:
        raise BootstrapFirmwareError("standalone receipt plan is invalid") from error
    if plan.operation != "flash" or not plan.target_serial:
        raise BootstrapFirmwareError("receipt is not serial-bound standalone flash evidence")
    if not _SERIAL_PATTERN.fullmatch(plan.target_serial):
        raise BootstrapFirmwareError("receipt contains an invalid radio serial")
    if plan.usb_sysfs_path != str(usb_sysfs_path):
        raise BootstrapFirmwareError("requested USB path does not match the receipt")
    if plan.mutation_profile_id != mutation_profile_id:
        raise BootstrapFirmwareError("requested profile does not match the receipt")
    profile = STANDALONE_FLASH_PROFILES.get(mutation_profile_id)
    if profile is None or not profile.persistent_allowed:
        raise BootstrapFirmwareError("receipt does not select a persistent qualified profile")
    _require_plan_layouts(plan, profile)
    policy = profile.policy
    expected = (
        (plan.image_sha256, policy.asset_sha256, "DFU SHA-256"),
        (plan.fit_sha256, policy.fit_body_sha256, "FIT SHA-256"),
        (plan.fit_size, policy.fit_body_size, "FIT size"),
        (plan.expected_firmware, policy.device_firmware, "firmware identity"),
    )
    for recorded, qualified, label in expected:
        if recorded != qualified:
            raise BootstrapFirmwareError(f"receipt {label} is outside the selected profile")

    returned = _one_local_target(_direct_usb_path(usb_sysfs_path))
    if returned.serial != plan.target_serial or len(returned.host_network_interfaces) != 1:
        raise BootstrapFirmwareError("current USB identity does not match the receipt")
    facts = inspect_bound_iiod(returned.host_network_interfaces[0].name)
    if str(facts.get("hw_serial") or "").strip() != plan.target_serial:
        raise BootstrapFirmwareError("current IIOD serial does not match the receipt")
    if str(facts.get("fw_version") or "").strip() != plan.expected_firmware:
        raise BootstrapFirmwareError("current IIOD firmware does not match the receipt")
    try:
        require_metadata_abi_capability(facts, plan.expected_metadata_abi)
    except ValueError as error:
        raise BootstrapFirmwareError("current metadata ABI does not match the receipt") from error
    raw_names = facts.get("device_names", ())
    device_names = (
        {str(value) for value in raw_names}
        if isinstance(raw_names, (tuple, list, set, frozenset))
        else set()
    )
    if ("tandem-agc" in device_names) is not plan.expected_tandem_agc:
        raise BootstrapFirmwareError("current tandem capability does not match the receipt")
    if profile.return_iio_layout is not PAIRED_RX_TX_CAPABLE_LAYOUT:
        _require_iio_layout(
            facts,
            profile,
            profile.return_iio_layout,
            transport="reconciled USB",
        )
    _require_profile_iio_capabilities(facts, profile, transport="reconciled USB")

    output = transport.run(
        f"sh -s -- {plan.target_serial} {plan.fit_size}",
        stdin=_REMOTE_RECONCILE_SCRIPT,
        timeout_s=120,
    )
    fields = _parse_reconciliation_report(output)
    if fields.get("serial") != plan.target_serial:
        raise BootstrapFirmwareError("remote serial does not match the receipt")
    if fields.get("firmware") != plan.expected_firmware:
        raise BootstrapFirmwareError("remote firmware does not match the receipt")
    remote_fit = fields.get("fit_sha256", "")
    if not hmac.compare_digest(remote_fit, plan.fit_sha256):
        raise BootstrapFirmwareError("remote mtd3 FIT does not match the receipt")
    _require_remote_tx_safe(fields, profile.return_iio_layout)

    phases = (
        "receipt_validated",
        "qualified_profile_validated",
        "usb_iiod_identity_attested",
        "remote_identity_attested",
        "tx_safe_read_only_attested",
        "mtd3_fit_verified",
    )
    result = StandaloneReconciliationResult(
        receipt_id=receipt_id,
        outcome="reconciled_verified",
        phases=phases,
        receipt_path=str(receipt_path),
        returned_serial=plan.target_serial,
        returned_firmware=plan.expected_firmware,
        fit_sha256=remote_fit,
        tx_safe=True,
        reconciled_at=datetime.now(UTC).isoformat(),
    )
    receipt["original_outcome"] = original_outcome
    receipt["outcome"] = result.outcome
    serialized_result = asdict(result)
    raw_history = receipt.get("reconciliations")
    if isinstance(raw_history, list):
        history = raw_history
    else:
        previous = receipt.get("reconciliation")
        history = (
            [previous]
            if current_outcome == "reconciled_verified" and isinstance(previous, dict)
            else []
        )
    history.append(serialized_result)
    receipt["reconciliations"] = history
    receipt["reconciliation"] = serialized_result
    _write_receipt(receipt_path, receipt)
    return result


_REMOTE_ATTEST_COMMAND = (
    "printf 'serial='; cat /sys/kernel/config/usb_gadget/composite_gadget/strings/0x409/"
    "serialnumber 2>/dev/null || true; printf '\\nmodel='; tr -d '\\000' </proc/device-tree/"
    "model; printf '\\nfirmware='; sed -n 's/^device-fw //p' /opt/VERSIONS | head -n1; "
    "printf 'updater='; command -v /sbin/update_frm.sh"
)
_REMOTE_STAGE_COMMAND = (
    "umask 077; mkdir -p /tmp/pluto-plus-utils && rm -f /tmp/pluto-plus-utils/pluto.frm"
)
_REMOTE_STAGE_HASH_COMMAND = "sha256sum /tmp/pluto-plus-utils/pluto.frm"
_REMOTE_UPDATE_COMMAND = "/sbin/update_frm.sh /tmp/pluto-plus-utils/pluto.frm"
_REMOTE_CLEANUP_COMMAND = "rm -f /tmp/pluto-plus-utils/pluto.frm && sync"
_REMOTE_REBOOT_COMMAND = "/usr/sbin/device_reboot reset"

_REMOTE_RECONCILE_SCRIPT = rb"""set -eu
serial_expected="$1"
fit_size="$2"
emit() { printf 'PPU\t%s\t%s\n' "$1" "$2"; }
dt_state() {
  path=$1
  if [ ! -d "$path" ]; then printf absent; return; fi
  if [ ! -r "$path/status" ]; then printf enabled; return; fi
  value=$(tr -d '\000' <"$path/status")
  case "$value" in
    okay|ok) printf enabled ;;
    disabled) printf disabled ;;
    *) exit 1 ;;
  esac
}
serial=$(cat /sys/kernel/config/usb_gadget/composite_gadget/strings/0x409/serialnumber)
firmware=$(awk '$1 == "device-fw" {print $2; exit}' /opt/VERSIONS)
boot_id=$(cat /proc/sys/kernel/random/boot_id)
qspi_bytes=$(cat /sys/class/mtd/mtd3/size)
qspi_offset=$(cat /sys/class/mtd/mtd3/offset)
safe_bytes=$((16777216 - qspi_offset))
test "$safe_bytes" -gt 0 && test "$fit_size" -le "$safe_bytes"
if test "$qspi_bytes" -gt "$safe_bytes"; then qspi_bytes=$safe_bytes; fi
qspi_sha256=$(head -c "$qspi_bytes" /dev/mtd3 | sha256sum | awk '{print $1}')
fit_sha256=$(head -c "$fit_size" /dev/mtdblock3 | sha256sum | awk '{print $1}')
test "$serial" = "$serial_expected"
phy=''; dds=''; tandem_present=0
for d in /sys/bus/iio/devices/iio:device*; do
  case "$(cat "$d/name" 2>/dev/null || true)" in
    ad9361-phy) phy="$d" ;;
    cf-ad9361-dds-core-lpc) dds="$d" ;;
    tandem-agc) tandem_present=1 ;;
  esac
done
test -n "$phy"
dds_present=0
test -z "$dds" || dds_present=1
gains=''; scans=''; raws=''; scales=''; buffers=''; tx_los=''; tx_buffer=''
for f in "$phy"/out_voltage*_hardwaregain; do
  test -f "$f" || continue
  value=$(awk '{print $1}' "$f")
  gains="${gains}${gains:+,}${value}"
done
for f in "$phy"/out_altvoltage*_TX_LO_powerdown; do
  test -f "$f" || continue
  value=$(cat "$f")
  tx_los="${tx_los}${tx_los:+,}${value}"
done
if [ -n "$dds" ]; then
  for f in "$dds"/scan_elements/out_voltage*_en; do
    test -f "$f" || continue
    value=$(cat "$f")
    scans="${scans}${scans:+,}${value}"
  done
  for f in "$dds"/out_altvoltage*_raw; do
    test -f "$f" || continue
    value=$(cat "$f")
    raws="${raws}${raws:+,}${value}"
  done
  for f in "$dds"/out_altvoltage*_scale; do
    test -f "$f" || continue
    value=$(cat "$f")
    scales="${scales}${scales:+,}${value}"
  done
  tx_buffer=$(cat "$dds/buffer/enable")
fi
for f in /sys/bus/iio/devices/iio:device*/buffer/enable; do
  test -f "$f" || continue
  value=$(cat "$f")
  buffers="${buffers}${buffers:+,}${value}"
done
test -n "$buffers"
dt_root=/sys/firmware/devicetree/base
root_marker_present=0
test ! -e "$dt_root/misko,rx-only-fpga" || root_marker_present=1
emit serial "$serial"
emit firmware "$firmware"
emit boot_id "$boot_id"
emit qspi_bytes "$qspi_bytes"
emit qspi_sha256 "$qspi_sha256"
emit fit_sha256 "$fit_sha256"
emit all_buffer_enable "$buffers"
emit dds_present "$dds_present"
emit tandem_present "$tandem_present"
emit tx_hardwaregain_db "$gains"
emit tx_lo_powerdown "$tx_los"
emit tx_buffer_enable "$tx_buffer"
emit tx_scan_enable "$scans"
emit tx_dds_raw "$raws"
emit tx_dds_scale "$scales"
emit root_marker_present "$root_marker_present"
emit rx_dma_dt_state "$(dt_state "$dt_root/fpga-axi@0/dma@7c400000")"
emit dds_dt_state "$(dt_state "$dt_root/fpga-axi@0/cf-ad9361-dds-core-lpc@79024000")"
emit tx_dma_dt_state "$(dt_state "$dt_root/fpga-axi@0/dma@7c420000")"
emit tandem_dt_state "$(dt_state "$dt_root/fpga-axi@0/tandem-agc@7c450000")"
"""


def _remote_attestation(output: str) -> dict[str, str]:
    facts: dict[str, str] = {}
    for key in ("serial", "model", "firmware", "updater"):
        match = re.search(rf"(?m)^{key}=(.*)$", output)
        if match is None:
            raise BootstrapFirmwareError(f"remote attestation omitted {key}")
        facts[key] = match.group(1).strip()
    return facts


def _one_sha256(output: str) -> str:
    matches = re.findall(r"(?m)\b[0-9a-f]{64}\b", output)
    if len(matches) != 1:
        raise BootstrapFirmwareError("remote hash command did not return exactly one SHA-256")
    return str(matches[0])


def _parse_reconciliation_report(output: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3 and parts[0] == "PPU" and parts[1] not in fields:
            fields[parts[1]] = parts[2]
    required = {
        "serial",
        "firmware",
        "boot_id",
        "qspi_bytes",
        "qspi_sha256",
        "fit_sha256",
        "all_buffer_enable",
        "dds_present",
        "tandem_present",
        "tx_hardwaregain_db",
        "tx_lo_powerdown",
        "tx_buffer_enable",
        "tx_scan_enable",
        "tx_dds_raw",
        "tx_dds_scale",
        "root_marker_present",
        "rx_dma_dt_state",
        "dds_dt_state",
        "tx_dma_dt_state",
        "tandem_dt_state",
    }
    if (
        set(fields) != required
        or re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            fields["boot_id"],
        )
        is None
        or not fields["qspi_bytes"].isdigit()
        or int(fields["qspi_bytes"]) <= 0
        or re.fullmatch(r"[0-9a-f]{64}", fields["qspi_sha256"]) is None
        or re.fullmatch(r"[0-9a-f]{64}", fields["fit_sha256"]) is None
    ):
        raise BootstrapFirmwareError("remote reconciliation report is incomplete")
    return fields


def _numeric_csv(value: str) -> tuple[float, ...]:
    return () if value == "" else tuple(float(item) for item in value.split(","))


def _require_remote_tx_safe(fields: dict[str, str], layout: StandaloneIioLayout) -> None:
    try:
        gains = _numeric_csv(fields["tx_hardwaregain_db"])
        tx_los = _numeric_csv(fields["tx_lo_powerdown"])
        all_buffers = _numeric_csv(fields["all_buffer_enable"])
        buffers = _numeric_csv(fields["tx_buffer_enable"])
        scans = _numeric_csv(fields["tx_scan_enable"])
        raws = _numeric_csv(fields["tx_dds_raw"])
        scales = _numeric_csv(fields["tx_dds_scale"])
    except (KeyError, ValueError) as error:
        raise BootstrapFirmwareError("remote TX-safe report is invalid") from error
    expected_tandem = layout.tandem_agc
    tx_safe = (
        fields.get("dds_present") == ("1" if layout.dds_present else "0")
        and (expected_tandem is None or fields.get("tandem_present") == str(int(expected_tandem)))
        and len(gains) == layout.tx_hardwaregain_count
        and all(value <= -80 for value in gains)
        and len(all_buffers) >= layout.minimum_buffer_count
        and all(value == 0 for value in all_buffers)
        and len(scans) == layout.tx_scan_count
        and all(value == 0 for value in scans)
        and len(raws) == layout.tx_dds_tone_count
        and all(value == 0 for value in raws)
        and len(scales) == layout.tx_dds_tone_count
        and all(value == 0 for value in scales)
        and (buffers == (0,) if layout.dds_present else buffers == ())
        and (
            layout.tx_lo_powerdown_count is None
            or (len(tx_los) == layout.tx_lo_powerdown_count and all(value == 1 for value in tx_los))
        )
    )
    if layout.device_tree_contract == "tx-capable":
        tx_safe = tx_safe and (
            fields.get("root_marker_present") == "0"
            and fields.get("rx_dma_dt_state") == "enabled"
            and fields.get("dds_dt_state") == "enabled"
            and fields.get("tx_dma_dt_state") == "enabled"
            and fields.get("tandem_dt_state") == "enabled"
        )
    elif layout.device_tree_contract == "rx-only":
        tx_safe = tx_safe and (
            fields.get("root_marker_present") == "1"
            and fields.get("rx_dma_dt_state") == "enabled"
            and fields.get("dds_dt_state") == "disabled"
            and fields.get("tx_dma_dt_state") == "disabled"
            and fields.get("tandem_dt_state") == "disabled"
        )
    elif layout.device_tree_contract == "detector-only":
        tx_safe = tx_safe and (
            fields.get("root_marker_present") == "1"
            and fields.get("rx_dma_dt_state") == "disabled"
            and fields.get("dds_dt_state") == "disabled"
            and fields.get("tx_dma_dt_state") == "disabled"
            and fields.get("tandem_dt_state") == "disabled"
        )
    if not tx_safe:
        raise BootstrapFirmwareError(f"remote TX-safe readback did not match {layout.layout_id}")


def _validate_plan_payload(
    plan: BootstrapPlan | LanFlashPlan, frm: bytes, confirmation: str
) -> None:
    if confirmation != plan.confirmation_phrase:
        raise BootstrapFirmwareError(f"confirmation must be exactly {plan.confirmation_phrase!r}")
    if hashlib.sha256(frm).hexdigest() != plan.frm_sha256:
        raise BootstrapFirmwareError("generated FRM changed after planning")
    try:
        fit = validate_frm(frm)
    except FirmwareImageError as error:
        raise BootstrapFirmwareError(f"generated FRM is invalid: {error}") from error
    if hashlib.sha256(fit).hexdigest() != plan.fit_sha256 or len(fit) != plan.fit_size:
        raise BootstrapFirmwareError("generated FIT no longer matches the plan")


def _require_same_plan(
    plan: BootstrapPlan,
    fresh_plan: BootstrapPlan,
    fresh_frm: bytes,
    frm: bytes,
) -> None:
    for field in (
        "usb_sysfs_path",
        "usb_interface",
        "block_device",
        "partition",
        "before_firmware",
        "before_model",
        "before_phy",
        "image_sha256",
        "fit_sha256",
        "fit_size",
        "frm_sha256",
        "expected_firmware",
        "mutation_profile_id",
        "expected_metadata_abi",
        "expected_tandem_agc",
        "operation",
        "target_serial",
        "source_iio_layout",
        "return_iio_layout",
    ):
        if getattr(fresh_plan, field) != getattr(plan, field):
            raise BootstrapFirmwareError(f"bootstrap precondition changed: {field}")
    if fresh_frm != frm:
        raise BootstrapFirmwareError("deterministic FRM changed during revalidation")


def _require_same_lan_plan(
    plan: LanFlashPlan,
    fresh_plan: LanFlashPlan,
    fresh_frm: bytes,
    frm: bytes,
) -> None:
    for field in (
        "host",
        "target_serial",
        "before_firmware",
        "before_model",
        "before_phy",
        "image_path",
        "image_sha256",
        "fit_sha256",
        "fit_size",
        "frm_sha256",
        "expected_firmware",
        "mutation_profile_id",
        "expected_metadata_abi",
        "expected_tandem_agc",
        "confirmation_phrase",
        "trust_model",
        "source_iio_layout",
        "return_iio_layout",
        "same_version_source_fit",
    ):
        if getattr(fresh_plan, field) != getattr(plan, field):
            raise BootstrapFirmwareError(f"LAN flash precondition changed: {field}")
    if fresh_frm != frm:
        raise BootstrapFirmwareError("deterministic LAN FRM changed during revalidation")


def _require_profile_iio_capabilities(
    facts: Mapping[str, Any],
    profile: StandaloneFlashProfile,
    *,
    transport: str,
) -> None:
    """Require exact release-specific IIOD context attributes after return."""

    for key, expected in profile.required_iio_capabilities:
        actual = str(facts.get(key) or "")
        if actual != expected:
            raise BootstrapFirmwareError(
                f"returned {transport} capability {key} is {actual!r}, expected {expected!r}"
            )


def _require_plan_layouts(
    plan: BootstrapPlan | LanFlashPlan, profile: StandaloneFlashProfile
) -> None:
    if (
        plan.source_iio_layout != profile.source_iio_layout.layout_id
        or plan.return_iio_layout != profile.return_iio_layout.layout_id
    ):
        raise BootstrapFirmwareError("flash plan IIO layouts differ from the selected profile")


def _require_rx_only_iio_safe(uri: str, serial: str) -> None:
    """Read back the immutable one-RX safety surface without enabling TX."""

    try:
        import iio

        context: Any = iio.Context(uri)
        try:
            setter = getattr(context, "set_timeout", None)
            if callable(setter):
                setter(5_000)
            raw_attrs = {str(key): str(value) for key, value in context.attrs.items()}
            observed_serial = raw_attrs.get(
                "hw_serial", raw_attrs.get("usb,serial", raw_attrs.get("serial", ""))
            )
            if observed_serial != serial:
                raise BootstrapFirmwareError("RX-only safety context has the wrong serial")
            phys = [device for device in context.devices if str(device.name) == "ad9361-phy"]
            if len(phys) != 1:
                raise BootstrapFirmwareError("RX-only runtime lacks exactly one AD936x PHY")
            gain_controls: list[Any] = []
            powerdown_controls: list[tuple[str, str, Any]] = []
            for channel in phys[0].channels:
                if not bool(channel.output):
                    continue
                if "hardwaregain" in channel.attrs:
                    gain_controls.append(channel)
                if "powerdown" in channel.attrs:
                    powerdown_controls.append((str(channel.id), str(channel.name or ""), channel))
            if sorted(str(channel.id) for channel in gain_controls) != ["voltage0"]:
                raise BootstrapFirmwareError(
                    "RX-only runtime TX hardware-gain inventory is not exact"
                )
            lo_inventory = sorted((channel_id, name) for channel_id, name, _ in powerdown_controls)
            if lo_inventory != [("altvoltage0", "RX_LO"), ("altvoltage1", "TX_LO")]:
                raise BootstrapFirmwareError("RX-only runtime LO inventory is not exact")
            gain = float(str(gain_controls[0].attrs["hardwaregain"].value).split()[0])
            tx_lo_control = next(
                channel for _channel_id, name, channel in powerdown_controls if name == "TX_LO"
            )
            tx_lo = float(str(tx_lo_control.attrs["powerdown"].value).split()[0])
            if gain > -80 or tx_lo != 1:
                raise BootstrapFirmwareError(
                    "RX-only runtime did not boot with gain muted and TX LO powered down"
                )
        finally:
            closer = getattr(context, "close", None)
            if callable(closer):
                closer()
    except BootstrapFirmwareError:
        raise
    except (AttributeError, ImportError, OSError, RuntimeError, TypeError, ValueError) as error:
        raise BootstrapFirmwareError(f"cannot attest RX-only IIO TX-safe state: {error}") from error


def _attest_return(plan: BootstrapPlan) -> tuple[str | None, str, str]:
    returned = _one_local_target(Path(plan.usb_sysfs_path))
    if plan.operation == "flash" and returned.serial is None:
        raise BootstrapFirmwareError("returned radio has no stable USB serial")
    if plan.target_serial is not None and returned.serial != plan.target_serial:
        raise BootstrapFirmwareError("a different USB serial returned at the selected path")
    if len(returned.host_network_interfaces) != 1:
        raise BootstrapFirmwareError("returned radio lacks one USB network interface")
    facts = inspect_bound_iiod(returned.host_network_interfaces[0].name)
    returned_serial = str(facts.get("hw_serial") or "").strip() or None
    returned_firmware = str(facts.get("fw_version") or "").strip()
    returned_phy = str(facts.get("ad9361-phy,model") or "").strip()
    if returned_serial != returned.serial:
        raise BootstrapFirmwareError("returned USB and IIOD serials do not match")
    if returned_firmware != plan.expected_firmware:
        raise BootstrapFirmwareError(
            f"returned firmware is {returned_firmware!r}, expected {plan.expected_firmware!r}"
        )
    try:
        require_metadata_abi_capability(facts, plan.expected_metadata_abi)
    except ValueError as error:
        raise BootstrapFirmwareError(
            f"returned metadata ABI does not provide expected ABI {plan.expected_metadata_abi}"
        ) from error
    raw_device_names = facts.get("device_names", ())
    device_names = (
        {str(value) for value in raw_device_names}
        if isinstance(raw_device_names, (tuple, list, set, frozenset))
        else set()
    )
    observed_tandem = "tandem-agc" in device_names
    if observed_tandem is not plan.expected_tandem_agc:
        raise BootstrapFirmwareError(
            f"returned tandem capability is {observed_tandem}, expected {plan.expected_tandem_agc}"
        )
    profile = STANDALONE_FLASH_PROFILES.get(plan.mutation_profile_id)
    if profile is None:  # pragma: no cover - immutable plan invariant
        raise BootstrapFirmwareError("returned USB plan names an unknown profile")
    _require_plan_layouts(plan, profile)
    if profile.return_iio_layout is not PAIRED_RX_TX_CAPABLE_LAYOUT:
        _require_iio_layout(
            facts,
            profile,
            profile.return_iio_layout,
            transport="returned USB",
        )
    _require_profile_iio_capabilities(facts, profile, transport="USB")
    if plan.target_serial is not None:
        if profile.return_iio_layout.dds_present:
            mute_returned_radio_at_path(plan.target_serial, Path(plan.usb_sysfs_path))
        else:
            uri = exact_usb_iio_uri(Path(plan.usb_sysfs_path), plan.target_serial)
            _require_rx_only_iio_safe(uri, plan.target_serial)
    return returned_serial, returned_firmware, returned_phy


def _attest_lan_return(plan: LanFlashPlan) -> tuple[str, str, str]:
    try:
        facts = _inspect_iio_context(plan.host)
    except (OSError, RuntimeError, ValueError) as error:
        raise BootstrapFirmwareError(f"cannot inspect returned LAN IIOD: {error}") from error
    returned_serial = str(facts.get("hw_serial") or "").strip()
    returned_firmware = str(facts.get("fw_version") or "").strip()
    returned_phy = str(facts.get("ad9361-phy,model") or "").strip()
    if returned_serial != plan.target_serial:
        raise BootstrapFirmwareError("a different serial returned at the LAN endpoint")
    if returned_firmware != plan.expected_firmware:
        raise BootstrapFirmwareError(
            f"returned LAN firmware is {returned_firmware!r}, expected {plan.expected_firmware!r}"
        )
    if returned_phy not in SUPPORTED_AD936X_PHY_MODELS:
        raise BootstrapFirmwareError("returned LAN PHY model is unsupported")
    try:
        require_metadata_abi_capability(facts, plan.expected_metadata_abi)
    except ValueError as error:
        raise BootstrapFirmwareError(
            f"returned LAN metadata ABI does not provide expected ABI {plan.expected_metadata_abi}"
        ) from error
    raw_device_names = facts.get("device_names", ())
    device_names = (
        {str(value) for value in raw_device_names}
        if isinstance(raw_device_names, (tuple, list, set, frozenset))
        else set()
    )
    if not {"ad9361-phy", "cf-ad9361-lpc"} <= device_names:
        raise BootstrapFirmwareError("returned LAN radio lacks canonical paired-RX devices")
    observed_tandem = "tandem-agc" in device_names
    if observed_tandem is not plan.expected_tandem_agc:
        raise BootstrapFirmwareError(
            f"returned LAN tandem capability is {observed_tandem}, "
            f"expected {plan.expected_tandem_agc}"
        )
    profile = STANDALONE_FLASH_PROFILES.get(plan.mutation_profile_id)
    if profile is None:  # pragma: no cover - immutable plan invariant
        raise BootstrapFirmwareError("returned LAN plan names an unknown profile")
    _require_plan_layouts(plan, profile)
    if profile.return_iio_layout is not PAIRED_RX_TX_CAPABLE_LAYOUT:
        _require_iio_layout(
            facts,
            profile,
            profile.return_iio_layout,
            transport="returned LAN",
        )
    expected_integers = {
        "iio,buffer-ddr-burst-max-iq-bytes": profile.ddr_burst_max_iq_bytes,
        "iio,buffer-ddr-burst-reserve-bytes": profile.ddr_burst_reserve_bytes,
        "iio,buffer-ddr-ring-max-iq-bytes": profile.ddr_ring_max_iq_bytes,
    }
    for key, expected in expected_integers.items():
        if expected is not None and str(facts.get(key) or "") != str(expected):
            raise BootstrapFirmwareError(
                f"returned LAN capability {key} is {facts.get(key)!r}, expected {expected}"
            )
    if profile.ddr_ring_modes is not None and str(facts.get("iio,buffer-ddr-ring-modes") or "") != (
        profile.ddr_ring_modes
    ):
        raise BootstrapFirmwareError("returned LAN DDR-ring modes do not match the profile")
    if profile.buffer_metadata_status and str(facts.get("iio,buffer-metadata-status") or "") != "1":
        raise BootstrapFirmwareError("returned LAN metadata-status capability is unavailable")
    if (
        profile.buffer_metadata_timing_log
        and str(facts.get("iio,buffer-metadata-timing-log") or "") != "1"
    ):
        raise BootstrapFirmwareError("returned LAN timing-log capability is unavailable")
    _require_profile_iio_capabilities(facts, profile, transport="LAN")
    if profile.return_iio_layout.dds_present:
        mute_returned_radio_lan(plan.host, plan.target_serial)
    else:
        _require_rx_only_iio_safe(f"ip:{plan.host}", plan.target_serial)
    return returned_serial, returned_firmware, returned_phy


def _attest_lan_return_when_ready(
    plan: LanFlashPlan,
    *,
    timeout_s: float,
) -> tuple[str, str, str]:
    deadline = time.monotonic() + timeout_s
    last_error: BootstrapFirmwareError | None = None
    while time.monotonic() < deadline:
        try:
            return _attest_lan_return(plan)
        except BootstrapFirmwareError as error:
            last_error = error
            time.sleep(1)
    detail = f": {last_error}" if last_error is not None else ""
    raise BootstrapFirmwareError(
        f"LAN radio did not pass exact return attestation within {timeout_s:g}s{detail}"
    )


def mute_returned_radio_lan(host: str, serial: str) -> None:
    """Mute and read back one exact serial-attested LAN-IIO radio."""

    try:
        environment = inspect_iio_environment(require_usb=False)
        if not environment.healthy:
            raise BootstrapFirmwareError(
                f"returned-radio IIO environment failed: {environment.actionable_message}"
            )
        import adi

        from pluto_plus.hardware.iio import _mute_transmit

        device = adi.ad9361(uri=f"ip:{host}")
        try:
            if device._ctx.attrs.get("hw_serial") != serial:
                raise BootstrapFirmwareError("LAN TX safety context has the wrong serial")
            _mute_transmit(device)
            _power_down_tx_lo(device)
        finally:
            device.rx_destroy_buffer()
            _close_adi_context(device)
    except (AttributeError, ImportError, OSError, RuntimeError, ValueError) as error:
        if isinstance(error, BootstrapFirmwareError):
            raise
        raise BootstrapFirmwareError(
            f"cannot attest returned LAN TX-safe state: {error}"
        ) from error


def _power_down_tx_lo(device: Any) -> None:
    """Power down and read back the exact AD936x TX LO control."""

    phy = getattr(device, "_ctrl", None)
    if phy is None:
        context = getattr(device, "_ctx", None)
        find_device = getattr(context, "find_device", None)
        phy = find_device("ad9361-phy") if callable(find_device) else None
    find_channel = getattr(phy, "find_channel", None)
    tx_lo = find_channel("altvoltage1", True) if callable(find_channel) else None
    attributes = getattr(tx_lo, "attrs", {}) if tx_lo is not None else {}
    if "powerdown" not in attributes:
        raise BootstrapFirmwareError("LAN TX safety context lacks the exact TX LO control")
    control = attributes["powerdown"]
    control.value = "1"
    if round(float(str(control.value).split()[0])) != 1:
        raise BootstrapFirmwareError("LAN TX LO did not remain powered down")


def mute_returned_radio(serial: str) -> None:
    """Mute and read back one exact returned USB-IIO radio."""

    try:
        environment = inspect_iio_environment(require_usb=True)
        if not environment.healthy:
            raise BootstrapFirmwareError(
                f"returned-radio IIO environment failed: {environment.actionable_message}"
            )
        import adi
        import iio

        from pluto_plus.hardware.iio import _mute_transmit

        matches = [
            uri
            for uri, description in iio.scan_contexts().items()
            if uri.startswith("usb:") and f"serial={serial}" in description
        ]
        if len(matches) != 1:
            raise BootstrapFirmwareError(
                f"expected one returned USB-IIO context for TX safety, got {matches}"
            )
        device = adi.ad9361(uri=matches[0])
        try:
            if device._ctx.attrs.get("hw_serial") != serial:
                raise BootstrapFirmwareError("TX safety context has the wrong serial")
            _mute_transmit(device)
        finally:
            device.rx_destroy_buffer()
            _close_adi_context(device)
    except (AttributeError, ImportError, OSError, RuntimeError, ValueError) as error:
        if isinstance(error, BootstrapFirmwareError):
            raise
        raise BootstrapFirmwareError(f"cannot attest returned TX-safe state: {error}") from error


def exact_usb_iio_uri(usb_sysfs_path: Path, serial: str) -> str:
    """Resolve one runtime Pluto's IIO URI from its exact kernel topology.

    This deliberately avoids ``iio.scan_contexts()``: discovery probes every
    attached context and can fail when an unrelated Pluto is already streaming.
    The direct device identity and the unique vendor-specific IIO interface are
    instead derived from sysfs, which remains available while peer radios are
    busy.
    """

    path = _direct_usb_path(usb_sysfs_path)
    from pluto_plus.hardware.iio import exact_usb_iio_uri as resolve_exact_usb_iio_uri

    try:
        return resolve_exact_usb_iio_uri(path, serial, usb_root=_USB_ROOT)
    except RadioConfigurationError as error:
        raise BootstrapFirmwareError(str(error)) from error


def mute_returned_radio_at_path(serial: str, usb_sysfs_path: Path) -> None:
    """Mute and read back only the runtime Pluto at one exact USB topology."""

    try:
        environment = inspect_iio_environment(require_usb=True)
        if not environment.healthy:
            raise BootstrapFirmwareError(
                f"returned-radio IIO environment failed: {environment.actionable_message}"
            )
        import adi

        from pluto_plus.hardware.iio import _mute_transmit

        uri = exact_usb_iio_uri(usb_sysfs_path, serial)
        device = adi.ad9361(uri=uri)
        try:
            if device._ctx.attrs.get("hw_serial") != serial:
                raise BootstrapFirmwareError("TX safety context has the wrong serial")
            _mute_transmit(device)
        finally:
            device.rx_destroy_buffer()
            _close_adi_context(device)
    except (AttributeError, ImportError, OSError, RuntimeError, ValueError) as error:
        if isinstance(error, BootstrapFirmwareError):
            raise
        raise BootstrapFirmwareError(f"cannot attest returned TX-safe state: {error}") from error


def _close_adi_context(device: Any) -> None:
    """Release bindings that expose explicit cleanup and let others use RAII."""

    context = getattr(device, "_ctx", None)
    closer = getattr(context, "destroy", None) or getattr(context, "close", None)
    if callable(closer):
        closer()


def _attest_return_when_ready(
    plan: BootstrapPlan,
    *,
    timeout_s: float,
) -> tuple[str | None, str, str]:
    deadline = time.monotonic() + timeout_s
    last_error: BootstrapFirmwareError | None = None
    while time.monotonic() < deadline:
        try:
            return _attest_return(plan)
        except BootstrapFirmwareError as error:
            last_error = error
            time.sleep(0.5)
    if last_error is not None:
        raise BootstrapFirmwareError(
            f"returned radio did not become attestable within {timeout_s:g}s: {last_error}"
        ) from last_error
    raise BootstrapFirmwareError("returned radio attestation timeout must be positive")


def inspect_bound_iiod(interface: str) -> dict[str, object]:
    """Read IIOD metadata through one exact USB network interface."""

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as channel:
            channel.settimeout(3)
            channel.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_BINDTODEVICE,
                interface.encode() + b"\0",
            )
            channel.connect(("192.168.2.1", _IIOD_PORT))
            stream = channel.makefile("rb")
            channel.sendall(b"PRINT\r\n")
            size = int(stream.readline(32).strip())
            if size < 1 or size > 2 * 1024 * 1024:
                raise ValueError("invalid IIOD context size")
            payload = stream.read(size)
            if len(payload) != size:
                raise OSError("truncated IIOD context")
        return dict(_facts_from_context_xml(payload))
    except (OSError, ValueError) as error:
        raise BootstrapFirmwareError(
            f"cannot attest IIOD through interface {interface}: {error}"
        ) from error


def _direct_usb_path(path: Path) -> Path:
    if not path.is_absolute() or path.parent != _USB_ROOT:
        raise BootstrapFirmwareError(
            "--usb-sysfs-path must name one direct device below /sys/bus/usb/devices"
        )
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise BootstrapFirmwareError(f"USB sysfs target is unavailable: {error}") from error
    if resolved.name != path.name or ":" in path.name:
        raise BootstrapFirmwareError("USB sysfs target must be one direct device, not an interface")
    return path


def _one_local_target(path: Path) -> LocalUsbPluto:
    matches = [device for device in scan_local_usb_plutos() if device.usb_path == str(path)]
    if len(matches) != 1:
        raise BootstrapFirmwareError(
            f"expected exactly one runtime Pluto at {path}, found {len(matches)}"
        )
    return matches[0]


def _attest_partition(target: Path, partition: Path) -> Path:
    if not partition.is_absolute() or partition.parent != Path("/dev"):
        raise BootstrapFirmwareError("updater partition must be one absolute /dev node")
    sysfs_partition = _BLOCK_ROOT / partition.name
    try:
        resolved_partition = sysfs_partition.resolve(strict=True)
        resolved_partition.relative_to(target.resolve(strict=True))
    except (OSError, ValueError) as error:
        raise BootstrapFirmwareError(
            f"partition {partition} is not physically below {target}"
        ) from error
    block_name = resolved_partition.parent.name
    if block_name == partition.name or not partition.name.startswith(block_name):
        raise BootstrapFirmwareError("could not derive the updater block device")
    block_device = Path("/dev") / block_name
    if not block_device.exists() or not partition.exists():
        raise BootstrapFirmwareError("updater block device is unavailable")
    return block_device


def _mount_partition(partition: Path) -> Path:
    _require_udisks_device(partition)
    if _mountpoint_for(partition) is not None:
        raise _udisks_already_mounted(partition)
    try:
        _run_udisks("mount", partition, timeout_s=30)
    except UdisksFailure:
        # A timed-out daemon call can have completed the mount without returning
        # a response. Never write in that ambiguous state; make one exact-device
        # cleanup attempt and preserve the original classification.
        if _mountpoint_for(partition) is not None:
            with suppress(UdisksFailure):
                _run_udisks("unmount", partition, timeout_s=30)
        raise
    mountpoint = _mountpoint_for(partition)
    if mountpoint is None or mountpoint.is_symlink() or not mountpoint.is_dir():
        with suppress(UdisksFailure):
            _run_udisks("unmount", partition, timeout_s=30)
        raise BootstrapFirmwareError("udisks did not create a verifiable mountpoint")
    missing_options = {"nodev", "nosuid", "noexec"} - _mount_options_for(partition)
    if missing_options:
        with suppress(UdisksFailure):
            _run_udisks("unmount", partition, timeout_s=30)
        raise BootstrapFirmwareError(
            "updater mount omitted required safety options: " + ", ".join(sorted(missing_options))
        )
    return mountpoint


def _preflight_udisks(*, partition: Path, block_device: Path) -> None:
    """Require a responsive daemon and unchanged, unmounted exact target."""

    _require_udisks_device(partition)
    _require_udisks_device(block_device)
    if _mountpoint_for(partition) is not None:
        raise _udisks_already_mounted(partition)
    _run_udisks("status", None, timeout_s=5)
    _require_udisks_device(partition)
    _require_udisks_device(block_device)
    if _mountpoint_for(partition) is not None:
        raise _udisks_already_mounted(partition)


_UDISKS_DRIVE_PATH = re.compile(r"/org/freedesktop/UDisks2/drives/[A-Za-z0-9_]+")
_UDISKS_DRIVE_LINE = re.compile(
    r"^\s*Drive:\s*'?(/org/freedesktop/UDisks2/drives/[A-Za-z0-9_]+)'?\s*$"
)


def _resolve_udisks_drive(block_device: Path) -> str:
    """Resolve one exact block node to its UDisks drive object."""

    _require_udisks_device(block_device)
    try:
        output = _run_output(
            ("udisksctl", "info", "--block-device", str(block_device)), timeout_s=10
        )
    except BootstrapFirmwareError as error:
        raise _classify_udisks_failure(
            error, operation="drive lookup", device=block_device
        ) from error
    matches = [
        match.group(1)
        for line in output.splitlines()
        for match in [_UDISKS_DRIVE_LINE.fullmatch(line)]
        if match is not None
    ]
    if len(matches) != 1:
        raise UdisksFailure(
            "drive_mapping_invalid",
            f"exact block device {block_device} resolved to {len(matches)} UDisks drives",
            "Inspect `udisksctl info --block-device` for the exact device and re-plan.",
        )
    return matches[0]


def _eject_scsi_media(
    *,
    drive_object: str,
    usb_sysfs_path: Path,
    block_device: Path,
    partition: Path,
    timeout_s: float,
) -> None:
    """Issue UDisks Drive.Eject and prove media removal without USB power-off."""

    # The caller validates all local paths before recording that dispatch has
    # begun. From this point onward, failures are conservatively uncertain.
    try:
        _run(
            (
                "gdbus",
                "call",
                "--system",
                "--dest",
                "org.freedesktop.UDisks2",
                "--object-path",
                drive_object,
                "--method",
                "org.freedesktop.UDisks2.Drive.Eject",
                "{}",
            ),
            timeout_s=timeout_s,
        )
    except BootstrapFirmwareError as error:
        raise _classify_udisks_failure(
            error, operation="SCSI media eject", device=block_device
        ) from error
    _wait_for_scsi_media_removal(
        usb_sysfs_path=usb_sysfs_path,
        block_device=block_device,
        partition=partition,
        timeout_s=timeout_s,
    )


def _validate_scsi_eject_target(
    *,
    drive_object: str,
    usb_sysfs_path: Path,
    block_device: Path,
    partition: Path,
) -> None:
    """Validate every local eject target before dispatch can become uncertain."""

    if _UDISKS_DRIVE_PATH.fullmatch(drive_object) is None:
        raise BootstrapFirmwareError("refusing an invalid UDisks drive object path")
    _require_udisks_device(block_device)
    _require_udisks_device(partition)
    if not usb_sysfs_path.exists():
        raise UdisksFailure(
            "device_disappeared",
            f"exact USB target {usb_sysfs_path} disappeared before SCSI eject",
            "Reconnect the radio and create a fresh path-bound flash plan.",
        )


def _wait_for_scsi_media_removal(
    *,
    usb_sysfs_path: Path,
    block_device: Path,
    partition: Path,
    timeout_s: float,
) -> None:
    """Require the LUN to vanish or reach size zero while composite USB remains."""

    deadline = time.monotonic() + timeout_s
    size_path = _BLOCK_ROOT / block_device.name / "size"
    while time.monotonic() < deadline:
        if not usb_sysfs_path.exists():
            raise UdisksFailure(
                "composite_disappeared",
                "the composite USB device disappeared before SCSI media removal was proven",
                "Do not retry automatically; reconnect and reconcile the staged updater volume.",
            )
        block_missing = not block_device.exists()
        size_zero = False
        with suppress(OSError, ValueError):
            size_zero = int(size_path.read_text().strip()) == 0
        if not partition.exists() and (block_missing or size_zero):
            return
        time.sleep(0.1)
    raise UdisksFailure(
        "media_removal_timeout",
        f"SCSI media removal was not proven for exact device {block_device}",
        "Do not retry automatically; inspect the exact updater LUN and receipt.",
    )


def _run_udisks(operation: str, device: Path | None, *, timeout_s: float) -> None:
    argv: tuple[str, ...]
    if operation == "status":
        argv = ("udisksctl", "status")
    elif operation == "mount" and device is not None:
        argv = (
            "udisksctl",
            "mount",
            "--block-device",
            str(device),
            "--options",
            "rw,nodev,nosuid,noexec",
        )
    elif operation == "unmount" and device is not None:
        argv = ("udisksctl", operation, "--block-device", str(device))
    else:  # pragma: no cover - internal programming guard
        raise ValueError(f"invalid udisks operation: {operation}")
    try:
        _run(argv, timeout_s=timeout_s)
    except BootstrapFirmwareError as error:
        if device is not None and not device.exists():
            raise UdisksFailure(
                "device_disappeared",
                f"exact device {device} disappeared during {operation}",
                "Reconnect the radio and create a fresh path-bound flash plan.",
            ) from error
        raise _classify_udisks_failure(error, operation=operation, device=device) from error


def _require_udisks_device(device: Path) -> None:
    if not device.exists():
        raise UdisksFailure(
            "device_disappeared",
            f"exact device {device} is unavailable",
            "Reconnect the radio and create a fresh path-bound flash plan.",
        )


def _udisks_already_mounted(partition: Path) -> UdisksFailure:
    return UdisksFailure(
        "already_mounted",
        f"exact updater partition {partition} is already mounted",
        "Inspect the exact updater volume, remove or reconcile any existing pluto.frm, "
        f"then unmount it with `udisksctl unmount --block-device {partition}` and re-plan.",
    )


def _classify_udisks_failure(
    error: BootstrapFirmwareError,
    *,
    operation: str,
    device: Path | None,
) -> UdisksFailure:
    detail = str(error)
    lowered = detail.lower()
    target = "udisks daemon" if device is None else f"exact device {device}"
    if "timeout" in lowered or "timed out" in lowered:
        return UdisksFailure(
            "daemon_timeout",
            f"{operation} timed out for {target}",
            "Restore or restart udisks2.service, verify `udisksctl status`, then retry.",
        )
    if any(
        marker in lowered
        for marker in (
            "not authorized",
            "authorization",
            "authentication",
            "access denied",
            "permission denied",
            "not permitted",
            "polkit",
        )
    ):
        return UdisksFailure(
            "authorization_denied",
            f"{operation} was denied for {target}",
            "Use an authorized local session or correct the host udisks/polkit policy; "
            "no privileged mount fallback is used.",
        )
    if "already mounted" in lowered:
        assert device is not None
        return _udisks_already_mounted(device)
    if any(
        marker in lowered
        for marker in (
            "error connecting to the udisks daemon",
            "udisks daemon",
            "serviceunknown",
            "service unknown",
            "connection refused",
            "no such file or directory",
            "not found",
        )
    ):
        return UdisksFailure(
            "daemon_unavailable",
            f"{operation} could not reach the udisks daemon",
            "Start or restore udisks2.service, verify `udisksctl status`, then retry.",
        )
    return UdisksFailure(
        "operation_failed",
        f"{operation} failed for {target}: {detail}",
        "Inspect the host udisks2 service and logs, verify the exact device, then re-plan.",
    )


def _bootstrap_failure_phase(phases: list[str]) -> str:
    if "mounted" not in phases:
        return "mount"
    if "pluto_frm_written" not in phases:
        return "pre_write_validation"
    if "synced" not in phases:
        return "sync"
    if "unmounted" not in phases:
        return "unmount"
    if "media_ejected" not in phases:
        return "scsi_eject"
    return "return_attestation"


def _lan_flash_failure_phase(phases: list[str]) -> str:
    if "remote_preflight_attested" not in phases:
        return "remote_preflight"
    if "remote_tx_safe_read_only_attested" not in phases:
        return "tx_safe_preflight"
    if "pluto_frm_staged" not in phases:
        return "staging"
    if "staged_hash_verified" not in phases:
        return "staged_hash_verification"
    if "updater_reported_done" not in phases:
        return "updater"
    if "mtd3_fit_verified" not in phases:
        return "mtd3_fit_verification"
    if "return_attested" not in phases:
        return "return_attestation"
    return "host_key_rotation"


def _mountpoint_for(partition: Path) -> Path | None:
    try:
        device = partition.stat().st_rdev
    except OSError:
        return None
    needle = f"{os.major(device)}:{os.minor(device)}"
    try:
        lines = Path("/proc/self/mountinfo").read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) > 4 and fields[2] == needle:
            value = fields[4]
            for encoded, decoded in (("\\040", " "), ("\\011", "\t"), ("\\134", "\\")):
                value = value.replace(encoded, decoded)
            return Path(value)
    return None


def _mount_options_for(partition: Path) -> set[str]:
    try:
        device = partition.stat().st_rdev
        lines = Path("/proc/self/mountinfo").read_text().splitlines()
    except OSError:
        return set()
    needle = f"{os.major(device)}:{os.minor(device)}"
    for line in lines:
        fields = line.split()
        if len(fields) <= 6 or fields[2] != needle or "-" not in fields:
            continue
        separator = fields.index("-")
        options = set(fields[5].split(","))
        if len(fields) > separator + 3:
            options.update(fields[separator + 3].split(","))
        return options
    return set()


def _write_fat_atomic(destination: Path, data: bytes) -> None:
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    descriptor: int | None = None
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = None
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)
        raise


def _run(argv: tuple[str, ...], *, timeout_s: float) -> None:
    try:
        subprocess.run(
            argv,
            check=True,
            timeout=timeout_s,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as error:
        detail = str(error.stderr or error.stdout or "").strip()
        suffix = f": {detail[-500:]}" if detail else ""
        raise BootstrapFirmwareError(
            f"command {argv[0]!r} exited {error.returncode}{suffix}"
        ) from error
    except (OSError, subprocess.SubprocessError) as error:
        raise BootstrapFirmwareError(f"command {argv[0]!r} failed: {error}") from error


def _run_output(argv: tuple[str, ...], *, timeout_s: float) -> str:
    try:
        completed = subprocess.run(
            argv,
            check=True,
            timeout=timeout_s,
            capture_output=True,
            text=True,
        )
        return completed.stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise BootstrapFirmwareError(f"command {argv[0]!r} failed: {error}") from error


def _wait_for_path(path: Path, *, present: bool, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists() is present:
            return
        time.sleep(0.5)
    state = "appear" if present else "disappear"
    raise BootstrapFirmwareError(f"USB path {path} did not {state} within {timeout_s:g}s")


def _wait_for_lan_iio_state(host: str, *, available: bool, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        observed = False
        try:
            facts = _inspect_iio_context(host)
            observed = bool(str(facts.get("hw_serial") or "").strip())
        except (OSError, RuntimeError, ValueError):
            observed = False
        if observed is available:
            return
        time.sleep(0.5)
    state = "return" if available else "disappear"
    raise BootstrapFirmwareError(f"LAN IIOD at {host} did not {state} within {timeout_s:g}s")


def _write_receipt(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _read_receipt(path: Path) -> dict[str, Any]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 1024 * 1024:
            os.close(descriptor)
            raise BootstrapFirmwareError("standalone receipt is not a bounded regular file")
        if metadata.st_mode & 0o077:
            os.close(descriptor)
            raise BootstrapFirmwareError("standalone receipt permissions are not private")
        with os.fdopen(descriptor, encoding="utf-8") as stream:
            payload = json.load(stream)
    except (OSError, json.JSONDecodeError) as error:
        raise BootstrapFirmwareError(f"cannot read standalone receipt: {error}") from error
    if not isinstance(payload, dict):
        raise BootstrapFirmwareError("standalone receipt must contain one JSON object")
    return payload


def _update_receipt(
    path: Path,
    receipt: dict[str, Any],
    phases: list[str],
) -> None:
    receipt["phases"] = list(phases)
    _write_receipt(path, receipt)
