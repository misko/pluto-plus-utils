from __future__ import annotations

import hashlib
import json
import stat
import sys
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from flash_fakes import FlashMemoryTransport, decision, fit_bytes

import pluto_plus.bootstrap_firmware as bootstrap
from pluto_plus.firmware import (
    DFU_PRODUCT_ID,
    DFU_SPECIFICATION,
    DFU_VENDOR_ID,
    FIT_MAGIC,
    PLUTO_FRM_MAGIC,
)
from pluto_plus.flash_safety_io import FLASH_COMMAND
from pluto_plus.inventory import HostNetworkInterface, LocalUsbPluto


def _fit() -> bytes:
    body = bytearray(96)
    body[:4] = FIT_MAGIC
    body[4:8] = len(body).to_bytes(4, "big")
    body[40 : 40 + len(PLUTO_FRM_MAGIC)] = PLUTO_FRM_MAGIC
    return bytes(body)


def _dfu() -> bytes:
    suffix = b"".join(
        (
            (0xFFFF).to_bytes(2, "little"),
            DFU_PRODUCT_ID.to_bytes(2, "little"),
            DFU_VENDOR_ID.to_bytes(2, "little"),
            DFU_SPECIFICATION.to_bytes(2, "little"),
            b"UFD",
            b"\x10",
        )
    )
    partial = _fit() + suffix
    crc = 0xFFFFFFFF
    for byte in partial:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xEDB88320 if crc & 1 else crc >> 1
    return partial + crc.to_bytes(4, "little")


def _local(path: Path, *, serial: str | None = None) -> LocalUsbPluto:
    return LocalUsbPluto(
        usb_path=str(path),
        bus_number=3,
        device_number=17,
        product="PlutoSDR+ with timestamp support",
        serial=serial,
        speed_mbps=480,
        interface_count=7,
        host_network_interfaces=(
            HostNetworkInterface(name="enx001", ipv4_addresses=("192.168.2.10",)),
        ),
        terminal_devices=("/dev/ttyACM0",),
        storage_devices=("/dev/sdb1",),
    )


def _lan_iio_facts(*, serial: str = "SERIAL_A") -> dict[str, object]:
    return {
        "hw_serial": serial,
        "hw_model": "Analog Devices PlutoSDR Rev.C (Z7010/AD9363)",
        "fw_version": bootstrap.CANONICAL_POLICY.device_firmware,
        "ad9361-phy,model": "ad9361",
        "iio,buffer-metadata": "1",
        "device_names": ("ad9361-phy", "cf-ad9361-lpc"),
        "cf-ad9361-lpc,scan_channels": (
            "voltage0",
            "voltage1",
            "voltage2",
            "voltage3",
        ),
    }


def _install_lan_ssh_fake(
    monkeypatch: pytest.MonkeyPatch,
    *,
    remote_serial: str,
) -> tuple[list[list[str]], list[bytes]]:
    spawned_arguments: list[list[str]] = []
    submitted_passwords: list[bytes] = []

    class SuccessfulChild:
        exitstatus = 0
        signalstatus = None

        def __init__(self, output: bytes) -> None:
            self.before = b""
            self._output = output
            self._expects = 0

        def expect(self, patterns: object, timeout: float | None = None) -> int:
            del patterns, timeout
            self._expects += 1
            if self._expects == 1:
                self.before = b""
                return 0
            self.before = self._output
            return 1

        def sendline(self, value: bytes) -> None:
            submitted_passwords.append(value)

        def close(self, force: bool = False) -> None:
            del force

    def spawn(binary: str, arguments: list[str], **kwargs: object) -> SuccessfulChild:
        del kwargs
        assert binary == "ssh"
        spawned_arguments.append(list(arguments))
        if "StrictHostKeyChecking=accept-new" in arguments:
            known_hosts_argument = next(
                item for item in arguments if item.startswith("UserKnownHostsFile=")
            )
            Path(known_hosts_argument.partition("=")[2]).write_text(
                "192.168.1.20 ssh-ed25519 AAAATESTKEY\n"
            )
            return SuccessfulChild(b"")
        return SuccessfulChild(f"serial={remote_serial}\n".encode())

    import pexpect

    monkeypatch.setattr(pexpect, "spawn", spawn)
    return spawned_arguments, submitted_passwords


@pytest.fixture
def planned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[bootstrap.BootstrapPlan, bytes, Path]:
    usb_root = tmp_path / "usb"
    target = usb_root / "3-11"
    target.mkdir(parents=True)
    image = tmp_path / "canonical.dfu"
    image.write_bytes(_dfu())
    policy = bootstrap.BOOTSTRAP_POLICY.model_copy(
        update={
            "asset_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
            "device_firmware": "v5",
        }
    )
    monkeypatch.setattr(bootstrap, "_USB_ROOT", usb_root)
    monkeypatch.setattr(bootstrap, "BOOTSTRAP_POLICY", policy)
    monkeypatch.setattr(bootstrap, "scan_local_usb_plutos", lambda: (_local(target),))
    monkeypatch.setattr(bootstrap, "_attest_partition", lambda target, part: Path("/dev/sdb"))
    monkeypatch.setattr(
        bootstrap,
        "inspect_bound_iiod",
        lambda interface: {
            "hw_serial": "",
            "hw_model": "Analog Devices PlutoSDR Rev.C (Z7010-AD9363A)",
            "fw_version": "v0.32-dirty",
            "ad9361-phy,model": "ad9363a",
        },
    )
    plan, frm = bootstrap.prepare_bootstrap_plan(image, target)
    return plan, frm, target


def test_prepare_is_canonical_path_bound_and_read_only(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
) -> None:
    plan, frm, target = planned

    assert plan.usb_sysfs_path == str(target)
    assert plan.confirmation_phrase == "BOOTSTRAP 3-11"
    assert plan.partition == "/dev/sdb1"
    assert plan.block_device == "/dev/sdb"
    assert plan.before_firmware == "v0.32-dirty"
    assert hashlib.sha256(frm).hexdigest() == plan.frm_sha256


def test_prepare_rejects_an_image_outside_immutable_policy(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, _, target = planned
    monkeypatch.setattr(
        bootstrap,
        "BOOTSTRAP_POLICY",
        bootstrap.BOOTSTRAP_POLICY.model_copy(update={"asset_sha256": "0" * 64}),
    )

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="exact qualified DFU"):
        bootstrap.prepare_bootstrap_plan(Path(plan.image_path), target)


def test_prepare_refuses_to_bypass_normal_serial_flow(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, _, target = planned
    monkeypatch.setattr(
        bootstrap,
        "scan_local_usb_plutos",
        lambda: (_local(target, serial="SERIAL_A"),),
    )

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="firmware flash"):
        bootstrap.prepare_bootstrap_plan(Path(plan.image_path), target)


def test_usb_ssh_enrollment_for_path_a_never_accepts_serial_b(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    usb_root = tmp_path / "usb"
    target = usb_root / "3-8"
    target.mkdir(parents=True)
    monkeypatch.setattr(bootstrap, "_USB_ROOT", usb_root)
    monkeypatch.setattr(
        bootstrap,
        "_one_local_target",
        lambda path: _local(target, serial="SERIAL_A"),
    )
    monkeypatch.setattr(
        bootstrap,
        "_require_usb_ssh_route",
        lambda interface, host: pytest.fail("legacy route preflight must not run"),
    )
    route_preflights: list[str] = []

    class WrongRadioChild:
        before = b"serial=SERIAL_B\n"
        exitstatus = 0
        signalstatus = None

        def expect(self, patterns: object, timeout: float | None = None) -> int:
            del patterns, timeout
            return 1

        def sendline(self, value: bytes) -> None:
            del value

        def close(self, force: bool = False) -> None:
            del force

    import pexpect

    spawned_arguments: list[str] = []

    def spawn(binary: str, arguments: list[str], **kwargs: object) -> WrongRadioChild:
        del binary, kwargs
        spawned_arguments.extend(arguments)
        return WrongRadioChild()

    monkeypatch.setattr(pexpect, "spawn", spawn)
    destination = tmp_path / "SERIAL_A.known_hosts"

    with pytest.raises(
        bootstrap.BootstrapFirmwareError,
        match="attested serial 'SERIAL_B', expected 'SERIAL_A'",
    ):
        bootstrap.enroll_bound_usb_ssh_host_key(
            serial="SERIAL_A",
            usb_sysfs_path=target,
            known_hosts_file=destination,
            password="unused",
            route_preflight=lambda: route_preflights.append("verified"),
        )

    assert not destination.exists()
    assert route_preflights == ["verified"]
    assert "GlobalKnownHostsFile=/dev/null" in spawned_arguments


def test_bound_ssh_bootstrap_upload_uses_only_the_selected_known_hosts_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("placeholder\n")
    known_hosts.chmod(0o600)
    spawned_arguments: list[str] = []

    class SuccessfulChild:
        before = b""
        exitstatus = 0
        signalstatus = None

        def expect(self, patterns: object, timeout: float | None = None) -> int:
            del patterns, timeout
            return 1

        def close(self, force: bool = False) -> None:
            del force

    def spawn(binary: str, arguments: list[str], **kwargs: object) -> SuccessfulChild:
        del binary, kwargs
        spawned_arguments.extend(arguments)
        return SuccessfulChild()

    import pexpect

    monkeypatch.setattr(pexpect, "spawn", spawn)
    transport = bootstrap.BoundSshBootstrapTransport(
        interface=None,
        password="analog",
        known_hosts_file=known_hosts,
    )

    transport.upload_frm(b"firmware")

    assert f"UserKnownHostsFile={known_hosts}" in spawned_arguments
    assert "GlobalKnownHostsFile=/dev/null" in spawned_arguments


def test_lan_ssh_enrollment_attests_then_uses_isolated_tofu_and_pinned_sessions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inspected_hosts: list[str] = []

    def inspect(host: str) -> dict[str, object]:
        inspected_hosts.append(host)
        return _lan_iio_facts()

    monkeypatch.setattr(bootstrap, "_inspect_iio_context", inspect)
    monkeypatch.setattr(bootstrap, "_run_output", lambda argv, timeout_s: "SHA256:key radio")
    spawned, passwords = _install_lan_ssh_fake(monkeypatch, remote_serial="SERIAL_A")
    destination = tmp_path / "trust" / "SERIAL_A.known_hosts"
    plan = bootstrap.prepare_lan_ssh_host_key_enrollment(
        serial="SERIAL_A",
        host="192.168.1.20",
        known_hosts_file=destination,
        profile_id="libiio-metadata-v6",
    )

    result = bootstrap.execute_lan_ssh_host_key_enrollment(
        plan,
        confirmation="TRUST LAN SSH SERIAL_A 192.168.1.20",
    )

    assert inspected_hosts == ["192.168.1.20", "192.168.1.20"]
    assert plan.confirmation_phrase == "TRUST LAN SSH SERIAL_A 192.168.1.20"
    assert result["trust_model"] == "explicit_lan_tofu"
    assert result["serial"] == "SERIAL_A"
    assert result["metadata_abi"] == 1
    assert result["iio_layout"] == "tx-capable-2r2t-profile-tandem-v1"
    assert destination.read_text() == "192.168.1.20 ssh-ed25519 AAAATESTKEY\n"
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert passwords == [b"analog", b"analog"]
    assert len(spawned) == 2
    assert "StrictHostKeyChecking=accept-new" in spawned[0]
    assert "StrictHostKeyChecking=yes" in spawned[1]
    for arguments in spawned:
        assert arguments[:2] == ["-F", "/dev/null"]
        assert "GlobalKnownHostsFile=/dev/null" in arguments
        assert "PubkeyAuthentication=no" in arguments
        assert "PreferredAuthentications=password" in arguments
        assert sum(item.startswith("UserKnownHostsFile=") for item in arguments) == 1


def test_lan_ssh_enrollment_accepts_explicit_single_rx_layout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    facts = _lan_iio_facts()
    facts.update(
        {
            "fw_version": "v0.48-plutoplus-spf-iq-direct-async-v3",
            "iio,buffer-metadata": "3",
            "device_names": (
                "ad9361-phy",
                "cf-ad9361-lpc",
                "cf-ad9361-dds-core-lpc",
                "tandem-agc",
            ),
            "cf-ad9361-lpc,scan_channels": ("voltage0", "voltage1"),
        }
    )
    monkeypatch.setattr(bootstrap, "_inspect_iio_context", lambda host: facts)

    plan = bootstrap.prepare_lan_ssh_host_key_enrollment(
        serial="SERIAL_A",
        host="192.168.1.20",
        known_hosts_file=tmp_path / "SERIAL_A.known_hosts",
        profile_id="iq-direct-async-v3-release",
        iio_layout="tx-capable-1r1t-v1",
    )

    assert plan.expected_firmware == "v0.48-plutoplus-spf-iq-direct-async-v3"
    assert plan.expected_metadata_abi == 3
    assert plan.expected_tandem_agc is True
    assert plan.iio_layout == "tx-capable-1r1t-v1"


def test_lan_ssh_enrollment_rejects_single_rx_runtime_under_default_layout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    facts = _lan_iio_facts()
    facts.update(
        {
            "fw_version": "v0.48-plutoplus-spf-iq-direct-async-v3",
            "iio,buffer-metadata": "3",
            "device_names": (
                "ad9361-phy",
                "cf-ad9361-lpc",
                "cf-ad9361-dds-core-lpc",
                "tandem-agc",
            ),
            "cf-ad9361-lpc,scan_channels": ("voltage0", "voltage1"),
        }
    )
    monkeypatch.setattr(bootstrap, "_inspect_iio_context", lambda host: facts)

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="runtime RX scan layout"):
        bootstrap.prepare_lan_ssh_host_key_enrollment(
            serial="SERIAL_A",
            host="192.168.1.20",
            known_hosts_file=tmp_path / "SERIAL_A.known_hosts",
            profile_id="iq-direct-async-v3-release",
        )


def test_lan_ssh_enrollment_rejects_pinned_remote_serial_mismatch_without_publish(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bootstrap, "_inspect_iio_context", lambda host: _lan_iio_facts())
    monkeypatch.setattr(bootstrap, "_run_output", lambda argv, timeout_s: "unused")
    spawned, _passwords = _install_lan_ssh_fake(monkeypatch, remote_serial="SERIAL_MITM")
    destination = tmp_path / "trust" / "SERIAL_A.known_hosts"
    plan = bootstrap.prepare_lan_ssh_host_key_enrollment(
        serial="SERIAL_A",
        host="192.168.1.20",
        known_hosts_file=destination,
        profile_id="libiio-metadata-v6",
    )

    with pytest.raises(
        bootstrap.BootstrapFirmwareError,
        match="pinned LAN SSH endpoint attested serial 'SERIAL_MITM', expected 'SERIAL_A'",
    ):
        bootstrap.execute_lan_ssh_host_key_enrollment(
            plan,
            confirmation=plan.confirmation_phrase,
        )

    assert len(spawned) == 2
    assert not destination.exists()
    assert not tuple(destination.parent.glob(f".{destination.name}.*"))


def test_lan_ssh_enrollment_rejects_iio_serial_mismatch_before_tofu(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        bootstrap,
        "_inspect_iio_context",
        lambda host: _lan_iio_facts(serial="SERIAL_OTHER"),
    )

    def unexpected_spawn(*args: object, **kwargs: object) -> object:
        pytest.fail(f"IIO identity mismatch must prevent SSH TOFU: {args!r} {kwargs!r}")

    import pexpect

    monkeypatch.setattr(pexpect, "spawn", unexpected_spawn)
    with pytest.raises(
        bootstrap.BootstrapFirmwareError,
        match="attested serial 'SERIAL_OTHER', expected 'SERIAL_A'",
    ):
        bootstrap.prepare_lan_ssh_host_key_enrollment(
            serial="SERIAL_A",
            host="192.168.1.20",
            known_hosts_file=tmp_path / "SERIAL_A.known_hosts",
            profile_id="libiio-metadata-v6",
        )


def test_lan_ssh_enrollment_refuses_existing_destination_before_network_access(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "SERIAL_A.known_hosts"
    destination.write_text("keep\n")

    def unexpected_inspection(host: str) -> dict[str, object]:
        pytest.fail(f"existing destination must fail before inspecting {host}")

    monkeypatch.setattr(bootstrap, "_inspect_iio_context", unexpected_inspection)

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="already exists"):
        bootstrap.prepare_lan_ssh_host_key_enrollment(
            serial="SERIAL_A",
            host="192.168.1.20",
            known_hosts_file=destination,
            profile_id="libiio-metadata-v6",
        )

    assert destination.read_text() == "keep\n"


def test_lan_ssh_enrollment_requires_exact_serial_and_host_confirmation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bootstrap, "_inspect_iio_context", lambda host: _lan_iio_facts())
    plan = bootstrap.prepare_lan_ssh_host_key_enrollment(
        serial="SERIAL_A",
        host="192.168.1.20",
        known_hosts_file=tmp_path / "SERIAL_A.known_hosts",
        profile_id="libiio-metadata-v6",
    )

    def unexpected_spawn(*args: object, **kwargs: object) -> object:
        pytest.fail(f"wrong confirmation must not start SSH: {args!r} {kwargs!r}")

    import pexpect

    monkeypatch.setattr(pexpect, "spawn", unexpected_spawn)
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="confirmation must be exactly"):
        bootstrap.execute_lan_ssh_host_key_enrollment(
            plan,
            confirmation="TRUST LAN SSH SERIAL_A 192.168.1.21",
        )


@pytest.mark.parametrize(
    "host",
    ("radio.local", "8.8.8.8", "127.0.0.1", "192.168.2.1"),
)
def test_lan_ssh_enrollment_accepts_only_literal_private_lan_ipv4(
    host: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_inspection(candidate: str) -> dict[str, object]:
        pytest.fail(f"invalid LAN host must fail before IIOD access: {candidate}")

    monkeypatch.setattr(bootstrap, "_inspect_iio_context", unexpected_inspection)
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="LAN SSH"):
        bootstrap.prepare_lan_ssh_host_key_enrollment(
            serial="SERIAL_A",
            host=host,
            known_hosts_file=tmp_path / "SERIAL_A.known_hosts",
            profile_id="libiio-metadata-v6",
        )


def test_selected_forward_profile_is_exact_and_blank_recovery_stays_canonical(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canonical_plan, _, target = planned
    image = Path(canonical_plan.image_path)
    policy = bootstrap.TANDEM_V6_DEVELOPMENT_POLICY.model_copy(
        update={
            "asset_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
            "fit_body_sha256": canonical_plan.fit_sha256,
            "fit_body_size": canonical_plan.fit_size,
        }
    )
    profile_id = policy.profile_id
    monkeypatch.setitem(
        bootstrap.STANDALONE_FLASH_PROFILES,
        profile_id,
        bootstrap.StandaloneFlashProfile(policy, 2, True),
    )
    monkeypatch.setattr(
        bootstrap,
        "scan_local_usb_plutos",
        lambda: (_local(target, serial="SERIAL_A"),),
    )
    monkeypatch.setattr(
        bootstrap,
        "inspect_bound_iiod",
        lambda interface: {
            "hw_serial": "SERIAL_A",
            "hw_model": "Analog Devices PlutoSDR Rev.C",
            "fw_version": "v6",
            "ad9361-phy,model": "ad9361",
        },
    )

    plan, _ = bootstrap.prepare_usb_flash_plan(
        image,
        target,
        mutation_profile_id=profile_id,
    )

    assert plan.mutation_profile_id == profile_id
    assert plan.expected_metadata_abi == 2
    assert plan.expected_tandem_agc is True
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="blank-serial recovery"):
        bootstrap.prepare_usb_flash_plan(
            image,
            target,
            force_blank_serial=True,
            mutation_profile_id=profile_id,
        )


def test_latch_clear_persistence_requires_distinct_promotion_profile() -> None:
    ram = bootstrap.STANDALONE_FLASH_PROFILES["libiio-metadata-v6-tandem-latch-clear-ram"]
    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "libiio-metadata-v6-tandem-latch-clear-persistent-promotion"
    ]

    assert ram.persistent_allowed is False
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != ram.policy.profile_id
    assert promotion.policy.asset_sha256 == ram.policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == ram.policy.fit_body_sha256
    assert promotion.policy.device_firmware == ram.policy.device_firmware
    assert promotion.metadata_abi == ram.metadata_abi == 2
    assert promotion.tandem_agc is ram.tandem_agc is True


def test_tandem_v7_ram_profile_remains_distinct_from_persistent_promotion() -> None:
    policy = bootstrap.TANDEM_AGC_V7_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]
    promotion = bootstrap.STANDALONE_FLASH_PROFILES["tandem-agc-v7-release-persistent-promotion"]

    assert policy.release_tag == "v0.40-plutoplus-spf-tandem-agc-v7"
    assert policy.device_firmware == policy.release_tag
    assert policy.source_commit == "e0049c2d0077770eeb1f6850b957878a373623d9"
    assert policy.asset_sha256 == (
        "4fe286f9756e3c721d5322ba9c18831f43ab4678c34bb9ef7f238cbb1236debe"
    )
    assert policy.fit_body_sha256 == (
        "4c19876d09082adfdbd255726e84be397eb4e18a4c0d96b9722d7d543c2ebae7"
    )
    assert policy.fit_body_size == 12_776_823
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 2
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 2
    assert promotion.tandem_agc is profile.tandem_agc is True


def test_single_rx_metadata_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.SINGLE_RX_METADATA_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "plutoplus-spf-single-rx-metadata-rc1-c83345490234"
    assert policy.device_firmware == "v0.42-plutoplus-spf-single-rx-metadata-rc1"
    assert policy.source_commit == "c833454902343843e4af7f3f6c97c40d4a809c90"
    assert policy.asset_sha256 == (
        "3d38a74234823937995e20c32099f61923284df50b530f1e39df1b72f5e80aaf"
    )
    assert policy.fit_body_sha256 == (
        "dff0c0f4d607beb5c5adc050e9cf6d2bbb09d1cd5c13a7c57a4771c2cbf17dab"
    )
    assert policy.fit_body_size == 12_793_263
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v1_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_BURST_V1_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-burst-v1-rc1-fdbe3ffaed60"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v1-rc1"
    assert policy.source_commit == "fdbe3ffaed604cc83f89252a10d2ec8b51b5be58"
    assert policy.asset_sha256 == (
        "9024ed3c0ce38efeaf2e30dd71f903e2d65a234b90e7af175d3c196042dc6591"
    )
    assert policy.fit_body_sha256 == (
        "b9ceebdbadf144e91be78c2b87aad30691f3ade068f91ad8ab61c72b1b4035d4"
    )
    assert policy.fit_body_size == 12_796_131
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v1_rc2_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_BURST_V1_RC2_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-burst-v1-rc2-b046b80fd280"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v1-rc2"
    assert policy.source_commit == "b046b80fd280dc827b8e0eef75374cda8bdf15a6"
    assert policy.asset_sha256 == (
        "2164eed7450cfe8e29ea1e57ee1b556c06e912a4bbca6f186721f0ecc744d0b8"
    )
    assert policy.fit_body_sha256 == (
        "8c06c17aecebb724e021470f43f31440ed850327ac7fd4d4b0238c5a3563eda7"
    )
    assert policy.fit_body_size == 12_796_723
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v1_rc3_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_BURST_V1_RC3_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-burst-v1-rc3-19abd4a4184b"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v1-rc3"
    assert policy.source_commit == "19abd4a4184b155153eaf1d1b7fd3b393bcb6ace"
    assert policy.asset_sha256 == (
        "18f0ce26e4c242f24fcacbd04e71b633e24ccf5b740332a263dc15e778a231fa"
    )
    assert policy.fit_body_sha256 == (
        "0f46a47d41c994c71c4d58d409cfe73ec90b198a07553586a5188ae4321230f9"
    )
    assert policy.fit_body_size == 12_796_875
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v1_rc5_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_BURST_V1_RC5_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-burst-v1-rc5-58f382f69776"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v1-rc5"
    assert policy.source_commit == "58f382f69776f39b04eac9e289064d6e22edd433"
    assert policy.asset_sha256 == (
        "ba364191cdfd0eb17af81d952f92d69481c7e31fbcdd8baac79590eab8afe98c"
    )
    assert policy.fit_body_sha256 == (
        "bd888473054b269643e94e599f835a71fad2ed8cb08f21258c5f418bfd380aab"
    )
    assert policy.fit_body_size == 12_793_407
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v2_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_BURST_V2_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-burst-v2-rc1-e2a6458ae9fa"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v2-rc1"
    assert policy.source_commit == "e2a6458ae9fabafdf4a7dfa56bc9294d5355bc3d"
    assert policy.asset_sha256 == (
        "c1e80d1f5748e33e7668a2641961e4de07e725d5b8c6588830f61e45c7a14b60"
    )
    assert policy.fit_body_sha256 == (
        "4088680502052e828e81380dad0a9b0aa9ae0cf4a0c891933897f62e2fdcabd4"
    )
    assert policy.fit_body_size == 12_797_471
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v2_rc2_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_BURST_V2_RC2_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-burst-v2-rc2-1b811c744012"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v2-rc2"
    assert policy.source_commit == "1b811c744012227f01f19a79af17e2d9ba8ca90b"
    assert policy.asset_sha256 == (
        "284e5f87e853055ee182c2caa9db8bdacae34a9b20d0f3187dd001f87c0cf011"
    )
    assert policy.fit_body_sha256 == (
        "c4f517cb3f442617d6154c1e44779c30181ad4af44325b32300fc5413b7e4891"
    )
    assert policy.fit_body_size == 12_797_859
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v2_rc3_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_BURST_V2_RC3_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-burst-v2-rc3-29d61452badb"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v2-rc3"
    assert policy.source_commit == "29d61452badb364ca4ab95278de720514ee87a2c"
    assert policy.asset_sha256 == (
        "f13576d89548416a85b11486d22203acfab5166d97e85e49980a973bd763a599"
    )
    assert policy.fit_body_sha256 == (
        "8f788bb1af9f392b2decfcda0477749971083a4edd3d28638bbab550e60aec80"
    )
    assert policy.fit_body_size == 12_797_807
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_burst_v2_release_requires_distinct_persistent_promotion() -> None:
    policy = bootstrap.DDR_BURST_V2_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]
    promotion = bootstrap.STANDALONE_FLASH_PROFILES["ddr-burst-v2-release-persistent-promotion"]

    assert policy.release_tag == "v0.42-plutoplus-spf-ddr-burst-v2"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v2"
    assert policy.source_commit == "3cc434da22a655937dc0c2d2e6fb9d97b4b8d1e5"
    assert policy.asset_sha256 == (
        "274506a9ce3f283eb9d5cf4cc254ad294c669d70647fa656ebc051358ccb5ad0"
    )
    assert policy.fit_body_sha256 == (
        "ff93c3335f61f224ae85b414e83d2acab1a2bfd47daa2183ad920586ba94187b"
    )
    assert policy.fit_body_size == 12_798_367
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.fit_body_size == policy.fit_body_size
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is True
    assert promotion.ddr_burst_max_iq_bytes == profile.ddr_burst_max_iq_bytes
    assert promotion.ddr_burst_reserve_bytes == profile.ddr_burst_reserve_bytes


def test_ddr_capacity_test_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_CAPACITY_TEST_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-capacity-test-rc1-84f05685a590"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-capacity-test-rc1"
    assert policy.source_commit == "84f05685a59007a01448628bf0f2be258594ee87"
    assert policy.asset_name == ("plutoplus-spf-ddr-capacity-test-rc1-84f05685a590-pluto.dfu")
    assert policy.asset_sha256 == (
        "eab63fd6003751ee007230cdaafab341a93bbe830e71747166cac5be777f11ce"
    )
    assert policy.fit_body_sha256 == (
        "510f5848442376bb2f03ded4390ad916de074791fff2f4bd85c37aa96f263338"
    )
    assert policy.fit_body_size == 12_798_519
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 300_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_ring_v1_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_RING_V1_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-ring-v1-rc1-d6b3029aa6f2"
    assert policy.device_firmware == "v0.43-plutoplus-spf-ddr-ring-v1-rc1"
    assert policy.source_commit == "d6b3029aa6f21810f754fffd56428c149479ef05"
    assert policy.asset_name == "plutoplus-spf-ddr-ring-v1-rc1-d6b3029aa6f2-pluto.dfu"
    assert policy.asset_sha256 == (
        "3dddf1eefed9ad87981183febddb7c3f9ae3cd43aa8c8c74901bb0b2ce3d9f7e"
    )
    assert policy.fit_body_sha256 == (
        "9d350b9fd94f2e1f350d368458309a69cf412100bdb472b8f1c792d4cb16abfe"
    )
    assert policy.fit_body_size == 12_809_275
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_ring_v1_rc2_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_RING_V1_RC2_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-ring-v1-rc2-33fe77ca6319"
    assert policy.device_firmware == "v0.43-plutoplus-spf-ddr-ring-v1-rc2"
    assert policy.source_commit == "33fe77ca631961d5230e678fddc0d802f1522d68"
    assert policy.asset_name == "plutoplus-spf-ddr-ring-v1-rc2-33fe77ca6319-pluto.dfu"
    assert policy.asset_sha256 == (
        "0da8fc12ac8677b18b17f203903cd3e65dca171d31d65f6ba25c6d5702066f91"
    )
    assert policy.fit_body_sha256 == (
        "19476b9f88e80cff1bfc34f42ad78a090eb35b6dd08ebc8339b855db5380462e"
    )
    assert policy.fit_body_size == 12_809_955
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_ring_prefill_v1_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.DDR_RING_PREFILL_V1_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "ddr-ring-prefill-v1-rc1-ac100b76ec75"
    assert policy.device_firmware == "v0.44-plutoplus-spf-ddr-ring-prefill-v1-rc1"
    assert policy.source_commit == "ac100b76ec7577f74df92bdca678ef6a4ccc664b"
    assert policy.asset_name == "plutoplus-spf-ddr-ring-prefill-v1-rc1-ac100b76ec75-pluto.dfu"
    assert policy.asset_sha256 == (
        "0107fb1d57be2ade703bc6950ff64a20c9cf6efb06f3eb4ea71dabecbb4343fa"
    )
    assert policy.fit_body_sha256 == (
        "ee61df2729cfd5e8f4b8f5c8b24994a56ae5f7b280f0a2ea7044372c0721e78e"
    )
    assert policy.fit_body_size == 12_809_531
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_ddr_ring_prefill_v1_release_requires_distinct_persistent_promotion() -> None:
    policy = bootstrap.DDR_RING_PREFILL_V1_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]
    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "ddr-ring-prefill-v1-release-persistent-promotion"
    ]

    assert policy.release_tag == "v0.44-plutoplus-spf-ddr-ring-prefill-v1"
    assert policy.device_firmware == "v0.44-plutoplus-spf-ddr-ring-prefill-v1"
    assert policy.source_commit == "0c49d6837847cefba9b139106dcffb1942f0ee22"
    assert policy.asset_name == "plutoplus-spf-ddr-ring-prefill-v1-0c49d6837847-pluto.dfu"
    assert policy.asset_sha256 == (
        "eb7d39f2f456d79f005239ddcff204166c9c607cd3647f1dd90464f99f439925"
    )
    assert policy.fit_body_sha256 == (
        "589a33b865161ac5820031ae0666d7b04b5346f0aad56fc422dd94a50f43c24d"
    )
    assert policy.fit_body_size == 12_809_519
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.fit_body_size == policy.fit_body_size
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is True
    assert promotion.ddr_burst_max_iq_bytes == profile.ddr_burst_max_iq_bytes
    assert promotion.ddr_burst_reserve_bytes == profile.ddr_burst_reserve_bytes
    assert promotion.ddr_ring_max_iq_bytes == profile.ddr_ring_max_iq_bytes
    assert promotion.ddr_ring_modes == profile.ddr_ring_modes == "finite,continuous"
    assert promotion.buffer_metadata_status is profile.buffer_metadata_status is True


def test_iio_throughput_hold_v1_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_HOLD_V1_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-hold-v1-rc1-425b20b352cc"
    assert policy.device_firmware == "v0.45-plutoplus-spf-iio-throughput-hold-v1-rc1"
    assert policy.source_commit == "425b20b352ccaba697cb90b5d95db00635f80118"
    assert policy.asset_name == "plutoplus-spf-iio-throughput-hold-v1-rc1-425b20b352cc-pluto.dfu"
    assert policy.asset_sha256 == (
        "c10dbf365099f718cb0134b1be8a01fca24db7028e55a98d9340813d3c9f35e4"
    )
    assert policy.fit_body_sha256 == (
        "869a4de6b608ba3801f891bb4ca097a48adc7fafb49a20cad2a336cf063972be"
    )
    assert policy.fit_body_size == 12_811_503
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_hold_v2_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_HOLD_V2_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-hold-v2-rc1-843744ac9ac5"
    assert policy.device_firmware == "v0.45-plutoplus-spf-iio-throughput-hold-v2-rc1"
    assert policy.source_commit == "843744ac9ac5223b197173c6375c92f29f3bab8c"
    assert policy.asset_name == "plutoplus-spf-iio-throughput-hold-v2-rc1-843744ac9ac5-pluto.dfu"
    assert policy.asset_sha256 == (
        "f8b81c5f21cf471d1b9e6ef150a0360e84d0e42138f7c934e7e5a99aa30d353f"
    )
    assert policy.fit_body_sha256 == (
        "e87cf0ff5c5ab2eb2f9a7cfe61a85454bc93e0e1bc345103a6abcef69072b4f6"
    )
    assert policy.fit_body_size == 12_811_591
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_timing_v1_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_TIMING_V1_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-timing-v1-rc1-c29689931b6d"
    assert policy.device_firmware == "v0.45-plutoplus-spf-iio-throughput-timing-v1-rc1"
    assert policy.source_commit == "c29689931b6dc7f400c5f404130920e1392b2f27"
    assert policy.asset_name == "plutoplus-spf-iio-throughput-timing-v1-rc1-c29689931b6d-pluto.dfu"
    assert policy.asset_sha256 == (
        "e6098cb32d399a04c9e02737026e17594e4f2860bcf4df7c0b41fac80c9d09b2"
    )
    assert policy.fit_body_sha256 == (
        "dbedb588c8cb59d52b893450ed9f54769699ba0339c46e77fb7abbfcb7468db4"
    )
    assert policy.fit_body_size == 12_813_319
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity is None
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_affinity_v1_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_AFFINITY_V1_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-affinity-v1-rc1-bd1a386167c2"
    assert policy.device_firmware == "v0.45-plutoplus-spf-iio-throughput-affinity-v1-rc1"
    assert policy.source_commit == "bd1a386167c218869d8f8303ed04be10b5a08ff6"
    assert (
        policy.asset_name == "plutoplus-spf-iio-throughput-affinity-v1-rc1-bd1a386167c2-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "a317aa690d045676a2af169cf0e7e04d210b2e3788e7cc23c3daf61718596417"
    )
    assert policy.fit_body_sha256 == (
        "395fe83f506e8287d48c827b1b0bcc24014f8a0b05e94f2e63c183db7b0d9f3a"
    )
    assert policy.fit_body_size == 12_813_507
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity == 1
    assert profile.iiod_rw_cpu_affinity is None
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_rw_affinity_v2_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_RW_AFFINITY_V2_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-rw-affinity-v2-rc1-6d0ece066f2f"
    assert policy.device_firmware == "v0.45-plutoplus-spf-iio-throughput-rw-affinity-v2-rc1"
    assert policy.source_commit == "6d0ece066f2f780dbb558358cf6d64ce089e8ee7"
    assert policy.asset_name == (
        "plutoplus-spf-iio-throughput-rw-affinity-v2-rc1-6d0ece066f2f-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "5ef822b253e7bdd46cae2bc0fc291863911e0057de3e8321a9af56097fce2361"
    )
    assert policy.fit_body_sha256 == (
        "0f975c56eceace56c4335f64c13ff4583951b4e695154251052389966b7c148c"
    )
    assert policy.fit_body_size == 12_814_483
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_sampler_poll_v3_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_SAMPLER_POLL_V3_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-sampler-poll-v3-rc1-ce48c010c02e"
    assert policy.device_firmware == "v0.45-plutoplus-spf-iio-throughput-sampler-poll-v3-rc1"
    assert policy.source_commit == "ce48c010c02efee1c02019d13cd424e996554f68"
    assert policy.asset_name == (
        "plutoplus-spf-iio-throughput-sampler-poll-v3-rc1-ce48c010c02e-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "023c4acb3288321749c001be74b8d081938efbdc62f44198e543cc43eb8290e0"
    )
    assert policy.fit_body_sha256 == (
        "4b883008ed030255de98fa35ca0162159136758f972e2498881687976d5f2e23"
    )
    assert policy.fit_body_size == 12_814_463
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_refill_sampler_v4_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_REFILL_SAMPLER_V4_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-refill-sampler-v4-rc1-854a719f4d8a"
    assert policy.device_firmware == ("v0.45-plutoplus-spf-iio-throughput-refill-sampler-v4-rc1")
    assert policy.source_commit == "854a719f4d8a39eb3a7da708eb6f56360971f917"
    assert policy.asset_name == (
        "plutoplus-spf-iio-throughput-refill-sampler-v4-rc1-854a719f4d8a-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "cc26011083192b3f83a105ba47d25e25ed2ce102948eb24ad12c23297ced73b6"
    )
    assert policy.fit_body_sha256 == (
        "f2c20aea76f8a3de6fc90d1fbe5213283494abb4c29debc58afa62c1c3fe481a"
    )
    assert policy.fit_body_size == 12_814_523
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_sampler_wake_v5_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_SAMPLER_WAKE_V5_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-sampler-wake-v5-rc1-3ac0dd51035a"
    assert policy.device_firmware == ("v0.45-plutoplus-spf-iio-throughput-sampler-wake-v5-rc1")
    assert policy.source_commit == "3ac0dd51035ad739185efbe9cf4332c861b89704"
    assert policy.asset_name == (
        "plutoplus-spf-iio-throughput-sampler-wake-v5-rc1-3ac0dd51035a-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "c0a86b4426b5ac951be8f0a84af1f8012842c6da57967f160af4b029073d84ef"
    )
    assert policy.fit_body_sha256 == (
        "c510c25b08972eaf2e81c1e1d8c30316bf7da9de3bd3ba05b6998236d6c5cb00"
    )
    assert policy.fit_body_size == 12_814_507
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_coverage_window_v6_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-coverage-window-v6-rc1-1cbc115b2ea7"
    assert policy.device_firmware == ("v0.45-plutoplus-spf-iio-throughput-coverage-window-v6-rc1")
    assert policy.source_commit == "1cbc115b2ea7aa7d1678ae1ca329ceed1af6a07c"
    assert policy.asset_name == (
        "plutoplus-spf-iio-throughput-coverage-window-v6-rc1-1cbc115b2ea7-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "7bad93cc3411b30d15c4c93472cd82a5fb5e10481f246062fae7f60f1a21207a"
    )
    assert policy.fit_body_sha256 == (
        "299ea1db5ffb2f16c52ec22e8078c1f64a09fd49cad544477ca08d21547676ca"
    )
    assert policy.fit_body_size == 12_817_103
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_coverage_window_v6_release_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_COVERAGE_WINDOW_V6_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "v0.45-plutoplus-spf-iio-throughput-coverage-window-v6"
    assert policy.device_firmware == ("v0.45-plutoplus-spf-iio-throughput-coverage-window-v6")
    assert policy.source_commit == "4f15c87033e332293711ad679a50af0109c72862"
    assert policy.asset_name == (
        "plutoplus-spf-iio-throughput-coverage-window-v6-4f15c87033e3-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "69224a5c0e927f4bb09c21b0bfc07f5d04b7998cf514c1478ccc1e2eb78dc2f8"
    )
    assert policy.fit_body_sha256 == (
        "34fce9b78c221af9be7870f81f126fc2bed89d439657104177573d37a94cee3c"
    )
    assert policy.fit_body_size == 12_817_075
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iio_throughput_buffered_sampler_v7_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IIO_THROUGHPUT_BUFFERED_SAMPLER_V7_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iio-throughput-buffered-sampler-v7-rc1-aaed8a8e38b0"
    assert policy.device_firmware == ("v0.45-plutoplus-spf-iio-throughput-buffered-sampler-v7-rc1")
    assert policy.source_commit == "aaed8a8e38b02cb9802d18102a21dcead5c94a74"
    assert policy.asset_name == (
        "plutoplus-spf-iio-throughput-buffered-sampler-v7-rc1-aaed8a8e38b0-pluto.dfu"
    )
    assert policy.asset_sha256 == (
        "9fd59860a169966d827a7dcafa57be555700faa8e3ea3e2538b31daeb64880ca"
    )
    assert policy.fit_body_sha256 == (
        "24bd04064f6e1bd7203f242a2731f947580bf51cc713ded4045eb801d98196eb"
    )
    assert policy.fit_body_size == 12_817_515
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iq_direct_async_ring_v1_rc1_profile_is_exactly_bound_and_ram_only() -> None:
    policy = bootstrap.IQ_DIRECT_ASYNC_RING_V1_RC1_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iq-direct-async-ring-v1-rc1-4af2ab74605a"
    assert policy.device_firmware == ("v0.46-plutoplus-spf-iq-direct-async-ring-v1-rc1")
    assert policy.source_commit == "4af2ab74605a62832f7f38a0eefe3b3bc1d492cf"
    assert policy.asset_name == ("plutoplus-spf-iq-direct-async-ring-v1-rc1-4af2ab74605a-pluto.dfu")
    assert policy.asset_sha256 == (
        "6b29618d186d82c6b8fa02f74073853029b7d081196cb8643b92550e09162391"
    )
    assert policy.fit_body_sha256 == (
        "47e850f4dabb5be58203991f9b4f5fefc45305335d9594210a661791ac0189e9"
    )
    assert policy.fit_body_size == 12_821_279
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert not any(
        candidate.policy.source_commit == policy.source_commit and candidate.persistent_allowed
        for candidate in bootstrap.STANDALONE_FLASH_PROFILES.values()
    )


def test_iq_direct_async_ring_v1_release_requires_distinct_persistent_promotion() -> None:
    policy = bootstrap.IQ_DIRECT_ASYNC_RING_V1_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "v0.46-plutoplus-spf-iq-direct-async-ring-v1"
    assert policy.device_firmware == "v0.46-plutoplus-spf-iq-direct-async-ring-v1"
    assert policy.source_commit == "f182a8fa0811d2e70186b8f75d06ff4d5d896140"
    assert policy.asset_name == ("plutoplus-spf-iq-direct-async-ring-v1-f182a8fa0811-pluto.dfu")
    assert policy.asset_sha256 == (
        "ac51893dac8a914621aa8eb6f5c65d324ae8f09812033aa4880dc1dad8e6d739"
    )
    assert policy.fit_body_sha256 == (
        "8dc973cd808a49392d26e69336c3b5c32dbece6903f69b30698873caa1bf79c5"
    )
    assert policy.fit_body_size == 12_821_527
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "iq-direct-async-ring-v1-release-persistent-promotion"
    ]
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.fit_body_size == policy.fit_body_size
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is True
    assert promotion.ddr_burst_max_iq_bytes == profile.ddr_burst_max_iq_bytes
    assert promotion.ddr_burst_reserve_bytes == profile.ddr_burst_reserve_bytes
    assert promotion.ddr_ring_max_iq_bytes == profile.ddr_ring_max_iq_bytes
    assert promotion.ddr_ring_modes == profile.ddr_ring_modes == "finite,continuous"
    assert promotion.buffer_metadata_status is profile.buffer_metadata_status is True
    assert promotion.buffer_metadata_timing_log is profile.buffer_metadata_timing_log is True
    assert promotion.iiod_rw_cpu_affinity == profile.iiod_rw_cpu_affinity == 1


def test_iq_direct_async_v2_release_requires_distinct_persistent_promotion() -> None:
    policy = bootstrap.IQ_DIRECT_ASYNC_V2_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "v0.47-plutoplus-spf-iq-direct-async-v2"
    assert policy.device_firmware == "v0.47-plutoplus-spf-iq-direct-async-v2"
    assert policy.source_commit == "2bab87dcd9b18c8f957ae781603e88160c8509cc"
    assert policy.asset_name == ("plutoplus-spf-iq-direct-async-v2-2bab87dcd9b1-pluto.dfu")
    assert policy.asset_sha256 == (
        "b97564524058b4b57e73ccfa60cdf1acbefaac05f90b16ccd460b0a8bb6c307d"
    )
    assert policy.fit_body_sha256 == (
        "7a198f961cd6765ebd831c21314baac0f962650541af671911c23e76db33cbc2"
    )
    assert policy.fit_body_size == 12_826_107
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert profile.buffer_metadata_timing_log is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert profile.required_iio_capabilities == (
        ("iio,buffer-direct-async", "1"),
        ("iio,buffer-direct-async-ring", "1"),
        ("iio,buffer-direct-async-overrun-policies", "drop-backlog,preserve-backlog"),
        ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
    )
    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "iq-direct-async-v2-release-persistent-promotion"
    ]
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.fit_body_size == policy.fit_body_size
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is True
    assert promotion.ddr_burst_max_iq_bytes == profile.ddr_burst_max_iq_bytes
    assert promotion.ddr_burst_reserve_bytes == profile.ddr_burst_reserve_bytes
    assert promotion.ddr_ring_max_iq_bytes == profile.ddr_ring_max_iq_bytes
    assert promotion.ddr_ring_modes == profile.ddr_ring_modes == "finite,continuous"
    assert promotion.buffer_metadata_status is profile.buffer_metadata_status is True
    assert promotion.buffer_metadata_timing_log is profile.buffer_metadata_timing_log is True
    assert promotion.iiod_rw_cpu_affinity == profile.iiod_rw_cpu_affinity == 1
    assert promotion.required_iio_capabilities == profile.required_iio_capabilities


def test_v2_return_capabilities_require_both_modes_and_drop_default() -> None:
    profile = bootstrap.STANDALONE_FLASH_PROFILES["iq-direct-async-v2-release-persistent-promotion"]
    facts = dict(profile.required_iio_capabilities)

    bootstrap._require_profile_iio_capabilities(facts, profile, transport="USB")

    facts["iio,buffer-direct-async-default-overrun-policy"] = "preserve-backlog"
    with pytest.raises(
        bootstrap.BootstrapFirmwareError,
        match="default-overrun-policy.*preserve-backlog.*drop-backlog",
    ):
        bootstrap._require_profile_iio_capabilities(facts, profile, transport="USB")


def test_issue_72_v3_candidate_is_exact_and_ram_only() -> None:
    policy = bootstrap.IQ_DIRECT_ASYNC_V3_CANDIDATE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.device_firmware == "v0.48-plutoplus-spf-iq-direct-async-v3"
    assert policy.source_commit == "322b67f9580d215c1f8362735c877f7c5ee2f89e"
    assert policy.asset_sha256 == (
        "4f981697af03a2c8fe041c7c5a932da7ce0cf66bf78e24518f7574e3738ac6a4"
    )
    assert policy.fit_body_sha256 == (
        "958e4e1d3f128bd3c90c449d674ef7f79c23afebcb23f1af9627c8e6f6f93d7e"
    )
    assert policy.fit_body_size == 12_825_599
    assert policy.hardware_qualified is False
    assert profile.persistent_allowed is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.iiod_rw_cpu_affinity == 1
    assert profile.required_iio_capabilities == (
        ("iio,buffer-direct-async", "1"),
        ("iio,buffer-direct-async-ring", "1"),
        (
            "iio,buffer-direct-async-overrun-policies",
            "drop-backlog,preserve-backlog",
        ),
        ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
    )


def test_issue_72_v3_final_trusted_bytes_require_distinct_persistent_promotion() -> None:
    policy = bootstrap.IQ_DIRECT_ASYNC_V3_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "v0.48-plutoplus-spf-iq-direct-async-v3"
    assert policy.device_firmware == "v0.48-plutoplus-spf-iq-direct-async-v3"
    assert policy.source_commit == "e3078376a6e1a8c6ea841dc69966b3880e020c70"
    assert policy.asset_name == ("plutoplus-spf-iq-direct-async-v3-e3078376a6e1-pluto.dfu")
    assert policy.asset_sha256 == (
        "cc87c36a3aad609a64b45f4a02eecf916b99a3099fa523eed1bf4526ed98995a"
    )
    assert policy.fit_body_sha256 == (
        "db777ac93d5c6f0be0cf2799808a4d06fe39264ee1e99e76001509394d75f1df"
    )
    assert policy.fit_body_size == 12_825_571
    assert policy.hardware_qualified is False
    assert profile.persistent_allowed is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.required_iio_capabilities == (
        ("iio,buffer-direct-async", "1"),
        ("iio,buffer-direct-async-ring", "1"),
        (
            "iio,buffer-direct-async-overrun-policies",
            "drop-backlog,preserve-backlog",
        ),
        ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
    )
    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "iq-direct-async-v3-release-persistent-promotion"
    ]
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.fit_body_size == policy.fit_body_size
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is True
    assert promotion.ddr_burst_max_iq_bytes == profile.ddr_burst_max_iq_bytes
    assert promotion.ddr_burst_reserve_bytes == profile.ddr_burst_reserve_bytes
    assert promotion.ddr_ring_max_iq_bytes == profile.ddr_ring_max_iq_bytes
    assert promotion.ddr_ring_modes == profile.ddr_ring_modes == "finite,continuous"
    assert promotion.buffer_metadata_status is profile.buffer_metadata_status is True
    assert promotion.buffer_metadata_timing_log is profile.buffer_metadata_timing_log is True
    assert promotion.iiod_rw_cpu_affinity == profile.iiod_rw_cpu_affinity == 1
    assert promotion.required_iio_capabilities == profile.required_iio_capabilities


def test_v4_candidate_binds_exact_200mb_dma_admission_and_is_ram_only() -> None:
    policy = bootstrap.IQ_DIRECT_ASYNC_V4_CANDIDATE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]

    assert policy.release_tag == "iq-direct-async-v4-candidate-bc00edb8c340"
    assert policy.device_firmware == "v0.49-plutoplus-spf-iq-direct-async-v4"
    assert policy.source_commit == "bc00edb8c340dd4f9b04361398cbd2c8edcc9cae"
    assert policy.asset_name == "plutoplus-spf-iq-direct-async-v4-bc00edb8c340-pluto.dfu"
    assert policy.asset_sha256 == (
        "f45524f4765d5743144703ff6f4541084ff1ab9b1ce20a77f3f6fa820a1f84b6"
    )
    assert policy.fit_body_sha256 == (
        "77f899610548d486aab2c83c4dc7170532d470b115d2bd0e8fc43e72b3bfca67"
    )
    assert policy.fit_body_size == 12_825_815
    assert policy.hardware_qualified is False
    assert profile.persistent_allowed is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.iiod_cpu_affinity is None
    assert profile.iiod_rw_cpu_affinity == 1
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.required_iio_capabilities == (
        ("iio,buffer-direct-async", "1"),
        ("iio,buffer-direct-async-exact-kernel-queue", "1"),
        ("iio,buffer-direct-async-ring", "1"),
        (
            "iio,buffer-direct-async-overrun-policies",
            "drop-backlog,preserve-backlog",
        ),
        ("iio,buffer-direct-async-default-overrun-policy", "drop-backlog"),
    )


def test_v4_release_keeps_ram_and_persistent_authority_distinct() -> None:
    ram = bootstrap.STANDALONE_FLASH_PROFILES["iq-direct-async-v4-release-ram"]
    persistent = bootstrap.STANDALONE_FLASH_PROFILES[
        "iq-direct-async-v4-release-persistent-promotion"
    ]

    assert ram.persistent_allowed is False
    assert ram.policy.hardware_qualified is False
    assert persistent.persistent_allowed is True
    assert persistent.policy.hardware_qualified is True
    assert persistent.policy.release_tag == "v0.49-plutoplus-spf-iq-direct-async-v4"
    assert persistent.policy.asset_sha256 == ram.policy.asset_sha256
    assert persistent.policy.fit_body_sha256 == ram.policy.fit_body_sha256
    assert persistent.policy.source_commit == ram.policy.source_commit
    assert persistent.required_iio_capabilities == ram.required_iio_capabilities
    assert (
        dict(persistent.required_iio_capabilities)["iio,buffer-direct-async-exact-kernel-queue"]
        == "1"
    )


def test_standalone_profile_rejects_ambiguous_or_negative_affinity() -> None:
    policy = bootstrap.IIO_THROUGHPUT_AFFINITY_V1_RC1_RAM_POLICY

    with pytest.raises(ValueError, match="mutually exclusive"):
        bootstrap.StandaloneFlashProfile(
            policy,
            3,
            True,
            persistent_allowed=False,
            iiod_cpu_affinity=1,
            iiod_rw_cpu_affinity=1,
        )
    with pytest.raises(ValueError, match="non-negative"):
        bootstrap.StandaloneFlashProfile(
            policy,
            3,
            True,
            persistent_allowed=False,
            iiod_rw_cpu_affinity=-1,
        )
    with pytest.raises(ValueError, match="non-empty and unique"):
        bootstrap.StandaloneFlashProfile(
            policy,
            3,
            True,
            required_iio_capabilities=(("duplicate", "1"), ("duplicate", "2")),
        )


def test_ddr_ring_v1_release_requires_distinct_persistent_promotion() -> None:
    policy = bootstrap.DDR_RING_V1_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]
    promotion = bootstrap.STANDALONE_FLASH_PROFILES["ddr-ring-v1-release-persistent-promotion"]

    assert policy.release_tag == "v0.43-plutoplus-spf-ddr-ring-v1"
    assert policy.device_firmware == "v0.43-plutoplus-spf-ddr-ring-v1"
    assert policy.source_commit == "49bb746577485463e32be0ef3c55bd723ea170aa"
    assert policy.asset_name == "plutoplus-spf-ddr-ring-v1-49bb74657748-pluto.dfu"
    assert policy.asset_sha256 == (
        "73714ac4caea187f69d4006d36bc461f7f9e1d1c7d6a3536997273420eac24db"
    )
    assert policy.fit_body_sha256 == (
        "9bee5cfd9cc5cc3bebf50be1ce823d7f1af2e752a9962d842a8fa605ee1df74d"
    )
    assert policy.fit_body_size == 12_809_347
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert profile.ddr_ring_max_iq_bytes == 200_000_000
    assert profile.ddr_ring_modes == "finite,continuous"
    assert profile.buffer_metadata_status is True
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.fit_body_size == policy.fit_body_size
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is True
    assert promotion.ddr_burst_max_iq_bytes == profile.ddr_burst_max_iq_bytes
    assert promotion.ddr_burst_reserve_bytes == profile.ddr_burst_reserve_bytes
    assert promotion.ddr_ring_max_iq_bytes == profile.ddr_ring_max_iq_bytes
    assert promotion.ddr_ring_modes == profile.ddr_ring_modes == "finite,continuous"
    assert promotion.buffer_metadata_status is profile.buffer_metadata_status is True


def test_ddr_burst_v1_release_requires_distinct_persistent_promotion() -> None:
    policy = bootstrap.DDR_BURST_V1_RELEASE_RAM_POLICY
    profile = bootstrap.STANDALONE_FLASH_PROFILES[policy.profile_id]
    promotion = bootstrap.STANDALONE_FLASH_PROFILES["ddr-burst-v1-release-persistent-promotion"]

    assert policy.release_tag == "v0.42-plutoplus-spf-ddr-burst-v1"
    assert policy.device_firmware == "v0.42-plutoplus-spf-ddr-burst-v1"
    assert policy.source_commit == "a6b78df100f67c1bcd2528e2fbc0c86b2a8ee2ba"
    assert policy.asset_sha256 == (
        "47bb23ff1d498a5899c4503de33bc818aa908c567eab4e0fc535602ffa296877"
    )
    assert policy.fit_body_sha256 == (
        "f40542a7b1a53f4f1b06a5733f068e7b69f1eddff7ab0eb46c0f37f9f37d295a"
    )
    assert policy.fit_body_size == 12_793_395
    assert policy.hardware_qualified is False
    assert profile.metadata_abi == 3
    assert profile.tandem_agc is True
    assert profile.persistent_allowed is False
    assert profile.ddr_burst_max_iq_bytes == 200_000_000
    assert profile.ddr_burst_reserve_bytes == 128 * 1024 * 1024
    assert promotion.persistent_allowed is True
    assert promotion.policy.profile_id != policy.profile_id
    assert promotion.policy.asset_sha256 == policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == policy.fit_body_sha256
    assert promotion.policy.fit_body_size == policy.fit_body_size
    assert promotion.policy.source_commit == policy.source_commit
    assert promotion.policy.hardware_qualified is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is True
    assert promotion.ddr_burst_max_iq_bytes == profile.ddr_burst_max_iq_bytes
    assert promotion.ddr_burst_reserve_bytes == profile.ddr_burst_reserve_bytes


def test_normal_flash_requires_matching_stable_usb_and_iiod_serial(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, _, target = planned
    monkeypatch.setattr(
        bootstrap,
        "scan_local_usb_plutos",
        lambda: (_local(target, serial="SERIAL_A"),),
    )
    monkeypatch.setattr(
        bootstrap,
        "inspect_bound_iiod",
        lambda interface: {
            "hw_serial": "SERIAL_A",
            "hw_model": "Analog Devices PlutoSDR Rev.C",
            "fw_version": "v0.37",
            "ad9361-phy,model": "ad9361",
        },
    )

    normal, _ = bootstrap.prepare_usb_flash_plan(Path(plan.image_path), target)

    assert normal.operation == "flash"
    assert normal.target_serial == "SERIAL_A"
    assert normal.confirmation_phrase == "FLASH SERIAL_A"

    monkeypatch.setattr(
        bootstrap,
        "inspect_bound_iiod",
        lambda interface: {
            "hw_serial": "SERIAL_B",
            "hw_model": "Analog Devices PlutoSDR Rev.C",
            "fw_version": "v0.37",
            "ad9361-phy,model": "ad9361",
        },
    )
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="serials do not match"):
        bootstrap.prepare_usb_flash_plan(Path(plan.image_path), target)


def test_execute_requires_exact_confirmation_before_operations(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path], tmp_path: Path
) -> None:
    plan, frm, _ = planned

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="confirmation"):
        bootstrap.execute_bootstrap_plan(
            plan,
            frm,
            confirmation="BOOTSTRAP wrong",
            receipt_directory=tmp_path / "receipts",
        )

    assert not (tmp_path / "receipts").exists()






def test_resolve_udisks_drive_requires_one_exact_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    block = tmp_path / "sdb"
    block.touch()
    output = """/org/freedesktop/UDisks2/block_devices/sdb:
  org.freedesktop.UDisks2.Block:
    Drive: '/org/freedesktop/UDisks2/drives/Linux_File_Stor_Gadget_123'
"""
    monkeypatch.setattr(bootstrap, "_run_output", lambda argv, timeout_s: output)

    assert bootstrap._resolve_udisks_drive(block) == (
        "/org/freedesktop/UDisks2/drives/Linux_File_Stor_Gadget_123"
    )

    monkeypatch.setattr(bootstrap, "_run_output", lambda argv, timeout_s: "Drive: '/'\n")
    with pytest.raises(bootstrap.UdisksFailure) as caught:
        bootstrap._resolve_udisks_drive(block)
    assert caught.value.classification == "drive_mapping_invalid"


def test_scsi_eject_uses_drive_api_and_proves_lun_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "usb" / "3-11"
    target.mkdir(parents=True)
    block = tmp_path / "sdb"
    partition = tmp_path / "sdb1"
    block.touch()
    partition.touch()
    block_root = tmp_path / "block"
    (block_root / "sdb").mkdir(parents=True)
    size = block_root / "sdb" / "size"
    size.write_text("4096\n")
    monkeypatch.setattr(bootstrap, "_BLOCK_ROOT", block_root)
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(bootstrap, "_run", lambda argv, timeout_s: calls.append(tuple(argv)))

    def media_removed(duration: float) -> None:
        del duration
        partition.unlink(missing_ok=True)
        size.write_text("0\n")

    monkeypatch.setattr(bootstrap.time, "sleep", media_removed)

    drive = "/org/freedesktop/UDisks2/drives/Linux_File_Stor_Gadget_123"
    bootstrap._eject_scsi_media(
        drive_object=drive,
        usb_sysfs_path=target,
        block_device=block,
        partition=partition,
        timeout_s=2,
    )

    assert calls == [
        (
            "gdbus",
            "call",
            "--system",
            "--dest",
            "org.freedesktop.UDisks2",
            "--object-path",
            drive,
            "--method",
            "org.freedesktop.UDisks2.Drive.Eject",
            "{}",
        )
    ]


def test_scsi_eject_rejects_composite_disconnect_without_media_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "usb" / "3-11"
    target.mkdir(parents=True)
    block = tmp_path / "sdb"
    partition = tmp_path / "sdb1"
    block.touch()
    partition.touch()
    monkeypatch.setattr(bootstrap, "_run", lambda argv, timeout_s: target.rmdir())

    with pytest.raises(bootstrap.UdisksFailure) as caught:
        bootstrap._eject_scsi_media(
            drive_object="/org/freedesktop/UDisks2/drives/Linux_File_Stor_Gadget_123",
            usb_sysfs_path=target,
            block_device=block,
            partition=partition,
            timeout_s=2,
        )

    assert caught.value.classification == "composite_disappeared"


def test_udisks_preflight_succeeds_before_attempt_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    partition = tmp_path / "sdb1"
    block_device = tmp_path / "sdb"
    partition.touch()
    block_device.touch()
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(bootstrap, "_mountpoint_for", lambda path: None)
    monkeypatch.setattr(
        bootstrap,
        "_run",
        lambda argv, timeout_s: calls.append(tuple(argv)),
    )

    bootstrap._preflight_udisks(partition=partition, block_device=block_device)

    assert calls == [("udisksctl", "status")]


@pytest.mark.parametrize(
    ("detail", "classification"),
    (
        ("Error connecting to the udisks daemon: service unavailable", "daemon_unavailable"),
        ("Error connecting to the udisks daemon: Timeout was reached", "daemon_timeout"),
        ("GDBus.Error: Not authorized to perform operation", "authorization_denied"),
    ),
)
def test_udisks_preflight_classifies_daemon_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    detail: str,
    classification: str,
) -> None:
    partition = tmp_path / "sdb1"
    block_device = tmp_path / "sdb"
    partition.touch()
    block_device.touch()
    monkeypatch.setattr(bootstrap, "_mountpoint_for", lambda path: None)

    def fail(argv: tuple[str, ...], *, timeout_s: float) -> None:
        del argv, timeout_s
        raise bootstrap.BootstrapFirmwareError(detail)

    monkeypatch.setattr(bootstrap, "_run", fail)

    with pytest.raises(bootstrap.UdisksFailure) as caught:
        bootstrap._preflight_udisks(partition=partition, block_device=block_device)

    assert caught.value.classification == classification
    assert "Remediation:" in str(caught.value)


def test_udisks_preflight_classifies_already_mounted_and_disappeared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    partition = tmp_path / "sdb1"
    block_device = tmp_path / "sdb"
    partition.touch()
    block_device.touch()
    monkeypatch.setattr(bootstrap, "_mountpoint_for", lambda path: tmp_path / "mount")

    with pytest.raises(bootstrap.UdisksFailure) as mounted:
        bootstrap._preflight_udisks(partition=partition, block_device=block_device)
    assert mounted.value.classification == "already_mounted"

    partition.unlink()
    with pytest.raises(bootstrap.UdisksFailure) as disappeared:
        bootstrap._preflight_udisks(partition=partition, block_device=block_device)
    assert disappeared.value.classification == "device_disappeared"






@pytest.mark.parametrize(
    ("detail", "classification"),
    (
        ("Error connecting to the udisks daemon: unavailable", "daemon_unavailable"),
        ("Error connecting to the udisks daemon: Timeout was reached", "daemon_timeout"),
        ("GDBus.Error: Not authorized", "authorization_denied"),
    ),
)
def test_mount_command_faults_are_classified_without_writing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    detail: str,
    classification: str,
) -> None:
    partition = tmp_path / "sdb1"
    partition.touch()
    monkeypatch.setattr(bootstrap, "_mountpoint_for", lambda path: None)

    def fail(argv: tuple[str, ...], *, timeout_s: float) -> None:
        del argv, timeout_s
        raise bootstrap.BootstrapFirmwareError(detail)

    monkeypatch.setattr(bootstrap, "_run", fail)

    with pytest.raises(bootstrap.UdisksFailure) as caught:
        bootstrap._mount_partition(partition)

    assert caught.value.classification == classification


def test_mount_partition_enforces_requested_safety_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    partition = tmp_path / "sdb1"
    mountpoint = tmp_path / "mount"
    partition.touch()
    mountpoint.mkdir()
    calls: list[str] = []
    monkeypatch.setattr(
        bootstrap,
        "_run_udisks",
        lambda operation, device, timeout_s: calls.append(operation),
    )
    monkeypatch.setattr(bootstrap, "_mount_options_for", lambda path: {"nodev", "nosuid"})

    # The initial mounted check and post-command check need distinct results.
    mount_checks = iter((None, mountpoint))
    monkeypatch.setattr(bootstrap, "_mountpoint_for", lambda path: next(mount_checks))

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="noexec"):
        bootstrap._mount_partition(partition)

    assert calls == ["mount", "unmount"]




class FakeSshTransport:
    def __init__(self, plan: bootstrap.BootstrapPlan, *, updater_output: str = "Done\n") -> None:
        self.plan = plan
        self.memory = FlashMemoryTransport(plan.target_serial or "", _fit())
        self.updater_output = updater_output
        self.calls: list[tuple[str, bytes | None]] = []

    def upload_frm(self, data: bytes, *, timeout_s: float = 120) -> None:
        del timeout_s
        self.calls.append(("upload_frm", data))

    def run(
        self,
        command: str,
        *,
        stdin: bytes | None = None,
        timeout_s: float = 15,
    ) -> str:
        del timeout_s
        self.calls.append((command, stdin))
        if command == FLASH_COMMAND:
            self.memory.updater_output = self.updater_output
            return self.memory.run(command, stdin=stdin)
        if command == bootstrap._REMOTE_ATTEST_COMMAND:
            return (
                f"serial={self.plan.target_serial or ''}\n"
                f"model={self.plan.before_model}\n"
                f"firmware={self.plan.before_firmware}\n"
                "updater=/sbin/update_frm.sh\n"
            )
        if command == bootstrap._REMOTE_STAGE_HASH_COMMAND:
            return f"{self.plan.frm_sha256}  /tmp/pluto-plus-utils/pluto.frm\n"
        if command == bootstrap._REMOTE_UPDATE_COMMAND:
            return self.updater_output
        if command.startswith("head -c "):
            return f"{self.plan.fit_sha256}  -\n"
        return ""


@pytest.fixture
def lan_planned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[bootstrap.LanFlashPlan, bytes, Path]:
    image = tmp_path / "lan-qualified.dfu"
    image.write_bytes(_dfu())
    fit = _fit()
    profile_id = "test-lan-persistent"
    base_profile = bootstrap.STANDALONE_FLASH_PROFILES[
        bootstrap.IQ_DIRECT_ASYNC_RING_V1_RELEASE_PERSISTENT_POLICY.profile_id
    ]
    policy = base_profile.policy.model_copy(
        update={
            "profile_id": profile_id,
            "asset_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
            "fit_body_sha256": hashlib.sha256(fit).hexdigest(),
            "fit_body_size": len(fit),
            "device_firmware": "v-test-lan-target",
            "hardware_qualified": True,
        }
    )
    profiles = dict(bootstrap.STANDALONE_FLASH_PROFILES)
    profiles[profile_id] = replace(base_profile, policy=policy)
    monkeypatch.setattr(bootstrap, "STANDALONE_FLASH_PROFILES", profiles)
    monkeypatch.setattr(
        bootstrap,
        "_inspect_iio_context",
        lambda host: {
            **_lan_iio_facts(serial="SERIAL_LAN"),
            "fw_version": "v-before-lan",
            "iio,buffer-metadata": "3",
            "device_names": ("ad9361-phy", "cf-ad9361-lpc", "tandem-agc"),
        },
    )
    plan, frm = bootstrap.prepare_lan_flash_plan(
        image,
        serial="SERIAL_LAN",
        host="192.168.1.20",
        mutation_profile_id=profile_id,
    )
    return replace(plan, flash_safety=decision("SERIAL_LAN", _fit())), frm, image


class FakeLanSshTransport:
    def __init__(
        self,
        plan: bootstrap.LanFlashPlan,
        *,
        updater_output: str = "Done\n",
        tx_gain: str = "-80,-80",
    ) -> None:
        self.plan = plan
        self.memory = FlashMemoryTransport(plan.target_serial or "", _fit())
        self.updater_output = updater_output
        self.tx_gain = tx_gain
        self.calls: list[tuple[str, bytes | None]] = []
        self.reconcile_count = 0

    def upload_frm(self, data: bytes, *, timeout_s: float = 120) -> None:
        del timeout_s
        self.calls.append(("upload_frm", data))

    def run(
        self,
        command: str,
        *,
        stdin: bytes | None = None,
        timeout_s: float = 15,
    ) -> str:
        del timeout_s
        self.calls.append((command, stdin))
        if command == FLASH_COMMAND:
            self.memory.updater_output = self.updater_output
            return self.memory.run(command, stdin=stdin)
        if command == bootstrap._REMOTE_ATTEST_COMMAND:
            return (
                f"serial={self.plan.target_serial}\n"
                f"model={self.plan.before_model}\n"
                f"firmware={self.plan.before_firmware}\n"
                "updater=/sbin/update_frm.sh\n"
            )
        if stdin == bootstrap._REMOTE_RECONCILE_SCRIPT:
            returned = self.reconcile_count > 0
            self.reconcile_count += 1
            firmware = self.plan.expected_firmware if returned else self.plan.before_firmware
            fit_sha256 = self.plan.fit_sha256 if returned else "0" * 64
            return (
                f"PPU\tserial\t{self.plan.target_serial}\n"
                f"PPU\tfirmware\t{firmware}\n"
                "PPU\tboot_id\t11111111-1111-4111-8111-111111111111\n"
                "PPU\tqspi_bytes\t33554432\n"
                f"PPU\tqspi_sha256\t{'3' * 64}\n"
                f"PPU\tfit_sha256\t{fit_sha256}\n"
                "PPU\tall_buffer_enable\t0,0\n"
                "PPU\tdds_present\t1\n"
                "PPU\ttandem_present\t1\n"
                f"PPU\ttx_hardwaregain_db\t{self.tx_gain}\n"
                "PPU\ttx_lo_powerdown\t\n"
                "PPU\ttx_buffer_enable\t0\n"
                "PPU\ttx_scan_enable\t0,0,0,0\n"
                "PPU\ttx_dds_raw\t0,0,0,0,0,0,0,0\n"
                "PPU\ttx_dds_scale\t0,0,0,0,0,0,0,0\n"
                "PPU\troot_marker_present\t0\n"
                "PPU\trx_dma_dt_state\tenabled\n"
                "PPU\tdds_dt_state\tenabled\n"
                "PPU\ttx_dma_dt_state\tenabled\n"
                "PPU\ttandem_dt_state\tenabled\n"
            )
        if command == bootstrap._REMOTE_STAGE_HASH_COMMAND:
            return f"{self.plan.frm_sha256}  /tmp/pluto-plus-utils/pluto.frm\n"
        if command == bootstrap._REMOTE_UPDATE_COMMAND:
            return self.updater_output
        if command.startswith("head -c "):
            return f"{self.plan.fit_sha256}  -\n"
        return ""


class SameTagLanTransport(FakeLanSshTransport):
    """Emulate separate source and destination layouts, reporting the bytes of the mock NOR."""

    def run(self, command: str, *, stdin: bytes | None = None, timeout_s: float = 15) -> str:
        reply = super().run(command, stdin=stdin, timeout_s=timeout_s)
        if stdin != bootstrap._REMOTE_RECONCILE_SCRIPT:
            return reply
        requested_bytes = int(command.rsplit(" ", 1)[1])
        actual_fit = self.memory.read(0x200000, requested_bytes)
        facts = dict(line.split("\t")[1:] for line in reply.splitlines())
        facts["fit_sha256"] = hashlib.sha256(actual_fit).hexdigest()
        if "update" not in self.memory.events:
            facts.update(
                tx_hardwaregain_db="-89.75",
                tx_lo_powerdown="1",
                tx_scan_enable="0,0",
                tx_dds_raw="0,0,0,0",
                tx_dds_scale="0,0,0,0",
            )
        return "".join(f"PPU\t{key}\t{value}\n" for key, value in facts.items())


@pytest.fixture
def same_tag_transition(lan_planned, monkeypatch):
    original, _, image = lan_planned
    current = bootstrap.STANDALONE_FLASH_PROFILES[original.mutation_profile_id]
    installed = fit_bytes(128)
    source = bootstrap.SameVersionSourceFit(hashlib.sha256(installed).hexdigest(), len(installed))
    profile = replace(
        current,
        source_iio_layout=bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT,
        same_version_source_fit=source,
        allowed_before_firmwares=(original.expected_firmware,),
    )
    monkeypatch.setitem(bootstrap.STANDALONE_FLASH_PROFILES, original.mutation_profile_id, profile)
    facts = {
        **_lan_iio_facts(serial=original.target_serial),
        "fw_version": original.expected_firmware,
        "iio,buffer-metadata": "3",
        "device_names": ("ad9361-phy", "cf-ad9361-lpc", "cf-ad9361-dds-core-lpc", "tandem-agc"),
        "cf-ad9361-lpc,scan_channels": ("voltage0", "voltage1"),
    }
    monkeypatch.setattr(bootstrap, "_inspect_iio_context", lambda host: facts.copy())
    monkeypatch.setattr(bootstrap, "mute_returned_radio_lan", lambda host, serial: None)
    monkeypatch.setattr(bootstrap, "_wait_for_lan_iio_state", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        bootstrap,
        "_attest_lan_return_when_ready",
        lambda *args, **kwargs: (original.target_serial, original.expected_firmware, "ad9361"),
    )

    def prepare(transport=None):
        return bootstrap.prepare_lan_flash_plan(
            image,
            serial=original.target_serial,
            host=original.host,
            mutation_profile_id=original.mutation_profile_id,
            flash_transport=transport,
        )

    preview, _ = prepare()
    ssh = SameTagLanTransport(preview)
    ssh.memory = FlashMemoryTransport(original.target_serial, installed)
    ssh.memory.staged_fit = _fit()
    return SimpleNamespace(prepare=prepare, profile=profile, ssh=ssh, facts=facts, source=source)


def test_same_tag_read_only_preview_requires_ssh_before_execution(same_tag_transition, tmp_path):
    trial = same_tag_transition
    plan, frm = trial.prepare()
    assert plan.flash_safety is None and plan.same_version_source_fit == trial.source
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="SSH-attested"):
        bootstrap.execute_lan_flash_plan(
            plan,
            frm,
            confirmation=plan.confirmation_phrase,
            receipt_directory=tmp_path / "receipts",
            transport=trial.ssh,
            host_key_rotator=lambda: pytest.fail("no rotation"),
        )
    assert trial.ssh.calls == [] and not (tmp_path / "receipts").exists()


def test_same_tag_cli_preview_serializes_source_fit_and_both_layouts(
    same_tag_transition, tmp_path, monkeypatch
):
    from typer.testing import CliRunner

    from pluto_plus.cli import app

    trial = same_tag_transition
    preview, _ = trial.prepare()
    monkeypatch.setattr(
        bootstrap,
        "BoundSshBootstrapTransport",
        lambda **kwargs: pytest.fail("preview opened an SSH transport"),
    )
    result = CliRunner().invoke(
        app,
        [
            "firmware",
            "flash-lan",
            preview.image_path,
            "--host",
            preview.host,
            "--serial",
            preview.target_serial,
            "--profile",
            preview.mutation_profile_id,
            "--ssh-known-hosts-file",
            str(tmp_path / "unused_known_hosts"),
        ],
    )
    assert result.exit_code == 0, result.output
    inspected = json.loads(result.output)
    assert not inspected["will_write"] and not inspected["executable"]
    assert inspected["plan"]["flash_safety"] is None
    assert inspected["plan"]["same_version_source_fit"] == asdict(trial.source)
    assert inspected["plan"]["source_iio_layout"] == bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT.layout_id
    assert inspected["plan"]["return_iio_layout"] == bootstrap.PAIRED_RX_TX_CAPABLE_LAYOUT.layout_id


def test_v071_lan_upgrade_pins_release_and_unified_single_receiver_layout(tmp_path, monkeypatch):
    name = "unified-v071-from-v070-1r1t"
    profile = bootstrap.STANDALONE_FLASH_PROFILES[name]
    assert profile.allowed_before_firmwares == ("v0.70-plutoplus-spf-unified",)
    assert profile.source_iio_layout is bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT
    assert profile.return_iio_layout is bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT
    assert profile.policy.device_firmware == "v0.71-plutoplus-spf-unified"
    assert profile.persistent_allowed and profile.policy.hardware_qualified
    assert profile.metadata_abi == 3
    assert profile.policy.asset_sha256 == (
        "134dd28fb6036b4cc9058801a0fe55b28e45d46d660c1758285a22b0963c6db8"
    )
    assert (profile.policy.fit_body_sha256, profile.policy.fit_body_size) == (
        "295d4fd3126107c057b448b4579101d778fcf8e7eafc3d39b042854c2f069007", 14_025_917
    )
    image = tmp_path / profile.policy.asset_name
    image.write_bytes(b"unqualified substitution")
    monkeypatch.setattr(bootstrap, "_inspect_iio_context", lambda _: pytest.fail("opened radio"))
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="exact qualified DFU"):
        bootstrap.prepare_lan_flash_plan(
            image, serial="1040005e0b100007100010000bf33a5d4d", host="192.168.1.20",
            mutation_profile_id=name,
        )


def test_published_same_tag_v065_profile_pins_distinct_source_and_destination():
    profile = bootstrap.STANDALONE_FLASH_PROFILES["wideband-v065-1r1t-to-2r2t"]
    assert profile.same_version_source_fit == bootstrap.SameVersionSourceFit(
        "9e76e90de7ef50c07663677f438334dea8dd554088e31d435c2b8eeed991c13b", 12_817_335
    )
    assert (profile.policy.fit_body_sha256, profile.policy.fit_body_size) == (
        "c7797b1c1b24c95e6f74c9191c60b3e99d3f14392735884360c60305c066e118",
        12_817_083,
    )
    assert (
        profile.policy.asset_sha256
        == "0fb9b51813a2a7273604ee7a13efcfce85e673165f67b8b003b73d45574888cc"
    )
    assert profile.allowed_before_firmwares == (profile.policy.device_firmware,)
    assert profile.source_iio_layout is bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT
    assert profile.return_iio_layout is bootstrap.PAIRED_RX_TX_CAPABLE_LAYOUT


@pytest.mark.parametrize(
    "invalid", ["same-fit", "same-layout", "unqualified", "unrestricted-source"]
)
def test_same_tag_profile_admits_only_qualified_distinct_topology(same_tag_transition, invalid):
    profile = same_tag_transition.profile
    changes = {
        "same-fit": dict(
            same_version_source_fit=bootstrap.SameVersionSourceFit(
                profile.policy.fit_body_sha256, profile.policy.fit_body_size
            )
        ),
        "same-layout": dict(return_iio_layout=profile.source_iio_layout),
        "unqualified": dict(policy=profile.policy.model_copy(update={"hardware_qualified": False})),
        "unrestricted-source": dict(allowed_before_firmwares=()),
    }
    with pytest.raises(ValueError, match="distinct qualified FITs"):
        replace(profile, **changes[invalid])


@pytest.mark.parametrize(
    ("digest", "size"),
    [("a" * 63, 96), ("A" * 64, 96), ("0" * 64, 39), ("0" * 64, True), ("0" * 64, 0x1000001)],
)
def test_same_tag_source_identity_requires_exact_digest_and_size(digest, size):
    with pytest.raises(ValueError):
        bootstrap.SameVersionSourceFit(digest, size)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("old-version", "source firmware"),
        ("wrong-layout", "RX scan layout"),
        ("already-installed", "installed source FIT"),
        ("unknown-source", "installed source FIT"),
        ("default-same-tag", "already reports exact firmware"),
    ],
)
def test_same_tag_source_rejected_without_staging(same_tag_transition, monkeypatch, change, reason):
    trial = same_tag_transition
    if change == "old-version":
        trial.facts["fw_version"] = "unqualified-older-image"
    elif change == "wrong-layout":
        trial.facts["cf-ad9361-lpc,scan_channels"] = (
            "voltage0",
            "voltage1",
            "voltage2",
            "voltage3",
        )
    elif change == "default-same-tag":
        monkeypatch.setitem(
            bootstrap.STANDALONE_FLASH_PROFILES,
            trial.profile.policy.profile_id,
            replace(trial.profile, same_version_source_fit=None),
        )
    elif change == "already-installed":
        trial.ssh.memory.program(_fit())
    else:
        trial.ssh.memory.flash[0x200000 + 80] ^= 1
    with pytest.raises(bootstrap.BootstrapFirmwareError, match=reason):
        trial.prepare(trial.ssh)
    assert not trial.ssh.memory.locked
    assert not any(
        cmd in (bootstrap._REMOTE_STAGE_COMMAND, "upload_frm") for cmd, _ in trial.ssh.calls
    )


@pytest.mark.parametrize("mutation", ["none", "after-plan", "at-backup"])
def test_same_tag_locked_backup_and_return_fit(
    same_tag_transition, tmp_path, monkeypatch, mutation
):
    trial = same_tag_transition
    plan, frm = trial.prepare(trial.ssh)
    assert plan.flash_safety and plan.same_version_source_fit == trial.source
    assert plan.fit_size != trial.source.size_bytes and plan.fit_sha256 != trial.source.sha256
    if mutation == "after-plan":
        trial.ssh.memory.flash[0x200000 + 80] ^= 1
    if mutation == "at-backup":
        original = bootstrap.FlashSession.prepare

        def change_before_locked_read(session):
            trial.ssh.memory.flash[0x200000 + 80] ^= 1
            original(session)

        monkeypatch.setattr(bootstrap.FlashSession, "prepare", change_before_locked_read)
    result = bootstrap.execute_lan_flash_plan(
        plan,
        frm,
        confirmation=plan.confirmation_phrase,
        receipt_directory=tmp_path / "receipts",
        transport=trial.ssh,
        host_key_rotator=lambda: {"test": "rotated"},
    )
    if mutation == "none":
        assert result.outcome == "success", result.error
        assert "same_version_source_fit_verified" in result.phases
        assert result.phases.index("same_version_source_fit_verified") < result.phases.index(
            "pluto_frm_staged"
        )
        report = json.loads(Path(result.receipt_path).read_bytes())
        assert report["read_only_source_attestation"]["fit_sha256"] == trial.source.sha256
        assert report["read_only_return_attestation"]["fit_sha256"] == plan.fit_sha256
    else:
        assert (
            result.outcome == "failed" and result.failure_classification == "qspi_write_not_started"
        )
        assert (
            "source FIT changed" if mutation == "after-plan" else "locked rollback FIT"
        ) in result.error
        assert not any(
            cmd in (bootstrap._REMOTE_STAGE_COMMAND, "upload_frm") for cmd, _ in trial.ssh.calls
        )
        assert "update" not in trial.ssh.memory.events


def test_prepare_lan_flash_is_exact_serial_profile_and_read_only(
    lan_planned: tuple[bootstrap.LanFlashPlan, bytes, Path],
) -> None:
    plan, frm, image = lan_planned

    assert plan.host == "192.168.1.20"
    assert plan.target_serial == "SERIAL_LAN"
    assert plan.image_path == str(image.resolve())
    assert plan.trust_model == "explicit_lan_tofu"
    assert plan.confirmation_phrase == "FLASH LAN SERIAL_LAN 192.168.1.20"
    assert hashlib.sha256(frm).hexdigest() == plan.frm_sha256


def test_prepare_lan_flash_rejects_wrong_endpoint_serial(
    lan_planned: tuple[bootstrap.LanFlashPlan, bytes, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, _, image = lan_planned
    monkeypatch.setattr(
        bootstrap,
        "_inspect_iio_context",
        lambda host: {**_lan_iio_facts(serial="SERIAL_OTHER"), "iio,buffer-metadata": "3"},
    )

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="attested serial"):
        bootstrap.prepare_lan_flash_plan(
            image,
            serial=plan.target_serial,
            host=plan.host,
            mutation_profile_id=plan.mutation_profile_id,
        )


def test_execute_lan_flash_orders_attestation_rotation_and_receipt(
    lan_planned: tuple[bootstrap.LanFlashPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, frm, _ = lan_planned
    transport = FakeLanSshTransport(plan)
    lifecycle: list[str] = []
    monkeypatch.setattr(
        bootstrap,
        "prepare_lan_flash_plan",
        lambda *args, **kwargs: (plan, frm),
    )
    monkeypatch.setattr(
        bootstrap,
        "mute_returned_radio_lan",
        lambda host, serial: lifecycle.append("source-tx-quiesced"),
    )
    monkeypatch.setattr(
        bootstrap,
        "_wait_for_lan_iio_state",
        lambda host, available, timeout_s: lifecycle.append(
            "iio-returned" if available else "iio-disappeared"
        ),
    )
    monkeypatch.setattr(
        bootstrap,
        "_attest_lan_return_when_ready",
        lambda *args, **kwargs: (
            lifecycle.append("return-attested")
            or (plan.target_serial, plan.expected_firmware, "ad9361")
        ),
    )

    def rotate() -> dict[str, str]:
        lifecycle.append("key-rotated")
        return {
            "previous_known_hosts_sha256": "1" * 64,
            "replacement_known_hosts_sha256": "2" * 64,
        }

    result = bootstrap.execute_lan_flash_plan(
        plan,
        frm,
        confirmation=plan.confirmation_phrase,
        receipt_directory=tmp_path / "receipts",
        transport=transport,
        host_key_rotator=rotate,
        return_timeout_s=75,
    )

    assert result.outcome == "success"
    assert lifecycle == [
        "source-tx-quiesced",
        "iio-disappeared",
        "iio-returned",
        "return-attested",
        "key-rotated",
    ]
    assert "remote_tx_safe_read_only_attested" in result.phases
    assert "source_tx_quiesced" in result.phases
    assert "mtd3_fit_verified" in result.phases
    assert result.phases[-1] == "remote_return_tx_safe_read_only_attested"
    safe_call = next(
        call for call in transport.calls if call[1] == bootstrap._REMOTE_RECONCILE_SCRIPT
    )
    upload_call = next(call for call in transport.calls if call[0] == "upload_frm")
    assert transport.calls.index(safe_call) < transport.calls.index(upload_call)
    receipt = json.loads(Path(result.receipt_path).read_text())
    assert receipt["schema_version"] == 2
    assert receipt["outcome"] == "success"
    assert receipt["read_only_source_attestation"]["firmware"] == plan.before_firmware
    assert receipt["host_key_rotation"]["replacement_known_hosts_sha256"] == "2" * 64
    assert receipt["read_only_return_attestation"]["boot_id"] == (
        "11111111-1111-4111-8111-111111111111"
    )
    assert receipt["read_only_return_attestation"]["qspi_sha256"] == "3" * 64


def test_execute_lan_flash_refuses_unsafe_tx_before_staging(
    lan_planned: tuple[bootstrap.LanFlashPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, frm, _ = lan_planned
    transport = FakeLanSshTransport(plan, tx_gain="-10,-80")
    monkeypatch.setattr(
        bootstrap,
        "prepare_lan_flash_plan",
        lambda *args, **kwargs: (plan, frm),
    )
    monkeypatch.setattr(bootstrap, "mute_returned_radio_lan", lambda host, serial: None)

    result = bootstrap.execute_lan_flash_plan(
        plan,
        frm,
        confirmation=plan.confirmation_phrase,
        receipt_directory=tmp_path / "receipts",
        transport=transport,
        host_key_rotator=lambda: pytest.fail("key rotation must not run"),
    )

    assert result.outcome == "failed"
    assert result.retryable is True
    assert result.failure_classification == "qspi_write_not_started"
    assert not any(call[0] == "upload_frm" for call in transport.calls)


def test_execute_lan_flash_attests_rx_only_source_without_opening_missing_dds(
    lan_planned: tuple[bootstrap.LanFlashPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base, frm, _ = lan_planned
    profile_id = "starlink-pss-30m-iio-v1-dnm-persistent-promotion"
    profile = bootstrap.STANDALONE_FLASH_PROFILES[profile_id]
    plan = replace(
        base,
        before_firmware="v0.50-plutoplus-starlink-pss-15m-rx-only-dnm-v7",
        expected_firmware="starlink-pss30-iio-v1-dnm",
        mutation_profile_id=profile_id,
        source_iio_layout=profile.source_iio_layout.layout_id,
        return_iio_layout=profile.return_iio_layout.layout_id,
    )
    transport = FakeLanSshTransport(plan)
    lifecycle: list[str] = []
    monkeypatch.setattr(
        bootstrap,
        "prepare_lan_flash_plan",
        lambda *args, **kwargs: (plan, frm),
    )
    monkeypatch.setattr(
        bootstrap,
        "mute_returned_radio_lan",
        lambda *args: pytest.fail("an RX-only source must not open a DDS device"),
    )
    monkeypatch.setattr(
        bootstrap,
        "_require_rx_only_iio_safe",
        lambda uri, serial: lifecycle.append(f"rx-only:{uri}:{serial}"),
    )
    monkeypatch.setattr(bootstrap, "_require_remote_tx_safe", lambda *args: None)
    monkeypatch.setattr(bootstrap, "_wait_for_lan_iio_state", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        bootstrap,
        "_attest_lan_return_when_ready",
        lambda *args, **kwargs: (plan.target_serial, plan.expected_firmware, "ad9361"),
    )

    result = bootstrap.execute_lan_flash_plan(
        plan,
        frm,
        confirmation=plan.confirmation_phrase,
        receipt_directory=tmp_path / "receipts",
        transport=transport,
        host_key_rotator=lambda: {
            "previous_known_hosts_sha256": "1" * 64,
            "replacement_known_hosts_sha256": "2" * 64,
        },
    )

    assert result.outcome == "success"
    assert lifecycle == [f"rx-only:ip:{plan.host}:{plan.target_serial}"]
    assert "source_rx_only_attested" in result.phases
    assert "source_tx_quiesced" not in result.phases


def test_execute_lan_flash_marks_ambiguous_updater_unknown_without_key_rotation(
    lan_planned: tuple[bootstrap.LanFlashPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, frm, _ = lan_planned
    transport = FakeLanSshTransport(plan, updater_output="Failed\nDone\n")
    monkeypatch.setattr(
        bootstrap,
        "prepare_lan_flash_plan",
        lambda *args, **kwargs: (plan, frm),
    )
    monkeypatch.setattr(bootstrap, "mute_returned_radio_lan", lambda host, serial: None)

    result = bootstrap.execute_lan_flash_plan(
        plan,
        frm,
        confirmation=plan.confirmation_phrase,
        receipt_directory=tmp_path / "receipts",
        transport=transport,
        host_key_rotator=lambda: pytest.fail("key rotation must not run"),
    )

    assert result.outcome == "unknown"
    assert result.retryable is False
    assert result.failure_classification == "post_updater_uncertain"
    assert "unambiguous Done" in (result.error or "")


def test_rotate_lan_ssh_key_archives_old_key_after_exact_iio_return(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    known_hosts = parent / "SERIAL_LAN.known_hosts"
    old_key = b"192.168.1.20 ssh-ed25519 AAAAOLDKEY\n"
    new_key = b"192.168.1.20 ssh-ed25519 AAAANEWKEY\n"
    known_hosts.write_bytes(old_key)
    known_hosts.chmod(0o600)
    monkeypatch.setattr(
        bootstrap,
        "_inspect_iio_context",
        lambda host: {
            "hw_serial": "SERIAL_LAN",
            "fw_version": "v-new",
            "iio,buffer-metadata": "3",
        },
    )
    monkeypatch.setattr(
        bootstrap,
        "_run_output",
        lambda argv, timeout_s: f"fingerprint:{Path(argv[2]).name}\n",
    )

    class SuccessfulChild:
        exitstatus = 0
        signalstatus = None

        def __init__(self) -> None:
            self.before = b""
            self.calls = 0

        def expect(self, patterns: object) -> int:
            del patterns
            self.calls += 1
            if self.calls == 1:
                return 0
            self.before = b"serial=SERIAL_LAN\n"
            return 1

        def sendline(self, value: bytes) -> None:
            assert value == b"radio-password"

        def close(self, force: bool = False) -> None:
            del force

    def spawn(binary: str, arguments: list[str], **kwargs: object) -> SuccessfulChild:
        del kwargs
        assert binary == "ssh"
        destination = next(
            item.partition("=")[2] for item in arguments if item.startswith("UserKnownHostsFile=")
        )
        Path(destination).write_bytes(new_key)
        return SuccessfulChild()

    import pexpect

    monkeypatch.setattr(pexpect, "spawn", spawn)

    evidence = bootstrap.rotate_lan_ssh_host_key_after_attested_return(
        serial="SERIAL_LAN",
        host="192.168.1.20",
        expected_firmware="v-new",
        expected_metadata_abi=3,
        password="radio-password",
        known_hosts_file=known_hosts,
    )

    backup = Path(evidence["previous_known_hosts_backup"])
    assert known_hosts.read_bytes() == new_key
    assert backup.read_bytes() == old_key
    assert evidence["previous_known_hosts_sha256"] == hashlib.sha256(old_key).hexdigest()
    assert evidence["replacement_known_hosts_sha256"] == hashlib.sha256(new_key).hexdigest()






class ReadOnlyReconciliationTransport:
    def __init__(self, plan: bootstrap.BootstrapPlan) -> None:
        self.plan = plan
        self.calls: list[tuple[str, bytes | None]] = []

    def upload_frm(self, data: bytes, *, timeout_s: float = 120) -> None:
        del data, timeout_s
        pytest.fail("reconciliation must never upload firmware")

    def run(
        self,
        command: str,
        *,
        stdin: bytes | None = None,
        timeout_s: float = 15,
    ) -> str:
        del timeout_s
        self.calls.append((command, stdin))
        return (
            f"PPU\tserial\t{self.plan.target_serial}\n"
            f"PPU\tfirmware\t{self.plan.expected_firmware}\n"
            "PPU\tboot_id\t11111111-1111-4111-8111-111111111111\n"
            "PPU\tqspi_bytes\t33554432\n"
            f"PPU\tqspi_sha256\t{'3' * 64}\n"
            f"PPU\tfit_sha256\t{self.plan.fit_sha256}\n"
            "PPU\tall_buffer_enable\t0,0\n"
            "PPU\tdds_present\t1\n"
            "PPU\ttandem_present\t1\n"
            "PPU\ttx_hardwaregain_db\t-80,-80\n"
            "PPU\ttx_lo_powerdown\t\n"
            "PPU\ttx_buffer_enable\t0\n"
            "PPU\ttx_scan_enable\t0,0,0,0\n"
            "PPU\ttx_dds_raw\t0,0,0,0,0,0,0,0\n"
            "PPU\ttx_dds_scale\t0,0,0,0,0,0,0,0\n"
            "PPU\troot_marker_present\t0\n"
            "PPU\trx_dma_dt_state\tenabled\n"
            "PPU\tdds_dt_state\tenabled\n"
            "PPU\ttx_dma_dt_state\tenabled\n"
            "PPU\ttandem_dt_state\tenabled\n"
        )


def _uncertain_serial_receipt(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[bootstrap.BootstrapPlan, Path, str]:
    source, _, target = planned
    profile_id = "test-persistent-profile"
    policy = bootstrap.BOOTSTRAP_POLICY.model_copy(
        update={
            "profile_id": profile_id,
            "asset_sha256": source.image_sha256,
            "fit_body_sha256": source.fit_sha256,
            "fit_body_size": source.fit_size,
            "device_firmware": source.expected_firmware,
            "hardware_qualified": True,
        }
    )
    monkeypatch.setitem(
        bootstrap.STANDALONE_FLASH_PROFILES,
        profile_id,
        bootstrap.StandaloneFlashProfile(policy, 2, True),
    )
    plan = replace(
        source,
        mutation_profile_id=profile_id,
        expected_metadata_abi=2,
        expected_tandem_agc=True,
        operation="flash",
        target_serial="SERIAL_A",
    )
    monkeypatch.setattr(
        bootstrap, "_one_local_target", lambda path: _local(target, serial="SERIAL_A")
    )
    monkeypatch.setattr(
        bootstrap,
        "inspect_bound_iiod",
        lambda interface: {
            "hw_serial": "SERIAL_A",
            "fw_version": plan.expected_firmware,
            "iio,buffer-metadata": "2",
            "device_names": ("ad9361-phy", "tandem-agc"),
        },
    )
    receipt_id = "11111111-2222-3333-4444-555555555555"
    receipt_directory = tmp_path / "receipts"
    bootstrap._write_receipt(
        receipt_directory / f"{receipt_id}.json",
        {
            "schema_version": 1,
            "receipt_id": receipt_id,
            "transport": "bound_ssh_frm",
            "outcome": "unknown",
            "plan": asdict(plan),
            "phases": ["reboot_dispatched", "reappeared"],
        },
    )
    return plan, receipt_directory, receipt_id


def test_standalone_reconciliation_is_read_only_and_verifies_exact_fit(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, receipt_directory, receipt_id = _uncertain_serial_receipt(planned, tmp_path, monkeypatch)
    transport = ReadOnlyReconciliationTransport(plan)

    result = bootstrap.reconcile_usb_flash_receipt(
        receipt_id,
        receipt_directory=receipt_directory,
        usb_sysfs_path=Path(plan.usb_sysfs_path),
        mutation_profile_id=plan.mutation_profile_id,
        transport=transport,
    )

    assert result.outcome == "reconciled_verified"
    assert result.tx_safe is True
    assert result.fit_sha256 == plan.fit_sha256
    assert len(transport.calls) == 1
    command, script = transport.calls[0]
    assert command == f"sh -s -- SERIAL_A {plan.fit_size}"
    assert script == bootstrap._REMOTE_RECONCILE_SCRIPT
    assert b"update_frm" not in (script or b"")
    assert b"device_reboot" not in (script or b"")
    persisted = json.loads((receipt_directory / f"{receipt_id}.json").read_text())
    assert persisted["original_outcome"] == "unknown"
    assert persisted["outcome"] == "reconciled_verified"
    assert persisted["reconciliation"]["reconciled_at"] == result.reconciled_at
    assert persisted["reconciliations"] == [persisted["reconciliation"]]


def test_standalone_reconciliation_may_be_repeated_read_only(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, receipt_directory, receipt_id = _uncertain_serial_receipt(planned, tmp_path, monkeypatch)
    first_transport = ReadOnlyReconciliationTransport(plan)
    second_transport = ReadOnlyReconciliationTransport(plan)

    first = bootstrap.reconcile_usb_flash_receipt(
        receipt_id,
        receipt_directory=receipt_directory,
        usb_sysfs_path=Path(plan.usb_sysfs_path),
        mutation_profile_id=plan.mutation_profile_id,
        transport=first_transport,
    )
    second = bootstrap.reconcile_usb_flash_receipt(
        receipt_id,
        receipt_directory=receipt_directory,
        usb_sysfs_path=Path(plan.usb_sysfs_path),
        mutation_profile_id=plan.mutation_profile_id,
        transport=second_transport,
    )

    assert first.outcome == second.outcome == "reconciled_verified"
    assert len(first_transport.calls) == len(second_transport.calls) == 1
    persisted = json.loads((receipt_directory / f"{receipt_id}.json").read_text())
    assert persisted["original_outcome"] == "unknown"
    assert persisted["outcome"] == "reconciled_verified"
    assert len(persisted["reconciliations"]) == 2
    assert persisted["reconciliation"] == persisted["reconciliations"][-1]


def test_standalone_reconciliation_accepts_proven_post_eject_mass_storage_receipt(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, receipt_directory, receipt_id = _uncertain_serial_receipt(planned, tmp_path, monkeypatch)
    receipt_path = receipt_directory / f"{receipt_id}.json"
    receipt = json.loads(receipt_path.read_text())
    receipt.pop("transport")
    receipt.update(
        {
            "failure_classification": "post_eject_uncertain",
            "retryable": False,
            "phases": ["preflight_revalidated", "eject_requested", "media_ejected"],
        }
    )
    bootstrap._write_receipt(receipt_path, receipt)
    transport = ReadOnlyReconciliationTransport(plan)

    result = bootstrap.reconcile_usb_flash_receipt(
        receipt_id,
        receipt_directory=receipt_directory,
        usb_sysfs_path=Path(plan.usb_sysfs_path),
        mutation_profile_id=plan.mutation_profile_id,
        transport=transport,
    )

    assert result.outcome == "reconciled_verified"
    assert result.tx_safe is True
    assert len(transport.calls) == 1


def test_standalone_reconciliation_reverifies_successful_mass_storage_receipt(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, receipt_directory, receipt_id = _uncertain_serial_receipt(planned, tmp_path, monkeypatch)
    receipt_path = receipt_directory / f"{receipt_id}.json"
    receipt = json.loads(receipt_path.read_text())
    receipt.pop("transport")
    receipt.update(
        {
            "outcome": "success",
            "error": None,
            "phases": [
                "preflight_revalidated",
                "eject_requested",
                "media_ejected",
                "reappeared",
                "return_attested",
                "tx_safe_attested",
            ],
        }
    )
    bootstrap._write_receipt(receipt_path, receipt)
    transport = ReadOnlyReconciliationTransport(plan)

    result = bootstrap.reconcile_usb_flash_receipt(
        receipt_id,
        receipt_directory=receipt_directory,
        usb_sysfs_path=Path(plan.usb_sysfs_path),
        mutation_profile_id=plan.mutation_profile_id,
        transport=transport,
    )

    assert result.outcome == "reconciled_verified"
    assert result.fit_sha256 == plan.fit_sha256
    assert result.tx_safe is True
    assert len(transport.calls) == 1
    persisted = json.loads(receipt_path.read_text())
    assert persisted["original_outcome"] == "success"
    assert persisted["outcome"] == "reconciled_verified"


def test_standalone_reconciliation_rejects_ambiguous_mass_storage_receipt(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, receipt_directory, receipt_id = _uncertain_serial_receipt(planned, tmp_path, monkeypatch)
    receipt_path = receipt_directory / f"{receipt_id}.json"
    receipt = json.loads(receipt_path.read_text())
    receipt.pop("transport")
    receipt["phases"] = ["preflight_revalidated", "mounted"]
    bootstrap._write_receipt(receipt_path, receipt)
    transport = ReadOnlyReconciliationTransport(plan)

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="post-eject"):
        bootstrap.reconcile_usb_flash_receipt(
            receipt_id,
            receipt_directory=receipt_directory,
            usb_sysfs_path=Path(plan.usb_sysfs_path),
            mutation_profile_id=plan.mutation_profile_id,
            transport=transport,
        )

    assert transport.calls == []


def test_standalone_reconciliation_rejects_profile_mismatch_before_remote_access(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, receipt_directory, receipt_id = _uncertain_serial_receipt(planned, tmp_path, monkeypatch)
    transport = ReadOnlyReconciliationTransport(plan)

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="profile does not match"):
        bootstrap.reconcile_usb_flash_receipt(
            receipt_id,
            receipt_directory=receipt_directory,
            usb_sysfs_path=Path(plan.usb_sysfs_path),
            mutation_profile_id="wrong-profile",
            transport=transport,
        )

    assert transport.calls == []


def test_standalone_reconciliation_rejects_untrusted_receipt_serial(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, receipt_directory, receipt_id = _uncertain_serial_receipt(planned, tmp_path, monkeypatch)
    receipt_path = receipt_directory / f"{receipt_id}.json"
    receipt = json.loads(receipt_path.read_text())
    receipt["plan"]["target_serial"] = "SERIAL_A;reboot"
    bootstrap._write_receipt(receipt_path, receipt)
    transport = ReadOnlyReconciliationTransport(plan)

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="invalid radio serial"):
        bootstrap.reconcile_usb_flash_receipt(
            receipt_id,
            receipt_directory=receipt_directory,
            usb_sysfs_path=Path(plan.usb_sysfs_path),
            mutation_profile_id=plan.mutation_profile_id,
            transport=transport,
        )

    assert transport.calls == []


def test_force_flash_can_verify_v5_when_hardware_serial_remains_blank(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, _, target = planned
    monkeypatch.setattr(bootstrap, "_one_local_target", lambda path: _local(target))
    monkeypatch.setattr(
        bootstrap,
        "inspect_bound_iiod",
        lambda interface: {
            "hw_serial": "",
            "fw_version": plan.expected_firmware,
            "ad9361-phy,model": "ad9363a",
            "iio,buffer-metadata": "1",
        },
    )

    serial, firmware, phy = bootstrap._attest_return(plan)

    assert serial is None
    assert firmware == plan.expected_firmware
    assert phy == "ad9363a"


def test_return_attestation_retries_transient_iiod_startup(
    planned: tuple[bootstrap.BootstrapPlan, bytes, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan, _, _ = planned
    attempts = 0

    def attest(current: bootstrap.BootstrapPlan) -> tuple[None, str, str]:
        nonlocal attempts
        assert current == plan
        attempts += 1
        if attempts == 1:
            raise bootstrap.BootstrapFirmwareError("IIOD timed out")
        return None, plan.expected_firmware, "ad9363a"

    monkeypatch.setattr(bootstrap, "_attest_return", attest)
    monkeypatch.setattr(bootstrap.time, "sleep", lambda duration: None)

    result = bootstrap._attest_return_when_ready(plan, timeout_s=1)

    assert result == (None, plan.expected_firmware, "ad9363a")
    assert attempts == 2


def test_returned_radio_mute_preflights_native_iio_before_radio_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Environment:
        healthy = False
        actionable_message = "explicit native libiio could not be loaded"

    monkeypatch.setattr(
        bootstrap,
        "inspect_iio_environment",
        lambda **_kwargs: Environment(),
    )

    with pytest.raises(
        bootstrap.BootstrapFirmwareError,
        match="returned-radio IIO environment failed.*explicit native libiio",
    ):
        bootstrap.mute_returned_radio("SERIAL_A")


def test_exact_usb_iio_uri_uses_only_the_selected_runtime_topology(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    usb_root = tmp_path / "usb"
    target = usb_root / "5-2"
    target.mkdir(parents=True)
    for name, value in (
        ("idVendor", "0456\n"),
        ("idProduct", "b673\n"),
        ("serial", "SERIAL_A\n"),
        ("busnum", "5\n"),
        ("devnum", "13\n"),
    ):
        (target / name).write_text(value)
    for suffix, number, usb_class, subclass, protocol in (
        ("1.0", "00", "02", "02", "ff"),
        ("1.5", "05", "02", "00", "00"),
        ("1.6", "06", "ff", "00", "00"),
    ):
        interface = usb_root / f"5-2:{suffix}"
        interface.mkdir()
        (interface / "bInterfaceNumber").write_text(number + "\n")
        (interface / "bInterfaceClass").write_text(usb_class + "\n")
        (interface / "bInterfaceSubClass").write_text(subclass + "\n")
        (interface / "bInterfaceProtocol").write_text(protocol + "\n")
    monkeypatch.setattr(bootstrap, "_USB_ROOT", usb_root)

    assert bootstrap.exact_usb_iio_uri(target, "SERIAL_A") == "usb:5.13.5"


def test_exact_path_mute_never_scans_busy_peer_contexts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []
    muted: list[object] = []
    closed: list[str] = []
    device = SimpleNamespace(
        _ctx=SimpleNamespace(
            attrs={"hw_serial": "SERIAL_A"},
            close=lambda: closed.append("context"),
        ),
        rx_destroy_buffer=lambda: closed.append("buffer"),
    )

    class Environment:
        healthy = True
        actionable_message = ""

    monkeypatch.setattr(bootstrap, "inspect_iio_environment", lambda **kwargs: Environment())
    monkeypatch.setattr(
        bootstrap,
        "exact_usb_iio_uri",
        lambda path, serial: "usb:5.13.5",
    )
    monkeypatch.setitem(
        sys.modules,
        "adi",
        SimpleNamespace(ad9361=lambda *, uri: (opened.append(uri), device)[1]),
    )
    monkeypatch.setitem(
        sys.modules,
        "iio",
        SimpleNamespace(scan_contexts=lambda: pytest.fail("global IIO scan touched a busy peer")),
    )
    monkeypatch.setattr("pluto_plus.hardware.iio._mute_transmit", muted.append)

    bootstrap.mute_returned_radio_at_path("SERIAL_A", tmp_path / "5-2")

    assert opened == ["usb:5.13.5"]
    assert muted == [device]
    assert closed == ["buffer", "context"]


def test_lan_mute_powers_down_and_reads_back_the_exact_tx_lo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Attribute:
        value = "0"

    powerdown = Attribute()
    tx_lo = SimpleNamespace(attrs={"powerdown": powerdown})
    phy = SimpleNamespace(
        find_channel=lambda channel_id, output: (
            tx_lo if (channel_id, output) == ("altvoltage1", True) else None
        )
    )
    closed: list[str] = []
    device = SimpleNamespace(
        _ctx=SimpleNamespace(
            attrs={"hw_serial": "SERIAL_A"},
            close=lambda: closed.append("context"),
        ),
        _ctrl=phy,
        rx_destroy_buffer=lambda: closed.append("buffer"),
    )

    class Environment:
        healthy = True
        actionable_message = ""

    monkeypatch.setattr(bootstrap, "inspect_iio_environment", lambda **kwargs: Environment())
    monkeypatch.setitem(sys.modules, "adi", SimpleNamespace(ad9361=lambda *, uri: device))
    monkeypatch.setattr("pluto_plus.hardware.iio._mute_transmit", lambda selected: None)

    bootstrap.mute_returned_radio_lan("192.168.1.17", "SERIAL_A")

    assert powerdown.value == "1"
    assert closed == ["buffer", "context"]


def test_rx_only_persistent_canary_is_local_only_and_has_exact_1r1t_transition() -> None:
    profile = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-15m-rx-only-dnm-v7-persistent-canary"
    ]

    assert profile.persistent_allowed is True
    assert profile.policy.hardware_qualified is False
    assert profile.policy.asset_sha256 == (
        "dfd38e9e687f881599a3e4dea0070430e3731193debda64e313305a90dfd833d"
    )
    assert profile.source_iio_layout is bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT
    assert profile.return_iio_layout is bootstrap.SINGLE_RX_RX_ONLY_LAYOUT
    assert profile.allowed_before_firmwares == (
        "v0.48-plutoplus-spf-iq-direct-async-v3",
        "v0.49-plutoplus-spf-iq-direct-async-v4",
        "v0.51-plutoplus-spf-iq-direct-async-v5",
    )
    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-15m-rx-only-dnm-v7-persistent-promotion"
    ]
    assert promotion.policy.profile_id != profile.policy.profile_id
    assert promotion.policy.hardware_qualified is True
    assert promotion.policy.asset_sha256 == profile.policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == profile.policy.fit_body_sha256
    assert promotion.policy.fit_body_size == profile.policy.fit_body_size
    assert promotion.policy.source_commit == profile.policy.source_commit
    assert promotion.persistent_allowed is profile.persistent_allowed is True
    assert promotion.metadata_abi == profile.metadata_abi == 3
    assert promotion.tandem_agc is profile.tandem_agc is False
    assert promotion.source_iio_layout is profile.source_iio_layout
    assert promotion.return_iio_layout is profile.return_iio_layout
    assert promotion.allowed_before_firmwares == profile.allowed_before_firmwares


def test_rx_only_canary_cannot_plan_a_lan_persistent_write(tmp_path: Path) -> None:
    image = tmp_path / "candidate.dfu"
    image.write_bytes(b"not inspected because LAN authority fails first")

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="not qualified"):
        bootstrap.prepare_lan_flash_plan(
            image,
            serial="SERIAL_A",
            host="192.168.1.17",
            mutation_profile_id="starlink-pss-15m-rx-only-dnm-v7-persistent-canary",
        )


def test_30m_detector_canary_is_local_only_and_has_exact_transition() -> None:
    profile = bootstrap.STANDALONE_FLASH_PROFILES["starlink-pss-30m-iio-v1-dnm-persistent-canary"]

    assert profile.persistent_allowed is True
    assert profile.policy.hardware_qualified is False
    assert profile.policy.asset_sha256 == (
        "ec00dfcbcc999f6011c980c98ffc5ee21f61172296b7865df795a7c28dd28931"
    )
    assert profile.policy.fit_body_sha256 == (
        "ca1ba8b794f9a91d8bf4674aa7121498a92758bf00453884d33b8b427fa26e95"
    )
    assert profile.policy.fit_body_size == 13_144_851
    assert profile.source_iio_layout is bootstrap.SINGLE_RX_RX_ONLY_LAYOUT
    assert profile.return_iio_layout is bootstrap.SINGLE_RX_DETECTOR_ONLY_LAYOUT
    assert profile.allowed_before_firmwares == ("v0.50-plutoplus-starlink-pss-15m-rx-only-dnm-v7",)

    rollback = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-15m-rx-only-dnm-v7-from-30m-iio-canary"
    ]
    assert rollback.policy.hardware_qualified is False
    assert rollback.source_iio_layout is bootstrap.SINGLE_RX_DETECTOR_ONLY_LAYOUT
    assert rollback.return_iio_layout is bootstrap.SINGLE_RX_RX_ONLY_LAYOUT
    assert rollback.allowed_before_firmwares == ("starlink-pss30-iio-v1-dnm",)

    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-30m-iio-v1-dnm-persistent-promotion"
    ]
    assert promotion.policy.profile_id != profile.policy.profile_id
    assert promotion.policy.hardware_qualified is True
    assert promotion.policy.asset_sha256 == profile.policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == profile.policy.fit_body_sha256
    assert promotion.policy.fit_body_size == profile.policy.fit_body_size
    assert promotion.policy.source_commit == profile.policy.source_commit
    assert promotion.source_iio_layout is profile.source_iio_layout
    assert promotion.return_iio_layout is profile.return_iio_layout
    assert promotion.allowed_before_firmwares == profile.allowed_before_firmwares

    rollback_promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-15m-rx-only-dnm-v7-from-30m-iio-promotion"
    ]
    assert rollback_promotion.policy.profile_id != rollback.policy.profile_id
    assert rollback_promotion.policy.hardware_qualified is True
    assert rollback_promotion.policy.asset_sha256 == rollback.policy.asset_sha256
    assert rollback_promotion.source_iio_layout is rollback.source_iio_layout
    assert rollback_promotion.return_iio_layout is rollback.return_iio_layout
    assert rollback_promotion.allowed_before_firmwares == rollback.allowed_before_firmwares


@pytest.mark.parametrize(
    "profile_id",
    (
        "starlink-pss-30m-iio-v1-dnm-persistent-canary",
        "starlink-pss-15m-rx-only-dnm-v7-from-30m-iio-canary",
        "starlink-pss-60m-iio-v5-dnm-persistent-canary",
        "starlink-pss-30m-iio-v1-dnm-from-60m-canary",
    ),
)
def test_detector_canary_round_trips_cannot_plan_lan_writes(
    tmp_path: Path, profile_id: str
) -> None:
    image = tmp_path / "candidate.dfu"
    image.write_bytes(b"not inspected because LAN authority fails first")

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="not qualified"):
        bootstrap.prepare_lan_flash_plan(
            image,
            serial="SERIAL_A",
            host="192.168.1.17",
            mutation_profile_id=profile_id,
        )


def test_60m_detector_canary_has_exact_30m_round_trip_and_distinct_promotions() -> None:
    candidate = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-60m-iio-v5-dnm-persistent-canary"
    ]
    rollback = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-30m-iio-v1-dnm-from-60m-canary"
    ]
    promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-60m-iio-v5-dnm-persistent-promotion"
    ]
    rollback_promotion = bootstrap.STANDALONE_FLASH_PROFILES[
        "starlink-pss-30m-iio-v1-dnm-from-60m-promotion"
    ]
    detector = bootstrap.SINGLE_RX_DETECTOR_ONLY_LAYOUT

    assert candidate.persistent_allowed is True
    assert candidate.policy.hardware_qualified is False
    assert candidate.policy.asset_sha256 == (
        "7c5f5c3b8307cc49fadbe416da5f19ceb86350c0ddd9e6bd15f98cd423dd1038"
    )
    assert candidate.policy.fit_body_sha256 == (
        "ee4fa9448f9b40af04abfdc4b889e4741003d6ed5298e977271d914d268f702f"
    )
    assert candidate.policy.fit_body_size == 13_179_767
    assert candidate.policy.source_commit == (
        "cc2fca8408074f8793d4f53bc11fbfdb51f45921"
    )
    assert candidate.source_iio_layout is detector
    assert candidate.return_iio_layout is detector
    assert candidate.allowed_before_firmwares == ("starlink-pss30-iio-v1-dnm",)

    assert rollback.policy.hardware_qualified is False
    assert rollback.policy.asset_sha256 == (
        "ec00dfcbcc999f6011c980c98ffc5ee21f61172296b7865df795a7c28dd28931"
    )
    assert rollback.source_iio_layout is detector
    assert rollback.return_iio_layout is detector
    assert rollback.allowed_before_firmwares == ("starlink-pss-iio-v5-dnm",)

    assert promotion.policy.profile_id != candidate.policy.profile_id
    assert promotion.policy.hardware_qualified is True
    assert promotion.policy.asset_sha256 == candidate.policy.asset_sha256
    assert promotion.policy.fit_body_sha256 == candidate.policy.fit_body_sha256
    assert promotion.allowed_before_firmwares == candidate.allowed_before_firmwares
    assert rollback_promotion.policy.profile_id != rollback.policy.profile_id
    assert rollback_promotion.policy.hardware_qualified is True
    assert rollback_promotion.policy.asset_sha256 == rollback.policy.asset_sha256
    assert rollback_promotion.allowed_before_firmwares == rollback.allowed_before_firmwares


@pytest.mark.parametrize(
    "profile_id",
    (
        "starlink-pss-60m-iio-v5-dnm-persistent-canary",
        "starlink-pss-30m-iio-v1-dnm-from-60m-canary",
    ),
)
def test_60m_detector_canary_round_trip_cannot_plan_lan_writes(
    tmp_path: Path, profile_id: str
) -> None:
    image = tmp_path / "candidate.dfu"
    image.write_bytes(b"not inspected because LAN authority fails first")

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="not qualified"):
        bootstrap.prepare_lan_flash_plan(
            image,
            serial="SERIAL_A",
            host="192.168.1.17",
            mutation_profile_id=profile_id,
        )


def test_single_rx_remote_safety_contracts_are_layout_specific() -> None:
    common = {
        "serial": "SERIAL_A",
        "firmware": "v-test",
        "fit_sha256": "0" * 64,
        "root_marker_present": "0",
        "rx_dma_dt_state": "enabled",
        "dds_dt_state": "enabled",
        "tx_dma_dt_state": "enabled",
        "tandem_dt_state": "enabled",
    }
    tx_capable = {
        **common,
        "all_buffer_enable": "0,0",
        "dds_present": "1",
        "tandem_present": "1",
        "tx_hardwaregain_db": "-89.75",
        "tx_lo_powerdown": "1",
        "tx_buffer_enable": "0",
        "tx_scan_enable": "0,0",
        "tx_dds_raw": "0,0,0,0",
        "tx_dds_scale": "0,0,0,0",
    }
    bootstrap._require_remote_tx_safe(tx_capable, bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT)

    rx_only = {
        **common,
        "all_buffer_enable": "0",
        "dds_present": "0",
        "tandem_present": "0",
        "tx_hardwaregain_db": "-80",
        "tx_lo_powerdown": "1",
        "tx_buffer_enable": "",
        "tx_scan_enable": "",
        "tx_dds_raw": "",
        "tx_dds_scale": "",
        "root_marker_present": "1",
        "dds_dt_state": "disabled",
        "tx_dma_dt_state": "disabled",
        "tandem_dt_state": "disabled",
    }
    bootstrap._require_remote_tx_safe(rx_only, bootstrap.SINGLE_RX_RX_ONLY_LAYOUT)

    detector_only = {
        **rx_only,
        "all_buffer_enable": "0,0",
        "rx_dma_dt_state": "disabled",
    }
    bootstrap._require_remote_tx_safe(detector_only, bootstrap.SINGLE_RX_DETECTOR_ONLY_LAYOUT)

    with pytest.raises(bootstrap.BootstrapFirmwareError, match="rx-only-1r1t-v1"):
        bootstrap._require_remote_tx_safe(
            {**rx_only, "tx_lo_powerdown": "0"},
            bootstrap.SINGLE_RX_RX_ONLY_LAYOUT,
        )
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="detector-only-1r1t-v1"):
        bootstrap._require_remote_tx_safe(
            {**detector_only, "rx_dma_dt_state": "enabled"},
            bootstrap.SINGLE_RX_DETECTOR_ONLY_LAYOUT,
        )


def test_1r1t_rollback_profile_accepts_only_the_rx_only_source() -> None:
    profile = bootstrap.STANDALONE_FLASH_PROFILES[
        "iq-direct-async-v3-release-persistent-1r1t-rollback"
    ]

    assert profile.policy.hardware_qualified is True
    assert profile.source_iio_layout is bootstrap.SINGLE_RX_RX_ONLY_LAYOUT
    assert profile.return_iio_layout is bootstrap.SINGLE_RX_TX_CAPABLE_LAYOUT
    assert profile.allowed_before_firmwares == ("v0.50-plutoplus-starlink-pss-15m-rx-only-dnm-v7",)


def test_rx_only_iio_safety_readback_is_non_mutating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[bool] = []

    def attribute(value: str) -> SimpleNamespace:
        return SimpleNamespace(value=value)

    channels = [
        SimpleNamespace(
            id="altvoltage0",
            name="RX_LO",
            output=True,
            attrs={"powerdown": attribute("0")},
        ),
        SimpleNamespace(
            id="altvoltage1",
            name="TX_LO",
            output=True,
            attrs={"powerdown": attribute("1")},
        ),
        SimpleNamespace(
            id="voltage0",
            name=None,
            output=True,
            attrs={"hardwaregain": attribute("-80.000000 dB")},
        ),
    ]
    context = SimpleNamespace(
        attrs={"hw_serial": "SERIAL_A"},
        devices=[SimpleNamespace(name="ad9361-phy", channels=channels)],
        set_timeout=lambda value: None,
        close=lambda: closed.append(True),
    )
    monkeypatch.setitem(sys.modules, "iio", SimpleNamespace(Context=lambda uri: context))

    bootstrap._require_rx_only_iio_safe("ip:192.168.1.17", "SERIAL_A")

    assert closed == [True]


@pytest.mark.parametrize("operation", ["force_flash", "flash"])
def test_legacy_eject_refused_before_staging(planned, tmp_path, monkeypatch, operation):
    plan, frm, _ = planned
    plan = replace(plan, operation=operation)
    mutations = []
    monkeypatch.setattr(bootstrap, "_mount_partition", lambda *a: mutations.append("mount"))
    monkeypatch.setattr(bootstrap, "_write_fat_atomic", lambda *a: mutations.append("write"))
    monkeypatch.setattr(bootstrap, "_eject_scsi_media", lambda **kw: mutations.append("eject"))
    with pytest.raises(bootstrap.BootstrapFirmwareError, match="flash_transport_unqualified"):
        bootstrap.execute_bootstrap_plan(plan, frm, confirmation=plan.confirmation_phrase,
                                         receipt_directory=tmp_path / "receipts")
    assert mutations == []


@pytest.mark.parametrize("corrupt,output,outcome", [(False, "Done\n", "success"),
    (True, "Done\n", "unknown"), (False, "Failed\nDone\n", "unknown")])
def test_usb_ssh_checks_protected_flash_before_reboot(planned, tmp_path, monkeypatch,
                                                   corrupt, output, outcome):
    plan, frm, _ = planned
    plan = replace(plan, target_serial="SERIAL_A", operation="flash",
                   flash_safety=decision("SERIAL_A", _fit()))
    transport = FakeSshTransport(plan, updater_output=output)
    transport.memory.corrupt_boot = corrupt
    monkeypatch.setattr(bootstrap, "prepare_usb_flash_plan", lambda *a, **kw: (plan, frm))
    monkeypatch.setattr(bootstrap, "_wait_for_path", lambda *a, **kw: None)
    monkeypatch.setattr(bootstrap, "_attest_return_when_ready", lambda *a, **kw:
                        (plan.target_serial, plan.expected_firmware, "ad9361"))
    result = bootstrap.execute_usb_flash_plan_ssh(plan, frm, confirmation=plan.confirmation_phrase,
        receipt_directory=tmp_path / "receipts", transport=transport)
    assert result.outcome == outcome, result.error
    rebooted = any(cmd == bootstrap._REMOTE_REBOOT_COMMAND for cmd, _ in transport.calls)
    assert rebooted == (outcome == "success")
    assert transport.memory.locked
