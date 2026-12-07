# Continuous 24-target position capture

The additive v6 mode scans Ch1-X, Ch1-Y, Ch1-Z through Ch8-Z, repeats until
STOP, and uses 10 MS/s, 8 MHz bandwidth, dual RX, 20 ms guard and 20 ms valid
IQ. Existing v5 setup, visit and control codecs retain their bytes and limits.

`PositionRadioOwner.start()` negotiates `SCANCAPS6` before opening the radio.
Preparation calibrates 24 immutable 16-byte images with checksums. The kernel
owns profile loading/recall and publishes the selected profile's verified IF
and generation in each receipt. Requested IF is an identity; verified profile
frequency can differ by up to 2 Hz due to synthesizer representation. The
ordinary clock-framework getter is allowed 4 Hz during preparation because
its rounding differs from the profile decoder.

Run with an ABI-3 matched host runtime and these sources on `PYTHONPATH`:

```sh
python -m pluto_plus.position_scan_record --uri ip:192.168.1.15 \
  --serial DEVELOPMENT_SERIAL --output /srv/bulk/leo/position-bench --duration 60
python -m pluto_plus.position_scan_verify /srv/bulk/leo/position-bench
```

The public recorder holds the shared serial lock through preparation, drain
and restoration. Its Python `before_start_hook` runs after preparation closes
and before OPENM. An explicitly authorized cabled fixture can enable TX there.
`after_close_hook` runs after host restoration, still under the lock, including
START failures, so a fixture can restore TX settings. Ordinary capture keeps
the existing transmit-mute behavior. Do not wrap the recorder in another
non-reentrant serial lock.

The output contains the canonical `plan.json`, exact prepared `setup.bin`,
`capture.json` with preparation/terminal/restoration evidence, `iq-hashes.jsonl`,
and `visits.bin`. Each binary frame is little-endian uint32 record size,
the native record, uint64 IQ byte count, and unmodified dual-RX CI16. A terminal
frame has size 128 and zero IQ. Visit records have size 224. The setup is 1120
bytes: the existing 144-byte prefix followed by 24 40-byte target/image entries,
12 reserved zero bytes and CRC32. Protocol headers use version 6. Capabilities,
control and status retain sizes 96, 48 and 128 respectively.

The independent verifier uses standard-library structs and CRCs, without the
acquisition codec. It checks plan/target identity, original profile checksum,
slot generation, verified IF, source-counter support, IQ hashes and terminal
accounting. At least two complete visits at every target are required by
default. A software receipt cannot establish that an RF signature was present;
the verifier reports physical-signature qualification separately as false.
The benchmark must identify tuning from saved known-source IQ.

Duration is bounded to 30 minutes. A failed device terminal, failed restoration
or failed fixture cleanup exits with an error while preserving evidence. IQ
gaps and partial/cancelled visits are retained with their original outcomes.
Absolute sky frequency, relay voltage and spacecraft association require
independent evidence; the fixed IF plan alone does not establish those facts.

## Variable-length ordered raw-IQ scan (firmware v0.67)

With a physical **2R2T** radio running the dual-RX scanner image, supply one
`--if-hz` per tuner center in the requested order. The list may contain
1–48 entries. The recorder negotiates protocol 7 before applying RF settings.
Omitting the list selects the existing 24-target v6 station plan.

```sh
python -m pluto_plus.position_scan_record --uri ip:192.168.1.15 \
  --serial 104000b29905000e17000800065934759d \
  --if-hz 1081328125 --if-hz 1096328125 --if-hz 1111328125 \
  --gain-db 40 --duration 5 --output ./three-ifs
python -m pluto_plus.position_scan_verify ./three-ifs --minimum-sweeps 2
```

The sample rate is 10 MS/s and the analog bandwidth is 8 MHz. Each COMPLETE
visit holds 200,000 complex samples on each of two receivers, or 1,600,000
CI16 IQ bytes, after at least 20 ms of post-recall guard. The device drives
the order and timing. At the wrap, the next target is the first IF on the
list. Watch the verifier's measured revisit distribution for the actual period
on a given plan.

Read `plan.json` for the ordered IFs, `setup.bin` for the immutable profile
images, `visits.bin` for the device receipts and IQ, and `iq-hashes.jsonl` for
per-visit checksums and IQ payload offsets. The independent verifier checks
the plan length, target, physical slot, replacement generation, measured IF,
guard, counters, payload hashes, terminal accounting and restoration. Saved
counter and tuning receipts establish the origin and integrity of the IQ.
A known input tone provides an additional independent RF check.

## Different dwell at each IF

On firmware with protocol v8, each entry can request **20 through 100 whole
milliseconds of valid IQ**. Both RX streams share the same IF and capture
window. The separate 20 ms post-recall guard applies to every visit. Use one
`--dwell-ms` for every IF in list order, or supply one value to apply it to the
whole list. Repeated frequencies can have different dwell times.

```sh
python -m pluto_plus.position_scan_record --uri ip:192.168.1.15 \
  --serial DEVELOPMENT_SERIAL --output ./mixed-dwell --duration 5 \
  --if-hz 1081328125 --dwell-ms 20 --if-hz 1096328125 --dwell-ms 100 \
  --if-hz 1111328125 --dwell-ms 20 --if-hz 1331328125 --dwell-ms 100
python -m pluto_plus.position_scan_verify ./mixed-dwell --minimum-sweeps 2
```

In Python, pass `dwell_ms=(20, 100, 20, 100)` and the four ordered
`frequencies_hz` to `record_position_scan`. A 20 ms visit contains 200,000
complex samples per RX and 1.6 MB of interleaved CI16 across both RXs.
A 100 ms visit contains 1,000,000 samples per RX and 8 MB. The example
therefore requires at least 320 ms per sweep, plus profile load, PLL lock and
scheduling time. Use the archive verifier's revisit distribution for the
measured period. Choose an output drive that can sustain the data rate.

The host negotiates `SCANCAPS8` before radio preparation. It includes
`dwell_ms` and per-target `window_samples` arrays in the plan, checks each
receipt against the selected IF's dwell, and verifies the counter span and
payload size for each COMPLETE window. At 10 MS/s one 200,000-sample DMA block
covers 20 ms. The device assembles longer windows across consecutive blocks.
The v8 recorder requests 24 blocks (38.4 MB dual RX), reads the configuration
back and restores the prior count on close. This gives the device room to retain
a long visit for Ethernet delivery while reserving the following visits.
Omitting `--dwell-ms` retains v7 for explicit IFs and v6 for the station plan.


### RX1-only capture

Add `--rx1-only` to the recorder command for an image advertising
`SCANCAPS8RX1`. In Python use `rx_mask=1`. This selects the first receiver
for every IF in the plan. With no dwell argument, every visit requests 20 ms
of valid IQ. The 10 MS/s rate, IF list and guard timing are the same as for
the dual-receiver recorder. The host checks support before changing radio
settings. A 20 ms visit returns 800,000 bytes of CI16, and a 100 ms visit returns
4,000,000 bytes. Each sample is little-endian signed I followed by signed Q.
The verifier reads the receiver mask from the archived setup and checks it
against the plan and every visit. The default command continues to request
both receivers.
