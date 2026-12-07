# FPGA result-only scans at 60 MS/s

The PPU client requests a finite sequence of RF visits in physical 1R1T. The radio recalls calibrated Fast Lock images, observes a hardware-counter guard, arms the selected FPGA reader and bounds its output to the requested dwell. The host downloads one binary result spool after acquisition. It sends no commands per frame and records no IQ.

## Inspect the active boot

`pluto scan capabilities --uri ip:192.168.1.15 --serial 104000b29905000e17000800065934759d` returns JSON for the selected radio. It reads the physical RFIC mode when available, the ADC/DAC scan lanes, the current RX sample rates at the RFIC and FPGA, and the raw and processed scan capabilities. The 1R1T boot can scan raw IQ on RX1. The 2R2T boot supports paired raw IQ. The two v8 endpoints are queried independently because a dual receiver can also offer RX1-only capture. The autonomous 60 MS/s readers are listed with their supported channel numbers. A reader with an unknown channel map has a null entry.

The current RX clock can differ from the rate required by a scanner. The report distinguishes the current clocks from the 10 MS/s v8 raw and 60 MS/s processed rates. Older firmware can return an unavailable capability with its iiOD errno. The query reads the radio without arming a detector, opening a buffer, changing gain or retuning.

## Run a scan

Use an exact LAN URI and the expected physical serial. Each repeated target specifies a channel, reader and integer dwell in milliseconds. The current presets allow 1–48 ordered slots, 20–100 ms of valid dwell per slot and up to 256 total visits, including repeats. The 20 ms settling guard is separate. A repeated IF may use different dwell times. All visits use 60 MS/s RX1, 56 MHz RF bandwidth and decimation bypass. The default gain is 40 dB manual. Use `--gain-mode slow_attack` to select slow AGC.

~~~sh
pluto scan processed \
  --uri ip:192.168.1.15 --serial 104000b29905000e17000800065934759d \
  --target 2:xyz:20 --target 2:id:100 --target 2:xyz:20 --target 2:id:100 \
  --sweeps 2 --output /tmp/radio15-processed-run
pluto scan processed-verify /tmp/radio15-processed-run
~~~

This example requires an image advertising and admitting both reader views. Use a fresh output directory each run. The client reads the device's per-reader channel map (PROC60GEOM) and runs a read-only CHECK of the entire plan before RF setup. Image admission identifies physically available combinations. RF qualification is reported separately by the firmware release. It rejects unavailable readers, unsupported channels and unsupported IF/side combinations. Firmware may enable only a subset of these views.

| Reader selector | Nominal channel-2 IF | Emitted field |
| --- | ---: | --- |
| `xyz` | 1,341,810,376 Hz | Three 64-bit raw values and independent confidence masks |
| `code5-low15` | 1,308,476,563 Hz | Marker-anchored low 15 bits with a confidence mask |
| `fullsamp-d24` | 1,308,476,563 Hz | 16-bit D24 field with a confidence mask |
| `id` | 1,308,476,563 Hz | Both ID readers at the same tuning, separate rows |
| `edge-lower` | 1,209,687,500 Hz | Lower-edge pilot candidate and phase |
| `edge-upper` | 1,440,312,500 Hz | Upper-edge pilot candidate and phase |

Each row identifies its tuning, visit and target index. A complete ID field is conditional on the assumed layout. Candidate rows at different frequencies do not establish a common spacecraft. The `fullsamp-d24` register stores an unsigned 16-bit word assembled using signed soft evidence. An absent confidence bit requires abstention on that bit.

## Read the archive

The report records the recorder magic, wire format, engineering-image flag and four reader-specific channel masks. The canonical `plan.json` binds the ordered target list, rate, RF bandwidth, queue budget and guard to the SHA-256 in the device's capability record. `request.bin` retains the exact calibrated request, profile images and their CRCs. `results.bin` retains the native CRC-framed spool. `records.jsonl` includes every device envelope, even a visit with zero observations.

Observe the reader/metric capability masks and each row's valid-metric mask. In JSON, absent measurements are `null`. The primary named units include Hz, milli-dBFS, milli-dB, Q16 native samples per frame, missed-slot count, slip in native samples and reader-specific quality. Derived fields expose dBFS, dB, native samples per period and fractional stretch in ppm. Edge phase is in Q16 native samples over a nominal 80,000-sample period. Each support interval is half-open. The optional UTC bracket is emitted only when the device marks it valid.

`host-before.json` and `host-restored.json` record RF geometry, the eight RX Fast Lock images and serial identity. `configured.json` contains the active RFIC and FPGA rates, gain and decimation readback. `report.json` binds artifact hashes, host restoration, the exclusive lease and the device's terminal accounting. `passed` requires complete visit accounting, full coverage, no reported drops/errors, and successful device and host restoration. An empty, fully searched window can pass. Use the terminal row count, per-reader confidence masks and valid scientific metrics to grade what the radio observed.

~~~python
from pathlib import Path
from pluto_plus.processed_scan import ProcessedPlan, ProcessedTarget
from pluto_plus.processed_scan_record import record_processed_scan, verify_processed_scan

plan = ProcessedPlan((ProcessedTarget.for_channel(2, "id", 100),), sweeps=4)
path = Path("/tmp/processed-id-run")
receipt = record_processed_scan("ip:192.168.1.15", "104000b29905000e17000800065934759d", path, plan)
result = verify_processed_scan(path)
~~~

## Reading a field with its confidence mask

For either ID, a mask bit of one means the named FPGA reader qualified that bit. Code 5 reports 15 bits and uses independent marker checks. FULLSAMP D24 reports 16 contiguous bits using its own phase reference. Keep the reader name, native sample timestamp and mask together. A complete shared-ID observation can contain two numerically different words. Compare bits 0–14 for agreement and retain bit 15 from the D24 row. If three complete XYZ fields are required from one frame, require all three masks to have all 64 bits set on that row.

The engineering RAM build was exercised with all 32 channel/view pairs and a 48-target alternating-dwell plan. The cabled source produced incomplete XYZ frames on some channels and lower-edge candidates with good early pilots and insufficient full-pilot evidence. The per-visit receipt records coverage even when the reader abstains. [Firmware measurements](https://github.com/misko/plutosdr-fw/blob/codex/processed-60m/scripts/processed_scan/QUALIFICATION.md)

## Interrupted acquisition

One device lease covers calibration, the single RUN and host restoration. A separate authenticated IDLE connection waits until the autonomous worker stops and fences delayed commands. Only then does the client restore the frontend and release the lease. On SIGINT or a lost RUN reply, the client automatically attempts this cleanup. It never retries RUN. A truncated or missing spool cannot verify as a completed run.

If the host process exits before completing cleanup and the lease is still owned, use the original private archive directory on that station.

~~~sh
pluto scan processed-recover /tmp/radio15-processed-run
~~~

Recovery authenticates the original session, restores the saved receiver state and releases the lease. The interrupted run remains marked as failed. The secret is stored with owner-only permissions until release. The daemon expires inactive leases after 600 seconds. An expired, stale or restarted session rejects the fence. Recovery then leaves RF settings untouched.

## Offline checks

The ordinary tests include a 2,168-byte binary golden spool generated by the C iiOD fixture. Optional transport tests run against the native fixture's loopback-only command server and a simulated frontend.

~~~sh
PPU_PROCESSED_TEST_SERVER=/path/to/libiio-build/iiod/test_spf_processed_server \
  python -m pytest -q tests/test_processed_scan.py
~~~
