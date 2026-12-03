# Lamassu enrollment rerun: 30 trials per profile, 2026-11-26

This is a fresh series, not the five-trial pilot with extra rows appended.
The [pilot](../lamassu-classic-comparison.md) remains separate. Six blocks
of ten resets alternate ECDSA P-256 and ML-DSA-44, starting with ECDSA.
Both use the same STM32WB55, local Lamassu development instance, 64 MHz
clock, direct HAL RNG, 115200-baud UART proxy, TLS implementation and
validation settings. A distinct CA, DMS and device identity are used for
each enrollment algorithm. No change to the instrumented firmware was needed.

## Data and reproduction

- [ECDSA trials](ecdsa-trials.csv) and [ML-DSA trials](mldsa-trials.csv):
  one row per successful reset, with the source JSONL path and DWT cycles.
- [Distributions](distributions.csv): arithmetic mean, sample SD (n-1),
  minimum, quartiles, median, p95 and maximum. Quantiles use linear
  interpolation between ordered observations. Clock cycles are also reported
  in milliseconds using the observed clock rate of each trial.
- [Raw captures](raw/): structured JSONL and console text for each attempt.
  The [ledger](raw/attempts.txt) identifies the profile, block, trial, attempt
  number and outcome. Successful trials are not filtered for timing.
- [Server evidence](ca-access.log): only the signing-handler access lines;
  the rest of the Lamassu debug log is not needed. Each row is joined to
  exactly one successful CA signing request during that board's POST window.
- [Firmware hashes](raw/images.sha256), [ELF sections](elf-sections.log)
  and [flash sizes](programmed-bytes.log) identify the binaries and their
  static footprint. Flash and static RAM are properties of the binary, not
  30 independent observations.

To regenerate the CSVs from the saved data, run `python3 report.py` in this
directory. To acquire a **new** series, start Lamassu with console logging,
provision both CAs, and use [run-blocks.sh](run-blocks.sh) from the firmware
root with the image directory (containing `ecdsa.elf` and `mldsa.elf`),
a **new** raw output directory, and the serial port, in that order.
It flashes and verifies six blocks, keeping failed attempts for inspection.

## Reading the measurements

A successful trial requires the expected profile, local CSR verification,
two verified TLS handshakes, two HTTP 200 responses, certificate extraction,
and firmware completion. TLS bytes and record counts cover the board's GET
and POST connections, not UART framing, diagnostic traffic, TCP/IP headers
or the proxy's separate certificate-bootstrap connection. The two handshakes
are part of the GET and POST totals; do not add them to those totals.
Server time includes the CA handler, not just its signature primitive.
The separate CMS self-tests occur after enrollment. Stack and heap peaks
are observed high-water marks, not guaranteed bounds.

Trials on one board and host characterize this setup. A larger sample can
improve the estimate of a typical latency without reducing the spread of
individual enrollments. ML-DSA signing can reject a candidate and try again;
the firmware times signing but does not count those retries.
