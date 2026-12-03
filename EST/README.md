# EST STM32 Demo

## Contents

- [Overview](#overview)
- [Measurement results](#measurement-results): [enrollment latency](#enrollment-latency), [traffic and memory](#traffic-and-memory), [earlier measurements](#earlier-measurements)
- [Dependencies](#dependencies) and [command reference](#command-reference)
- [Run the ad-hoc RA](#run-the-ad-hoc-version)
- [Run Lamassu with ML-DSA-44](#run-the-lamassu-pqc-version) or [ECDSA P-256](#run-the-classical-lamassu-baseline)
- [Measure a Lamassu run](#measure-a-lamassu-run) and [collect traffic, memory and CA timings](#traffic-memory-and-ca-issuance)
- [Replug on failure](#replug-on-failure)

## Overview

This project is an STM32WB55 EST client demo with ML-DSA-44 or ECDSA P-256 CSR generation,
EST enrollment, a UART-to-TCP TLS transport proxy, and two runnable RA paths:

- `adhoc`: local Python ad-hoc EST RA, fastest path for STM/client testing.
- `lamassu`: Lamassu PQC EST flow from the `LamassuPQC-EST` submodule.

Use `./scripts/est` for normal build, flash, setup, and run tasks. You should
not need to open STM32CubeIDE for the usual workflow.

## Measurement Results

**The Lamassu rerun recorded 20 complete ECDSA P-256 enrollments and 19 complete ML-DSA-44 enrollments.** Thirty per profile was the target, not the result. The [attempt ledger](docs/measurements/lamassu-rerun-20261126-n30-per-profile/raw/attempts.txt) ends after the ninth success in the second ML-DSA block; the next capture is incomplete. Only successful, finished boots are included. The five-trial pilot is reported separately, not pooled.

[Download all per-trial measurements (CSV)](docs/measurements/measured-trials.csv): 68 completed boots across the comparison and earlier runs. Each row identifies the series and original capture; it includes the recorded device timers in **cycles**, sizes in bytes, clock rate, transport counters, and server timings where available. Blank fields mean a metric was not captured, not zero. The [rerun UART logs](docs/measurements/lamassu-rerun-20261126-n30-per-profile/raw/) and the original [pilot ECDSA](docs/measurements/comparison-20261125-ecdsa.csv) and [pilot ML-DSA](docs/measurements/comparison-20261125-mldsa.csv) CSVs are also available.

### Enrollment latency

Both profiles ran on the same STM32WB55 at 64 MHz with direct HAL randomness, a 115200-baud UART proxy, and the same Lamassu TLS configuration. The measured Debug builds used `-O0` for the application and enrollment C code, Cortex-M4 assembly in the enrollment backends, and `-O2` for the built-in TF-PSA driver used by TLS. This compares **enrollment algorithms**, not classical versus PQ TLS. The pilot ran five resets per profile in sequence; the rerun alternated blocks of ten.

Times are **mean ± sample standard deviation in milliseconds**, converted from the board's DWT counter (64,000 cycles/ms) except for the CA handler. The GET and POST totals each **include** a TLS handshake. The complete CSR time includes key generation, signing, verification, encoding, and in-scope logging. Rows overlap; do not sum them.

| Operation | Pilot ECDSA (5) | Pilot ML-DSA (5) | Rerun ECDSA (20) | Rerun ML-DSA (19) |
| --- | ---: | ---: | ---: | ---: |
| Device key generation | 6.099 ± <0.001 | 161.080 ± 8.008 | 6.100 ± 0.001 | 159.798 ± 4.735 |
| CSR signing | 7.184 ± 0.001 | 1,003.252 ± 522.221 | 7.184 ± 0.001 | 952.418 ± 776.347 |
| Local CSR verification | 19.207 ± 0.181 | 249.328 ± 0.576 | 19.355 ± 0.135 | 248.707 ± 0.538 |
| Complete CSR generation | 129.042 ± 0.185 | 1,517.464 ± 517.951 | 129.193 ± 0.134 | 1,464.741 ± 774.616 |
| GET /cacerts, including TLS | 1,760.082 ± 2.165 | 2,573.206 ± 2.287 | 1,759.231 ± 1.344 | 2,565.683 ± 2.019 |
| TLS handshake for GET | 1,212.659 ± 1.288 | 1,207.501 ± 1.044 | 1,213.171 ± 1.009 | 1,207.346 ± 1.200 |
| POST /simpleenroll, including TLS | 1,804.808 ± 1.228 | 3,196.165 ± 2.135 | 1,805.365 ± 1.250 | 3,188.978 ± 2.712 |
| TLS handshake for POST | 1,210.330 ± 0.879 | 1,206.939 ± 1.530 | 1,211.498 ± 1.348 | 1,206.519 ± 1.312 |
| Enrollment response base64 decode | 3.178 ± 0.004 | 17.248 ± 0.113 | 3.173 ± 0.006 | 17.318 ± 0.016 |
| Locate certificate in CMS | 1.539 ± 0.029 | 0.591 ± 0.001 | 1.534 ± 0.021 | 0.591 ± 0.001 |
| CA issuance handler (server clock) | 12.633 ± 2.401 | 14.042 ± 6.423 | n/a | n/a |

In the rerun, ML-DSA signing had a **680 ms median** and ranged from **302 to 2,727 ms**; ECDSA's median was **7.184 ms** (7.182 to 7.186 ms). The GET handshake means, by contrast, were within 6 ms. The CA row measures Lamassu's issuance handler, not bare signing. No matching server access log was retained in the rerun directory, so its CA times are not inferred from board timings.

<details>
<summary>Transport, encoding and post-enrollment CMS timings (mean ms)</summary>

| Operation | Pilot ECDSA (5) | Pilot ML-DSA (5) | Rerun ECDSA (20) | Rerun ML-DSA (19) |
| --- | ---: | ---: | ---: | ---: |
| Fetch TLS server certificate via proxy | 129.3 | 129.9 | 131.6 | 131 |
| Connect transport for GET | 39.1 | 39 | 38.9 | 38.8 |
| GET handshake: send callback | 22.2 | 22.2 | 22.2 | 22.2 |
| GET handshake: receive callback | 295.3 | 294.4 | 293.6 | 293.1 |
| Read GET response | 347.4 | 1,165.6 | 346.2 | 1,158.5 |
| Construct CSR request info | 3 | 3.2 | 3 | 3.2 |
| Assemble signed CSR | 2.7 | 3.1 | 2.7 | 3.1 |
| Base64-encode CSR | 0.3 | 5.1 | 0.3 | 5.1 |
| Connect transport for POST | 39.2 | 39 | 39 | 38.9 |
| POST handshake: send callback | 22.2 | 22.2 | 22.2 | 22.2 |
| POST handshake: receive callback | 294.2 | 294.6 | 293.7 | 293.5 |
| Send POST body | 28.7 | 458.4 | 28.7 | 458.4 |
| Read POST response | 341.2 | 1,305.8 | 340.8 | 1,299.2 |
| CMS SignedData self-test | 1,716.4 | 1,419.8 | 1,105 | 1,585.4 |
| CMS EnvelopedData self-test | 223.3 | 223.3 | 223.3 | 223.7 |
| All CMS self-tests | 1,953.7 | 1,657.1 | 1,342.4 | 1,823.1 |

Both images still run the ML-DSA SignedData and ML-KEM/AES-GCM EnvelopedData self-tests **after** enrollment. Their times are not part of either EST request. The CSV includes their individual cryptographic operations.

</details>

### Traffic and memory

DER sizes, traffic and counts are means per successful enrollment. Each boot made two HTTP requests over two TLS connections. TLS bytes include headers and handshake traffic but exclude UART headers, diagnostics, TCP/IP headers and the proxy's separate certificate fetch. A UART frame is not necessarily a TLS record.

| Quantity | Pilot ECDSA (5) | Pilot ML-DSA (5) | Rerun ECDSA (20) | Rerun ML-DSA (19) |
| --- | ---: | ---: | ---: | ---: |
| CSR DER | 208.8 | 3,807 | 209.2 | 3,807 |
| Issued certificate DER | 750 | 4,283.4 | 749.4 | 4,283.5 |
| GET: TLS bytes sent | 414 | 414 | 414 | 414 |
| GET: TLS bytes received | 2,175 | 6,635 | 2,172.2 | 6,627.7 |
| POST: TLS bytes sent | 819 | 5,616 | 819 | 5,616 |
| POST: TLS bytes received | 2,117.8 | 7,008.8 | 2,112.4 | 7,007.1 |
| Total bytes sent | 1,233 | 6,030 | 1,233 | 6,030 |
| Total records sent | 13 | 13 | 13 | 13 |
| Total UART payload frames sent | 13 | 17 | 13 | 17 |
| Total bytes received | 4,292.8 | 13,643.8 | 4,284.6 | 13,634.8 |
| Total records received | 20 | 24 | 20 | 24 |
| Total UART payload frames received | 8 | 17 | 8 | 17 |
| Peak heap, enrollment (B) | 57,208 | 73,624 | 57,196 | 73,612 |
| Peak stack, enrollment (B) | 7,460 | 8,332 | 7,460 | 8,332 |
| Peak heap, including CMS self-tests (B) | 57,208 | 73,624 | 57,196 | 73,612 |
| Peak stack, including CMS self-tests (B) | 8,444 | 8,444 | 8,444 | 8,444 |
| Programmed flash (B) | 280,664 | 269,952 | 280,664 | 269,952 |
| Static RAM: .data + .bss (B) | 83,540 | 89,668 | 83,540 | 89,668 |

The rerun exchanged **5,518 TLS bytes** per ECDSA enrollment versus **19,665** for ML-DSA on average (3.56×). Flash and static RAM are properties of the [two firmware images](docs/measurements/lamassu-rerun-20261126-n30-per-profile/raw/images.sha256), not averages. Heap and stack values are the largest observed high-water marks, not worst-case bounds. The ECDSA image adds the P-256 backend while retaining the shared PQC self-tests; its larger flash size is not a comparison of standalone signature libraries.

### Earlier measurements

These ad-hoc RA and Lamassu ML-DSA runs predate the side-by-side comparison. They show why the roughly 7.7-second TLS handshake was investigated. Values are **mean ms within each series**, not pooled across builds or servers. The ad-hoc RA returns a structural test certificate; its issuance time is not a Lamassu CA benchmark.

| Series (capture ID) | Boots | GET handshake | POST handshake | GET total | Complete CSR | POST total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `adhoc-measure-20260517-191728` | 1 | 7,727.8 | 7,761.7 | 8,389.2 | 3,699.0 | 10,071.9 |
| `adhoc-measure-20261125-091536` | 1 | 7,729.0 | 7,739.5 | 8,358.7 | 861.8 | 9,933.2 |
| `lamassu-measure-20261125-094355` | 1 | 7,703.7 | 7,705.2 | 9,239.5 | 2,232.0 | 9,936.4 |
| `lamassu-measure-20261125-095232` | 1 | 1,262.9 | 1,260.3 | 2,805.3 | 821.4 | 3,479.5 |
| `lamassu-repeat-20261125-143720` | 5 | 1,260.9 | 1,258.6 | 2,803.8 | 1,970.9 | 3,475.3 |
| `lamassu-repeat-20261125-150420` | 5 | 1,261.1 | 1,258.9 | 2,830.5 | 1,686.9 | 3,509.8 |
| `lamassu-repeat-20261125-150629` | 5 | 1,211.2 | 1,210.9 | 2,575.1 | 1,453.5 | 3,198.8 |

<details>
<summary>Ad-hoc RA: device and server measurements for the two individual runs</summary>

| Operation | May 17 (ms) | Nov 25 (ms) |
| --- | ---: | ---: |
| Device key generation | 154.423 | 159.192 |
| Device CSR signing | 3,144.686 | 301.696 |
| Device CSR signature verification | 247.302 | 248.344 |
| Build structural test certificate (Python RA) | 0.526 | 0.174 |
| Base64-decode enrollment response | 122.691 | 122.692 |
| Locate certificate in CMS | 0.582 | 0.581 |
| CMS SignedData self-test | 1,069.837 | 1,297.612 |
| CMS EnvelopedData self-test | 224.517 | 224.507 |

Both CSRs were 3,807 bytes DER; both returned certificates were 3,883 bytes DER.
These are individual observations, not estimates of typical signing latency.

</details>

The final resource series above (`150629`, n = 5) measured **162.778 ± 5.387 ms** for device key generation and **16.292 ± 5.742 ms** for the CA handler. Its earlier firmware image used **269,896 B flash** and **89,668 B static RAM**; heap peaked at **73,620 B** and stack at **8,332 B** through enrollment (**8,444 B** after CMS), leaving **24,864 B** of observed headroom. It sent **6,030 TLS bytes** and received **13,635–13,640** per enrollment. See the [original resource CSV](docs/measurements/lamassu-resources-20261125.csv) and [thesis memory table](docs/measurements/section-5-2-memory.tex) for the individual trials and linker limits.

## Dependencies

Required host tools depend on what you run:

- Firmware build: `make`, `arm-none-eabi-gcc`, `arm-none-eabi-size`
- Flashing: either `STM32_Programmer_CLI`, or `st-flash` plus `arm-none-eabi-objcopy`
- UART proxy and ad-hoc RA: Python 3 and `pyserial`
- Lamassu setup: Go, Docker, `curl`, `jq`
- Lamassu source: initialized `LamassuPQC-EST` git submodule

Check your environment with:

```sh
./scripts/est doctor
```

On Debian/Ubuntu/Mint systems, the CLI can install the apt/Python pieces:

```sh
./scripts/est doctor --install
```

This installs `gcc-arm-none-eabi`, `stlink-tools`, `curl`, `jq`, and Python
requirements when missing. STM32CubeProgrammer is distributed by ST, not through
normal apt repositories; install it manually only if you want to use
`STM32_Programmer_CLI`. The flash command auto-selects `STM32_Programmer_CLI`
when present, otherwise `st-flash`.

If a pyenv environment named `EST` exists, `./scripts/est` uses it
automatically. To force a different interpreter:

```sh
EST_PYTHON=/path/to/python3 ./scripts/est doctor
```

## Command Reference

```sh
./scripts/est doctor
```
Checks required tools, Python modules, generated Makefile, firmware ELF, and
Lamassu submodule/setup script presence.

```sh
./scripts/est doctor --install
./scripts/est install-deps
```
Installs missing apt/Python dependencies where supported.

```sh
./scripts/est build --profile adhoc --clean
./scripts/est build --profile lamassu --clean
./scripts/est build --profile lamassu-ecdsa --clean
```
Builds firmware using the generated `Debug/makefile`. The profile selects the
firmware target:

- `adhoc`: DMS/APS ID `est-ra`, TLS client certificate enabled
- `lamassu`: DMS/APS ID `mldsa44-est-dms`, Lamassu PQC flow
- `lamassu-ecdsa`: DMS/APS ID `p256-ec-est-dms`, classical enrollment on the same Lamassu server

If the generated Makefile is missing, a headless STM32CubeIDE build can be used:

```sh
./scripts/est build --cubeide
```

```sh
./scripts/est flash
./scripts/est flash --tool stlink
./scripts/est flash --elf Debug/EST.elf
```
Flashes the built firmware over ST-LINK.

```sh
./scripts/est proxy --serial-port /dev/ttyACM0
```
Starts only the UART-to-TCP proxy.

```sh
./scripts/est adhoc-ra
```
Starts only the local Python ad-hoc EST RA.

```sh
./scripts/est adhoc-demo --serial-port /dev/ttyACM0
```
Starts the ad-hoc RA and UART proxy, then resets the board.

```sh
./scripts/est lamassu-setup --alg 44
```
Configures an already running Lamassu instance for the STM demo by running
`LamassuPQC-EST/lamassuiot/PQCscripts/setup_stm.sh`.

```sh
./scripts/est lamassu-run --serial-port /dev/ttyACM0
```
Starts the UART proxy for a running/configured Lamassu instance, then resets the
board.

```sh
./scripts/est demo --serial-port /dev/ttyACM0
```
Legacy one-command Lamassu orchestration. Prefer the split Lamassu workflow
below when debugging.

Useful options:

- `--build`: build before running, available on `adhoc-demo` and `lamassu-run`
- `--flash`: flash before running, available on `adhoc-demo` and `lamassu-run`
- `--no-reset`: do not reset the board after host services start
- `--proxy-verbose`: show raw UART/TCP byte-flow logs
- `--stm-log`: attempt ITM/SWV logging with `st-trace`
- `--measure-log PATH`: append ad-hoc or Lamassu run measurements to a specific JSONL file

The normal UART proxy is quiet about raw TLS transport bytes, but it prints STM
firmware `printf` output carried in UART log frames. Use `--proxy-verbose` only
when debugging the transport itself. The ITM/SWV monitor is optional and may be
unreliable on some host setups.

## Run The Ad-Hoc Version

Use this path first when validating the STM firmware and EST client behavior.
It avoids Lamassu and runs everything locally in Python.

```sh
./scripts/est build --profile adhoc --clean
./scripts/est flash
./scripts/est adhoc-demo --serial-port /dev/ttyACM0
```

Each `adhoc-demo` run writes a measurement file under `logs/`, for example
`logs/adhoc-measure-20260517-153000.jsonl`. The file contains timestamped JSON
records from the CLI, the UART proxy, and the ad-hoc RA. It captures dynamic
data such as reset timing, request durations, CSR/certificate/CMS sizes, UART
byte counts, and STM log output. The firmware also emits `MEASURE` lines from
the Cortex-M DWT cycle counter; the proxy stores these as structured
`stm_cycles`, `stm_size`, and `stm_meta` JSON records. Use `--measure-log PATH`
to choose the output file explicitly.

`adhoc-demo` starts:

1. `EST_Python/adhoc_ra/adhoc_est_ra.py`
2. `EST_Python/EST_networking.py`
3. a board reset through `st-flash` or `STM32_Programmer_CLI`

The expected successful end of the STM output includes:

```text
est_client_simpleenroll OK
CMS SignedData ML-DSA-44 self-test OK
CMS EnvelopedData ML-KEM-512 + AES-128-GCM self-test OK
EST test finished
```

## Run The Lamassu PQC Version

From the firmware directory (the one containing `scripts/est`), initialize
the Lamassu submodule. Its GitHub SSH URL uses port 443 and requires an SSH
key with read access to `JiriHr/LamassuPQC-EST`.

```sh
git -C .. submodule update --init --recursive -- EST/LamassuPQC-EST
```

Start Lamassu manually in its own terminal so the service logs and Docker
lifecycle stay visible:

```sh
cd LamassuPQC-EST/lamassuiot
go run ./monolithic/cmd/development/main.go
```

In a second terminal, from the project root:

```sh
./scripts/est build --profile lamassu --clean
./scripts/est flash
./scripts/est lamassu-setup --alg 44
./scripts/est lamassu-run --serial-port /dev/ttyACM0
```

`lamassu-setup` waits for `http://127.0.0.1:8080`, then configures the
ML-DSA-44 CA/profile/DMS using the submodule setup script.

`lamassu-run` assumes Lamassu has already been started and configured. It starts
only the UART proxy, resets the board by default, and prints STM firmware output
from the UART log frames.

### Run the classical Lamassu baseline

Leave the same Lamassu server running. From the firmware project directory:

```sh
./scripts/est lamassu-setup --alg ecdsa
./scripts/est build --profile lamassu-ecdsa --clean
./scripts/est flash
./scripts/est lamassu-run --profile lamassu-ecdsa --serial-port /dev/ttyACM0
```

Check for `EST profile: lamassu-ecdsa-p256`, successful `cacerts` and
`simpleenroll`, and an issued ECDSA certificate. This setup provisions a
separate P-256 CA and DMS; it does not replace the ML-DSA CA or change TLS.
Selecting a run profile alone does **not** switch the flashed image. To switch
back, repeat the ML-DSA build and flash steps above.

For measurements, capture the Lamassu server log as described below. Stop any
interactive UART runner, then collect five fresh resets with the currently
flashed image. The trial runner requires `st-flash` and a new output directory:

```sh
python3 tools/lamassu_trials.py --profile lamassu-ecdsa --serial-port /dev/ttyACM0 logs/p256-series
python3 tools/lamassu_resources.py --algorithm ecdsa /tmp/lamassu.log logs/p256-series/trial-*.jsonl > p256.csv
```

For ML-DSA, flash `--profile lamassu` using the build/flash commands above,
then use `--profile lamassu`, `--algorithm mldsa`, and new output paths in
the trial and report commands. See the [partial rerun and raw data](docs/measurements/lamassu-rerun-20261126-n30-per-profile/raw/)
or the [five-trial pilot comparison](docs/measurements/lamassu-classic-comparison.md).

### Measure a Lamassu run

Each `lamassu-run` prints its output path, normally
`logs/lamassu-measure-YYYYMMDD-HHMMSS.jsonl`. For one trial, use a fresh
file. Confirm the board reports `EST profile: lamassu-pqc-mldsa44`, both EST
requests report success, and the board prints `EST test finished`. Then stop
the runner with Ctrl+C. To list the STM32 timings from that trial, run:

```sh
./scripts/est lamassu-run --serial-port /dev/ttyACM0 --measure-log logs/lamassu-trial-01.jsonl
jq -r 'select(.event == "stm_cycles") | [.name, .cycles] | @tsv' logs/lamassu-trial-01.jsonl
```

| Operation | DWT cycle record |
| --- | --- |
| GET /cacerts and POST /simpleenroll | `est_get_cacerts_total`, `est_simpleenroll_total` |
| TLS handshake for each request | `tls_handshake_cacerts`, `tls_handshake_simpleenroll` |
| Time inside handshake transport callbacks (part of the handshake total) | `tls_handshake_send_<op>`, `tls_handshake_recv_<op>`, where `<op>` is `cacerts` or `simpleenroll` |
| CSR generation, including key generation and encoding | `csr_generation_total` |
| Device key generation, CSR signing and local verification | `mldsa_keypair`, `mldsa_sign_csr`, `mldsa_verify_csr` (prefix `ecdsa_` on P-256) |
| HTTP response reads | `http_read_response_cacerts`, `http_read_response_simpleenroll` |
| Enrollment response base64 decoding and certificate extraction | `cms_response_base64_decode`, `cms_find_certificate` |

Divide cycles by the same boot's `stm_meta` value for `hclk_hz` to obtain
seconds. Handshake timings include transport waits. Request totals include the
handshake and HTTP response read. Enrollment response decoding and extraction
follow the POST total. If the proxy captures output from two boots around the
automatic reset, use the complete boot with both successful requests.
For a single-reset capture, start `lamassu-run` with `--no-reset`. Once the
proxy prints `Proxy started`, press the board's reset button once or run
`st-flash reset` in another terminal.

For comparable trials, use the clean CLI build and flash steps above. The CLI
builds the built-in PSA crypto driver with `-O2` for both profiles; the
Cortex-M4 build also enables the library's assembly arithmetic. Record the
build configuration alongside the clock rate and UART baud rate.

To interpret a handshake, subtract its send and receive cycles from its total.
The remainder is time outside the transport callbacks, not a measurement of
cryptography alone. Receive cycles include blocking while the board waits for
the UART proxy and server; these counters cannot split those waits further.

### Traffic, memory and CA issuance

The [five-trial dataset](docs/measurements/lamassu-resources-20261125.csv)
and [Section 5.2 LaTeX table](docs/measurements/section-5-2-memory.tex)
are from the instrumented Lamassu firmware at 64 MHz and 115200 baud.
The table uses the programmed binary size and the ELF sections from the
same build (ELF SHA-256 `32d56d5b16d3fee5c7b2d823556bc330de23badbeafae421ed466d4c4ffed0bf`).

For a new dataset, capture the local development server's console output
(for example, append `2>&1 | tee /tmp/lamassu.log` to its launch command).
Use one board and no concurrent enrollments. Provision the DMS, clean-build
and flash the Lamassu profile, then run each trial into a separate JSONL file.
On the server host, with its local time zone, run:

```sh
python3 tools/lamassu_resources.py /tmp/lamassu.log logs/lamassu-trial-*.jsonl > resources.csv
arm-none-eabi-objdump -h Debug/EST.elf
arm-none-eabi-objcopy -O binary Debug/EST.elf /tmp/est-image.bin
wc -c /tmp/est-image.bin
```

Traffic totals cover the board's two TLS connections (GET and POST), including
handshakes, TLS headers and received alerts. The meter counts data payloads
after a successful UART write or full frame read; it excludes UART headers,
debug text, proxy commands, TCP/IP headers, and the proxy's own TLS connection
for certificate bootstrap. A TLS record can span several UART frames, or a
single frame can contain several records. Neither count is an HTTP request count.
In the five trials the board sent 6,030 TLS bytes and received 13,635--13,640;
each trial exchanged 37 TLS records for two HTTP requests.

The board's `mldsa_keypair` timer measures key generation only. CA issuance is
Lamassu's server-side HTTP handler time for a successful
`POST /v1/cas/mldsa44-est-ca/certificates/sign`, matched to the board's POST
window. It includes CA service work, not just the signature primitive; it
excludes the board's TLS handshake and the outer EST exchange. The host was
an Intel Core i5-10300H running the development filesystem crypto engine.
Treat the complete server log as local test data; the CA access lines alone
are sufficient for the reporting tool.

## Replug On Failure

The board/host USB CDC and ST-LINK state can remain stale after a previous run.
If the first run after flashing or after a failed run shows any of these:

- empty proxy reply
- TLS EOF
- `SSL - An invalid SSL record was received`
- mixed or corrupted log text
- no UART progress after reset

Stop the demo with `Ctrl+C`, unplug and reconnect the board USB cable, confirm
the serial device is still `/dev/ttyACM0` or update `--serial-port`, and rerun
`adhoc-demo` or `lamassu-run`.

In practice, the Lamassu path is most reliable if the board USB cable is
replugged after each demo run. This clears stale USB CDC/ST-LINK state and any
partial UART frames left from the previous attempt.
