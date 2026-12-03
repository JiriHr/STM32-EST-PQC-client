# EST STM32 Demo

This project is an STM32WB55 EST client demo with ML-DSA-44 or ECDSA P-256 CSR generation,
EST enrollment, a UART-to-TCP TLS transport proxy, and two runnable RA paths:

- `adhoc`: local Python ad-hoc EST RA, fastest path for STM/client testing.
- `lamassu`: Lamassu PQC EST flow from the `dp-lamassupqc-EST` submodule.

Use `./scripts/est` for normal build, flash, setup, and run tasks. You should
not need to open STM32CubeIDE for the usual workflow.

## Dependencies

Required host tools depend on what you run:

- Firmware build: `make`, `arm-none-eabi-gcc`, `arm-none-eabi-size`
- Flashing: either `STM32_Programmer_CLI`, or `st-flash` plus `arm-none-eabi-objcopy`
- UART proxy and ad-hoc RA: Python 3 and `pyserial`
- Lamassu setup: Go, Docker, `curl`, `jq`
- Lamassu source: initialized `dp-lamassupqc-EST` git submodule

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
`dp-lamassupqc-EST/lamassuiot/PQCscripts/setup_stm.sh`.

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

Initialize the Lamassu PQC submodule if needed:

```sh
git submodule update --init --recursive
```

Start Lamassu manually in its own terminal so the service logs and Docker
lifecycle stay visible:

```sh
cd dp-lamassupqc-EST/lamassuiot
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
the trial and report commands. See the [30-trial-per-profile rerun and raw data](docs/measurements/lamassu-rerun-20261126-n30-per-profile/)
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
