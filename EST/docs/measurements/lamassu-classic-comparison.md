# ECDSA P-256 vs ML-DSA-44 enrollment on LamassuIoT

Five successful enrollments per profile, measured on 2026-11-25. Per-trial
data, including raw DWT cycles: [ECDSA CSV](comparison-20261125-ecdsa.csv)
and [ML-DSA CSV](comparison-20261125-mldsa.csv). Each row is one board reset.

## Latency

Mean ± sample standard deviation (n = 5), in milliseconds. Device times are
DWT cycles divided by 64,000 cycles/ms. Only the CA handler uses the server
clock. Rows overlap: for example, the POST total includes its TLS handshake,
so do not add the handshake or CA time to that total.

| Operation | ECDSA P-256 | ML-DSA-44 |
| --- | ---: | ---: |
| Generate device key pair | 6.099 ± <0.001 | 161.080 ± 8.008 |
| Sign CSR request info | 7.184 ± 0.001 | 1,003.252 ± 522.221 |
| Verify CSR signature locally | 19.207 ± 0.181 | 249.328 ± 0.576 |
| Generate complete CSR, including encoding and in-scope logs | 129.042 ± 0.185 | 1,517.464 ± 517.951 |
| GET /cacerts, including TLS | 1,760.082 ± 2.165 | 2,573.206 ± 2.287 |
| TLS handshake for GET | 1,212.659 ± 1.288 | 1,207.501 ± 1.044 |
| POST /simpleenroll, including TLS | 1,804.808 ± 1.228 | 3,196.165 ± 2.135 |
| TLS handshake for POST | 1,210.330 ± 0.879 | 1,206.939 ± 1.530 |
| CA issuance handler on server (not just signing) | 12.633 ± 2.401 | 14.042 ± 6.423 |
| Base64-decode enrollment response | 3.178 ± 0.004 | 17.248 ± 0.113 |
| Locate certificate in CMS response | 1.539 ± 0.029 | 0.591 ± 0.001 |

ML-DSA CSR generation took 11.8 times as long on average. Signing varied
from 302 to 1,678 ms across the five ML-DSA trials. The handshake means were
within 6 ms of one another: this compares **enrollment signatures and
certificates**, not two TLS cipher suites.

## Traffic and memory

Traffic and DER sizes are means per enrollment in bytes; record counts are
per enrollment. Static footprint is from each linked ELF. Runtime memory
figures are maximum observed high-water marks, not worst-case bounds.

| Quantity | ECDSA P-256 | ML-DSA-44 |
| --- | ---: | ---: |
| CSR DER / issued certificate DER (bytes) | 208.8 / 750.0 | 3,807 / 4,283.4 |
| TLS bytes sent / received by STM32 | 1,233 / 4,292.8 | 6,030 / 13,643.8 |
| TLS records sent / received | 13 / 20 | 13 / 24 |
| HTTP requests / TLS handshakes | 2 / 2 | 2 / 2 |
| Programmed flash (bytes) | 280,664 | 269,952 |
| Static RAM: .data + .bss (bytes) | 83,540 | 89,668 |
| Enrollment heap / stack high-water (bytes) | 57,208 / 7,460 | 73,624 / 8,332 |
| Stack high-water after shared CMS self-tests (bytes) | 8,444 | 8,444 |

ML-DSA enrollment exchanged 3.56 times as many TLS bytes across both
directions, excluding UART framing, diagnostics, TCP/IP headers and the
proxy's certificate-bootstrap connection. The ECDSA build used less RAM but
more flash: it adds the P-256 enrollment backend while retaining the same
post-enrollment PQC self-tests. Neither image is a minimized library benchmark.

## Comparison conditions

Same STM32WB55, 64 MHz clock, direct HAL RNG, 115200-baud UART proxy, debug
build configuration, TLS configuration and local Lamassu server. Each trial
made a verified TLS connection for GET and another for POST, verified its
CSR locally, and received HTTP 200 for both requests. ECDSA was measured
first, then ML-DSA; the samples were not interleaved. Five trials describe
this setup, not a general distribution or a meaningful server-side ranking.

Both DMS configurations require CSR signature verification and use the same
enrollment policy. Separate equal-length DMS IDs and device names avoid
cross-profile identity collisions. The ECDSA CSR uses the uploaded Cortex-M4
P-256 implementation and SHA-256; ML-DSA uses the existing ML-DSA-44
backend. The issued certificate and CA bundle change with the algorithm.
mbedTLS can parse the ECDSA certificate; the ML-DSA path uses the project's
DER extraction fallback. See the [run and reproduction instructions](../../README.md#run-the-classical-lamassu-baseline).
