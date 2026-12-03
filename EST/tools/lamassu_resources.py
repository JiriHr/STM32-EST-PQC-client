"""Tabulate one complete measured board enrollment per JSONL file (same host as CA)."""
import argparse
import csv
from datetime import datetime
import json
from pathlib import Path
import re
import sys


def ca_samples(log, algorithm="mldsa"):
    ca = "p256-ec-est-ca" if algorithm == "ecdsa" else "mldsa44-est-ca"
    samples = []
    for line in log:
        if f'"/v1/cas/{ca}/certificates/sign"' not in line:
            continue
        line = re.sub(r"\x1b\[[\d;]*m", "", line)
        match = re.search(r'\[CA\] \[HTTP Server\].*?POST\s+201\b[^|]*\|\s*'
                          r'([\d.]+)(ns|[µμu]s|ms|s)\s*\|', line)
        if match:
            # Lamassu logs host-local timestamps; the UART JSONL is UTC.
            ts = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").astimezone()
            ms = float(match[1]) * {"ns": 1e-6, "µs": .001, "μs": .001,
                                    "us": .001, "ms": 1, "s": 1000}[match[2]]
            samples.append((ts, ms))
    return samples


def trial(path, samples, algorithm="mldsa"):
    data = [json.loads(line) for line in path.read_text().splitlines()]
    data = data[max(i for i, r in enumerate(data) if r.get("name") == "hclk_hz"):]
    logs = [(r["text"], datetime.fromisoformat(r["wall_time"].replace("Z", "+00:00")))
            for r in data if r["event"] == "stm_log"]
    text = "".join(t for t, _ in logs)
    profile = "lamassu-ecdsa-p256" if algorithm == "ecdsa" else "lamassu-pqc-mldsa44"
    if not all(s in text for s in ("EST profile: " + profile, "local verification OK", "est_client_get_cacerts OK",
               "est_client_simpleenroll OK", "Found DER certificate", "EST test finished")) or (
               text.count("HTTP status code: 200") != 2 or text.count("Certificate verification OK") != 2):
        raise ValueError(f"{path}: not one complete successful Lamassu enrollment")
    start = next(ts for t, ts in logs if "STEP 3: POST simpleenroll" in t)
    end = next(ts for t, ts in logs if "est_client_simpleenroll OK" in t)
    matched = [ms for ts, ms in samples if start <= ts <= end]
    if len(matched) != 1:
        raise ValueError(f"{path}: expected one CA issuance in POST window, found {len(matched)}")
    metrics = {r["name"]: r.get("value", r.get("bytes", r.get("cycles")))
               for r in data if r["event"] in {"stm_size", "stm_meta", "stm_cycles"}}
    row = {"trial": path.stem, "http_requests": 2}
    for op in ("cacerts", "simpleenroll"):
        for d in ("tx", "rx"):
            if metrics[f"tls_{d}_partial_{op}"]:
                raise ValueError(f"{path}: incomplete {d} TLS record for {op}")
            for metric in ("bytes", "records", "frames"):
                k = f"tls_{d}_{op}" if metric == "bytes" else f"tls_{d}_{metric}_{op}"
                row[f"{op}_{d}_{metric}"] = metrics[k]
    for d in ("tx", "rx"):
        for metric in ("bytes", "records", "frames"):
            row[f"total_{d}_{metric}"] = sum(row[f"{op}_{d}_{metric}"] for op in ("cacerts", "simpleenroll"))
    for stage in ("est", "full"):
        for metric in ("stack_high_water", "heap_high_water", "unmarked_gap"):
            k = f"{stage}_{metric}"
            row[k] = metrics[k]
        if not row[f"{stage}_unmarked_gap"]:
            raise ValueError(f"{path}: heap and stack marks cannot be distinguished")
    hz = metrics["hclk_hz"]
    keygen = metrics[algorithm + "_keypair"]
    row.update(hclk_hz=hz, keygen_cycles=keygen, keygen_ms=1000 * keygen / hz, ca_issuance_ms=matched[0])
    for name in ("csr_generation_total", "est_get_cacerts_total", "est_simpleenroll_total",
                 "tls_handshake_cacerts", "tls_handshake_simpleenroll", "cms_response_base64_decode",
                 "cms_find_certificate", "sign_csr", "verify_csr"):
        key = algorithm + "_" + name if name in ("sign_csr", "verify_csr") else name
        row[name + "_cycles"] = metrics[key]
    for name in ("csr_der", "issued_cert_der"):
        row[name + "_bytes"] = metrics[name]
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server_log", type=Path)
    parser.add_argument("--algorithm", choices=("mldsa", "ecdsa"), default="mldsa")
    parser.add_argument("trials", nargs="+", type=Path)
    args = parser.parse_args()
    with args.server_log.open(errors="replace") as f:
        samples = ca_samples(f, args.algorithm)
    rows = [trial(p, samples, args.algorithm) for p in args.trials]
    writer = csv.DictWriter(sys.stdout, rows[0].keys(), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
