"""Regenerate this series' CSVs from its retained raw logs (Python standard library)."""
import csv
import json
import os
from pathlib import Path
from statistics import mean, median, quantiles, stdev
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from lamassu_resources import ca_samples, trial


def write_csv(path, rows):
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def run():
    os.environ["TZ"] = "Europe/Prague"  # server console uses local wall time
    time.tzset()
    ledger = [line.split() for line in (HERE / "raw/attempts.txt").read_text().splitlines()]
    access = (HERE / "ca-access.log").read_text().splitlines()
    summaries = []
    for alg, blocks in (("ecdsa", (1, 3, 5)), ("mldsa", (2, 4, 6))):
        samples = ca_samples(access, alg)
        runs = [(name, attempt) for status, name, attempt in ledger
                if status == "PASS" and name.startswith(alg + "-")]
        expected = [f"{alg}-b{b:02}-t{i:02}" for b in blocks for i in range(1, 11)]
        if [name for name, _ in runs] != expected:
            raise ValueError(f"{alg}: expected three complete ten-trial blocks")
        rows = []
        for name, attempt in runs:
            path = HERE / "raw" / f"{name}-a{attempt}" / "trial-01.jsonl"
            row = trial(path, samples, alg)
            row["trial"] = name
            row["source"] = str(path.relative_to(HERE))
            events = [json.loads(line) for line in path.read_text().splitlines()]
            start = max(i for i, r in enumerate(events) if r.get("name") == "hclk_hz")
            for event in events[start:]:
                if event["event"] == "stm_size":
                    key = event["name"]
                    if key.startswith(alg + "_"):
                        key = "enrollment_" + key.removeprefix(alg + "_")
                    if not key.startswith("tls_tx_") and not key.startswith("tls_rx_") and not key.startswith(("est_", "full_")):
                        row[key + "_bytes"] = event["bytes"]
                if event["event"] == "stm_cycles":
                    key = event["name"]
                    if key.startswith(alg + "_"):
                        key = key.removeprefix(alg + "_")
                    if key == "keypair":
                        key = "keygen"
                    row[key + "_cycles"] = event["cycles"]
                    row[key + "_ms"] = 1000 * event["cycles"] / row["hclk_hz"]
            for op in ("cacerts", "simpleenroll"):
                outside = (row[f"tls_handshake_{op}_cycles"] - row[f"tls_handshake_send_{op}_cycles"]
                           - row[f"tls_handshake_recv_{op}_cycles"])
                if outside < 0:
                    raise ValueError(f"{name}: inconsistent handshake timers")
                row[f"tls_handshake_outside_callbacks_{op}_ms"] = 1000 * outside / row["hclk_hz"]
            if row["hclk_hz"] != 64000000:
                raise ValueError(f"{name}: unexpected board clock")
            rows.append(row)
        write_csv(HERE / f"{alg}-trials.csv", rows)
        for metric in rows[0]:
            if metric in ("source", "trial"):
                continue
            vals = [r[metric] for r in rows]
            q = quantiles(vals, n=100, method="inclusive")
            summaries.append(dict(profile=alg, metric=metric, n=len(vals), mean=mean(vals),
                                  sample_sd=stdev(vals), min=min(vals), p25=q[24],
                                  median=median(vals), p75=q[74], p95=q[94], max=max(vals)))
    write_csv(HERE / "distributions.csv", summaries)


if __name__ == "__main__":
    run()
