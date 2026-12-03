"""Run fresh, individually reset enrollment trials with the currently flashed image."""
import argparse
import json
from pathlib import Path
import signal
import subprocess
import time


def wait_for(path, marker, proc, timeout, offset=0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and proc.poll() is None:
        if path.exists():
            with path.open("rb") as f:
                f.seek(offset)
                if marker in f.read():
                    return
        time.sleep(.15)
    raise RuntimeError(f"{path}: did not see {marker!r}; check the console log")


def run(args):
    if args.trials < 1:
        raise ValueError("--trials must be positive")
    args.out.mkdir(parents=True, exist_ok=False)
    runner = Path(__file__).resolve().parents[1] / "scripts" / "est"
    for i in range(1, args.trials + 1):
        path = (args.out / f"trial-{i:02}.jsonl").resolve()
        with path.with_suffix(".txt").open("x") as console:
            proc = subprocess.Popen([runner, "lamassu-run", "--profile", args.profile, "--no-reset",
                                     "--serial-port", args.serial_port, "--measure-log", path],
                                    stdout=console, stderr=subprocess.STDOUT)
            try:
                wait_for(path, b'"proxy_start"', proc, 30)
                offset = path.stat().st_size
                subprocess.run(["st-flash", "reset"], check=True, timeout=15)
                wait_for(path, b"EST test finished", proc, 90, offset)
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGINT)
                    proc.wait(timeout=15)
        records = [json.loads(line) for line in path.read_text().splitlines()]
        boot = max(j for j, r in enumerate(records) if r.get("name") == "hclk_hz")
        messages = "".join(r["text"] for r in records[boot:] if r["event"] == "stm_log")
        expected = "lamassu-ecdsa-p256" if args.profile == "lamassu-ecdsa" else "lamassu-pqc-mldsa44"
        if (not all(s in messages for s in (expected, "local verification OK", "est_client_get_cacerts OK",
                    "est_client_simpleenroll OK", "Found DER certificate", "EST test finished"))
                or messages.count("Certificate verification OK") != 2 or messages.count("HTTP status code: 200") != 2):
            raise RuntimeError(f"{path}: incomplete or mismatched enrollment")
        print(f"{path}: verified", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("lamassu", "lamassu-ecdsa"), required=True)
    parser.add_argument("--serial-port", required=True)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("out", type=Path, help="new output directory")
    run(parser.parse_args())
