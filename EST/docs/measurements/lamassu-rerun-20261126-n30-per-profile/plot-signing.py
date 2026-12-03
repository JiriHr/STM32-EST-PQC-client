"""Optional: regenerate the vector figure after report.py (requires matplotlib)."""
import csv
from pathlib import Path
from statistics import median

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

root = Path(__file__).resolve().parent
fig, axes = plt.subplots(2, 1, sharex=True, figsize=(6.6, 4.6), constrained_layout=True)
for ax, slug, title, color in zip(axes, ("ecdsa", "mldsa"), ("ECDSA P-256", "ML-DSA-44"),
                                  ("#246680", "#9a4127")):
    with (root / f"{slug}-trials.csv").open() as stream:
        times = [float(r["sign_csr_ms"]) for r in csv.DictReader(stream)]
    ax.plot(range(1, len(times) + 1), times, "o", markersize=3.7, color=color)
    ax.axhline(median(times), color=color, linestyle="--", label="Sample median", linewidth=1)
    for boundary in (10.5, 20.5):
        ax.axvline(boundary, color="0.6", linestyle=":", linewidth=0.8)
    ax.set(ylabel="Signing time (ms)", title=title, xlim=(0.5, len(times) + 0.5))
    ax.ticklabel_format(axis="y", useOffset=False, style="plain")
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.2)
    ax.legend(loc="upper right", frameon=False, fontsize=8)
axes[-1].set(xlabel="Trial within profile (dotted lines separate acquisition blocks)",
             xticks=[1, 5, 10, 15, 20, 25, 30])
fig.savefig(root / "signing-by-trial.pdf")
