#!/usr/bin/env python3
"""Summarize controller reports and plot traffic and local recovery latency."""

import argparse
import csv
import glob
import json
from collections import defaultdict
from pathlib import Path
from statistics import median

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def summarize(report):
    nodes = list(report["nodes"].values())
    variants = {node["variant"] for node in nodes}
    if len(variants) != 1:
        raise ValueError("all nodes in a run must use the same variant")
    correct = [node for node in nodes if node["is_reader"] and not node["byzantine"]]
    delivered = [node for node in correct if node["delivered"]]
    last_latency = max((
        (node["recon_done_at_ns"] - node["cert_adopted_at_ns"]) / 1e6
        for node in delivered
    ), default=None) if len(delivered) == len(correct) else None
    return dict(
        n=report["n"], t=report["t"], c=report["c"], message_len=report["message_len"],
        variant=variants.pop(), readers=len(report["readers"]), correct_readers=len(correct),
        delivered=len(delivered), sent_bytes=sum(node["bytes_sent"] for node in nodes),
        last_local_recovery_ms=last_latency,
    )


def plot(runs, output, field, label):
    groups = defaultdict(lambda: defaultdict(list))
    for run in runs:
        if run[field] is not None:
            series = (run["variant"], run["readers"], run["message_len"])
            groups[series][run["n"]].append(run[field])
    if not groups:
        return
    fig, ax = plt.subplots(figsize=(6, 4))
    for (variant, readers, size), values in sorted(groups.items()):
        ns = sorted(values)
        ax.plot(ns, [median(values[n]) for n in ns], marker="o",
                label=f"{variant}, {readers} readers, {size} B")
    ax.set_xlabel("Processes")
    ax.set_ylabel(label)
    ax.legend()
    fig.tight_layout()
    fig.savefig(output / f"{field}.pdf")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--glob", default="data/*.json")
    parser.add_argument("--outdir", default=Path("figures"), type=Path)
    args = parser.parse_args()
    paths = sorted(glob.glob(args.glob))
    if not paths:
        parser.error(f"no reports matched {args.glob!r}")
    runs = []
    for path in paths:
        with open(path) as source:
            runs.append(dict(source=path, **summarize(json.load(source))))
    args.outdir.mkdir(parents=True, exist_ok=True)
    with (args.outdir / "aggregate.csv").open("w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(runs[0]))
        writer.writeheader()
        writer.writerows(runs)
    plot(runs, args.outdir, "sent_bytes", "Bytes sent per broadcast")
    plot(runs, args.outdir, "last_local_recovery_ms", "Slowest reader recovery (ms)")


if __name__ == "__main__":
    main()
