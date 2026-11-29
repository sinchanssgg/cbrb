#!/usr/bin/env python3
"""Summarize one recovery latency per broadcast and plot experiment metrics."""

import argparse
import csv
import glob
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median



def recovery(report, required, nodes):
    """Return the metric only when every correct reader has a comparable delivery."""
    result = dict(
        recovery_status="incomplete", recovery_clock=None, recovery_latency_ms=None,
        recovery_uncertainty_ms=None, readers_without_timed_delivery=None,
    )
    if "release" not in report or "observation_ms" not in report:
        result["recovery_status"] = "legacy_missing_timestamps"
        return result
    release = report["release"]
    if release is None:
        result["readers_without_timed_delivery"] = ",".join(map(str, sorted(required)))
        return result
    result["recovery_clock"] = release["clock"]
    if not required:
        result["recovery_status"] = "no_correct_readers"
        return result
    window = report["observation_ms"] * 1_000_000
    missing, invalid, uncertain, times = [], [], [], []
    for reader in sorted(required):
        node = nodes.get(reader, {})
        delivery = node.get("delivery")
        if not node.get("delivered"):
            missing.append(reader)
            continue
        if (delivery is None or delivery["clock"] != release["clock"]
                or delivery["uncertainty_ns"] is None or release["uncertainty_ns"] is None):
            invalid.append(reader)
            continue
        delta = delivery["ns"] - release["ns"]
        uncertainty = delivery["uncertainty_ns"] + release["uncertainty_ns"]
        if delta - uncertainty > window:
            missing.append(reader)
        elif delta < 0:
            invalid.append(reader)
        elif delta + uncertainty > window:
            uncertain.append(reader)
        else:
            times.append((delta, uncertainty))
    result["readers_without_timed_delivery"] = ",".join(map(str, sorted(missing + invalid + uncertain)))
    if missing:
        return result
    if invalid:
        result["recovery_status"] = "clock_invalid"
        return result
    if uncertain:
        result["recovery_status"] = "window_uncertain"
        return result
    last = max(delta for delta, _ in times)
    latest_possible = max(delta + error for delta, error in times)
    earliest_possible = max(delta - error for delta, error in times)
    result.update(
        recovery_status="complete",
        recovery_latency_ms=last / 1e6,
        recovery_uncertainty_ms=max(latest_possible - last, last - earliest_possible) / 1e6,
    )
    return result


def summarize(report):
    nodes = {node["node_id"]: node for node in report["nodes"].values()}
    variants = {node["variant"] for node in nodes.values()}
    if len(variants) > 1:
        raise ValueError("all nodes in a run must use the same variant")
    # Legacy reports lack the harness's fault set.
    faults = report.get("byzantine", [i for i, node in nodes.items() if node["byzantine"]])
    correct = set(report["readers"]) - set(faults)
    delivered = [nodes[i] for i in correct if i in nodes and nodes[i]["delivered"]]
    local_times = [
        (node["recon_done_at_ns"] - node["cert_adopted_at_ns"]) / 1e6
        for node in delivered
        if node.get("recon_done_at_ns") is not None and node.get("cert_adopted_at_ns") is not None
    ]
    return dict(
        n=report["n"], t=report["t"], c=report["c"], message_len=report["message_len"],
        variant=next(iter(variants), "unknown"), readers=len(report["readers"]),
        correct_readers=len(correct), delivered=len(delivered),
        reports_received=len(nodes), sent_bytes=sum(node["bytes_sent"] for node in nodes.values()),
        observation_ms=report.get("observation_ms"),
        max_local_adoption_to_delivery_ms=(
            max(local_times) if local_times and len(local_times) == len(correct) else None
        ),
        **recovery(report, correct, nodes),
    )


def plot(runs, output, field, label):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    groups = defaultdict(lambda: defaultdict(list))
    for run in runs:
        if run[field] is None or (field == "sent_bytes" and run["reports_received"] != run["n"]):
            continue
        clock = run["recovery_clock"] if field == "recovery_latency_ms" else ""
        series = (run["variant"], run["readers"], run["message_len"], clock)
        error = run["recovery_uncertainty_ms"] if field == "recovery_latency_ms" else 0
        groups[series][run["n"]].append((run[field], error))
    if not groups:
        return
    fig, ax = plt.subplots(figsize=(6, 4))
    for (variant, readers, size, clock), values in sorted(groups.items()):
        ns = sorted(values)
        medians = [median(value for value, _ in values[n]) for n in ns]
        errors = [max(error for _, error in values[n]) for n in ns]
        label = f"{variant}, {readers} readers, {size} B"
        if clock:
            label += f", {clock}"
        ax.errorbar(ns, medians, yerr=errors, marker="o", label=label)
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
    for status, count in sorted(Counter(run["recovery_status"] for run in runs).items()):
        print(f"{status}: {count} broadcast(s)")
    args.outdir.mkdir(parents=True, exist_ok=True)
    with (args.outdir / "aggregate.csv").open("w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(runs[0]))
        writer.writeheader()
        writer.writerows(runs)
    plot(runs, args.outdir, "sent_bytes", "Bytes sent per broadcast")
    plot(runs, args.outdir, "recovery_latency_ms", "Certificate release to last correct delivery (ms)")
    plot(runs, args.outdir, "max_local_adoption_to_delivery_ms", "Maximum local adoption-to-delivery (ms)")


if __name__ == "__main__":
    main()
