#!/usr/bin/env python3
"""Check the experiment outcomes recorded by the Rust controller."""

import argparse
import json


def check(report, scenario, no_relay):
    nodes = list(report["nodes"].values())
    certified = set(report["readers"])
    correct_readers = [
        node for node in nodes if node["node_id"] in certified and not node["byzantine"]
    ]
    delivered = [node for node in correct_readers if node["delivered"]]
    if any(node["delivered"] and node["node_id"] not in certified
           for node in nodes if not node["byzantine"]):
        return False, "correct non-reader delivered"
    if scenario == "s3":
        adopted = sum(node["vk_adopted_at_ns"] is not None for node in nodes if not node["byzantine"])
        return adopted == 0 and not delivered, f"{adopted} correct commitments adopted"
    if scenario == "s4" and no_relay:
        return len(delivered) == 1, f"{len(delivered)} correct reader(s) delivered"
    if not correct_readers or len(delivered) != len(correct_readers):
        return False, f"{len(delivered)}/{len(correct_readers)} correct readers delivered"
    k = report["t"] + report["c"] + 1
    if not all(node["distinct_shares_verified"] == k and node["valid_encoding"]
               and node["foreign_shares_after_cleanup"] == 0
               and node["pending_after_cleanup"] == 0 for node in delivered):
        return False, "invalid delivery, wrong threshold or incomplete cleanup"
    hashes = {node["delivered_hash"] for node in delivered if node["delivered_hash"] is not None}
    if len(hashes) > 1:
        return False, "correct readers reported different values"
    if scenario == "s5":
        recovered = sum(node["node_id"] in certified and node["byzantine"] and node["delivered"]
                        for node in nodes)
        return recovered > 0, f"{recovered} Byzantine reader(s) delivered"
    if scenario == "s6":
        peak = max(node["peak_pending"] for node in correct_readers)
        bound = report["n"] * (report["n"] - 1)
        return peak <= bound, f"peak pending {peak}, bound {bound}"
    return True, f"{len(delivered)}/{len(correct_readers)} correct readers delivered"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=[f"s{i}" for i in range(1, 7)])
    parser.add_argument("files", nargs="+")
    parser.add_argument("--no-relay", action="store_true")
    args = parser.parse_args()
    failed = False
    for filename in args.files:
        with open(filename) as source:
            result, detail = check(json.load(source), args.scenario, args.no_relay)
        failed |= not result
        print(f"{'OK' if result else 'FAIL'} {filename}: {detail}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
