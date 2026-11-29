#!/usr/bin/env python3
"""Check authorized delivery, agreement and cleanup in controller reports."""

import argparse
import hashlib
import json
from pathlib import Path


def violations(report, expected_digest, require_delivery):
    readers = set(report["readers"])
    sender, _ = report["mid"]
    nodes = list(report["nodes"].values())
    if not readers or sender in readers or not readers.issubset({node["node_id"] for node in nodes}):
        yield "invalid certified reader set"
    correct = [node for node in nodes if not node["byzantine"]]
    delivered = [node for node in correct if node["delivered"]]
    delivered_ids = {node["node_id"] for node in delivered}
    if not delivered_ids.issubset(readers):
        yield "a correct process delivered outside the certified reader set"
    if (delivered or require_delivery) and any(
        node["node_id"] in readers and not node["delivered"] for node in correct
    ):
        yield "some correct readers did not deliver"
    encodings = {node["valid_encoding"] for node in delivered}
    hashes = {node["delivered_hash"] for node in delivered if node["delivered_hash"] is not None}
    if len(encodings) > 1 or len(hashes) > 1:
        yield "correct readers reported conflicting deliveries"
    if expected_digest is not None and (
        not delivered or any(node["delivered_hash"] != expected_digest for node in delivered)
    ):
        yield "a correct reader failed to report the expected payload hash"
    for node in delivered:
        if node["foreign_shares_after_cleanup"] or node["pending_after_cleanup"]:
            yield f"reader {node['node_id']} retained temporary share state"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--payload", type=Path, help="expected payload for hash-enabled reports")
    parser.add_argument("--require-delivery", action="store_true")
    args = parser.parse_args()
    digest = hashlib.sha256(args.payload.read_bytes()).hexdigest() if args.payload else None
    failed = False
    for path in args.reports:
        with path.open() as file:
            errors = list(violations(json.load(file), digest, args.require_delivery))
        failed |= bool(errors)
        for error in errors:
            print(f"FAIL {path}: {error}")
        if not errors:
            print(f"OK {path}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
