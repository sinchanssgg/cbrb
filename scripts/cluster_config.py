#!/usr/bin/env python3
"""Write one private node configuration per address in process-ID order."""

import argparse
import json
import os
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tls", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--controller", required=True)
    parser.add_argument("--t", required=True, type=int)
    parser.add_argument("--c", required=True, type=int)
    parser.add_argument("--payload", required=True, type=Path)
    parser.add_argument("--sender", default=0, type=int)
    parser.add_argument("--sequence", default=1, type=int)
    parser.add_argument("--variant", default="cbrb-h", choices=["cbrb", "cbrb-h"])
    parser.add_argument("--clock", default="monotonic", choices=["monotonic", "utc"])
    parser.add_argument("--timeout-ms", default=180_000, type=int)
    parser.add_argument("--report-payload-hash", action="store_true")
    parser.add_argument("peers", nargs="+", help="HOST:PORT for each process, in ID order")
    args = parser.parse_args()

    n = len(args.peers)
    if args.t < 0 or args.c < 0 or n < max(3 * args.t + 1, 2 * args.t + args.c + 2):
        parser.error("invalid (n, t, c) population")
    if not 0 <= args.sender < n or not 0 <= args.sequence < 2**64 or args.timeout_ms <= 0:
        parser.error("invalid sender, sequence number or timeout")
    if len(set(args.peers)) != n:
        parser.error("peer addresses must be unique")
    payload = args.payload.read_bytes()
    ca = list((args.tls / "ca-cert.pem").read_bytes())
    controller_key = list((args.tls / "controller.pub").read_bytes())
    peers = [{"id": i, "addr": address} for i, address in enumerate(args.peers)]
    args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.umask(0o077)
    for i in range(n):
        cert = list((args.tls / "nodes" / f"{i}-cert.pem").read_bytes())
        key = list((args.tls / "nodes" / f"{i}-key.pem").read_bytes())
        receipt_key = list((args.tls / "nodes" / f"{i}-receipt.key").read_bytes())
        config = dict(
            node_id=i, n=n, t=args.t, c=args.c, message_len=len(payload),
            sender_id=args.sender, mid=[args.sender, args.sequence],
            payload=list(payload) if i == args.sender else [],
            peers=peers, controller_addr=args.controller, tls_cert_pem=cert,
            tls_key_pem=key, ca_cert_pem=ca, controller_pubkey=controller_key,
            variant=args.variant, timeout_ms=args.timeout_ms, controller_receipt_key=receipt_key,
            report_payload_hash=args.report_payload_hash, experiment_clock=args.clock,
        )
        with (args.out / f"{i}.json").open("x") as output:
            json.dump(config, output)


if __name__ == "__main__":
    main()
