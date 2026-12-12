#!/usr/bin/env python3
"""Send one deliberately non-WireGuard UDP packet for the N1 control."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import socket
from datetime import datetime, timezone


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", default="192.168.56.1")
    parser.add_argument("--port", type=int, default=51820)
    args = parser.parse_args()
    ipaddress.IPv4Address(args.destination)
    if not 1 <= args.port <= 65535:
        parser.error("port must be 1..65535")
    payload = b"not-a-wireguard-packet"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        count = client.sendto(payload, (args.destination, args.port))
    print(
        json.dumps(
            {
                "time_utc": datetime.now(timezone.utc).isoformat(),
                "destination_ip": args.destination,
                "destination_port": args.port,
                "payload_bytes": count,
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
                "protocol": "UDP",
                "expected_wireguard": False,
            }
        )
    )


if __name__ == "__main__":
    main()
