#!/usr/bin/env python3
"""Simple defensive authentication-log triage demo.

Expected line format:
2026-11-28T09:15:00Z source_ip=203.0.113.10 event=FAILED_LOGIN user=demo
"""

import argparse
import re
from collections import Counter
from pathlib import Path

IP_RE = re.compile(r"\bsource_ip=(\d{1,3}(?:\.\d{1,3}){3})\b")
EVENT_RE = re.compile(r"\bevent=([A-Z_]+)\b")
TIME_RE = re.compile(r"^(\S+)")
USER_RE = re.compile(r"\buser=([A-Za-z0-9_.-]+)\b")


def parse_line(line):
    """Return parsed fields, or None if the line is not in the expected format."""
    ip_match = IP_RE.search(line)
    event_match = EVENT_RE.search(line)
    time_match = TIME_RE.search(line)
    user_match = USER_RE.search(line)

    if not (ip_match and event_match and time_match):
        return None

    return {
        "timestamp": time_match.group(1),
        "source_ip": ip_match.group(1),
        "event": event_match.group(1),
        "user": user_match.group(1) if user_match else "unknown",
    }


def analyze(path, threshold):
    failed_by_ip = Counter()
    parsed = 0
    malformed = 0
    other_events = Counter()

    with path.open("r", encoding="utf-8", errors="replace") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue

            event = parse_line(line)
            if event is None:
                malformed += 1
                print(f"[NOTICE] Could not parse line {line_number}")
                continue

            parsed += 1
            if event["event"] == "FAILED_LOGIN":
                failed_by_ip[event["source_ip"]] += 1
            else:
                other_events[event["event"]] += 1

    print("\n=== Authentication Log Triage Summary ===")
    print(f"Parsed events: {parsed}")
    print(f"Unrecognized lines: {malformed}")
    print(f"Other event types: {dict(other_events) if other_events else 'None'}")

    alerts = [
        (ip, count)
        for ip, count in failed_by_ip.most_common()
        if count >= threshold
    ]

    print(f"\nFailed-login threshold: {threshold}")
    if alerts:
        print("IPs to investigate (not proof of malicious activity):")
        for ip, count in alerts:
            print(f"  {ip}: {count} failed login event(s)")
    else:
        print("No source IP met the threshold in this sample.")

    print("\nAnalyst reminder: correlate with trusted identity logs, MFA events,")
    print("successful sign-ins, user reports, and approved change records.")


def main():
    parser = argparse.ArgumentParser(
        description="Review a local authentication log for repeated failed sign-ins."
    )
    parser.add_argument("logfile", type=Path, help="Path to the local sample log")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed-login count that should be flagged for review (default: 5)",
    )
    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if not args.logfile.is_file():
        parser.error(f"File not found: {args.logfile}")

    analyze(args.logfile, args.threshold)


if __name__ == "__main__":
    main()
