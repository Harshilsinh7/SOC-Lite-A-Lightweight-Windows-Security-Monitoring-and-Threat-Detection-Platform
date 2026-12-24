"""Interactive CLI demonstration of SOC-Lite 5-minute sliding-window brute-force detection."""

import argparse
import os
import sys
import time

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import database
from engine.detection_engine import engine


def main():
    parser = argparse.ArgumentParser(description="Simulate 6 rapid failed logins for brute-force escalation demo")
    parser.add_argument("--auto", action="store_true", help="Run without waiting for Enter key")
    parser.add_argument("--user", default="admin", help="Target username (default: admin)")
    parser.add_argument("--ip", default="192.168.1.100", help="Source IP (default: 192.168.1.100)")
    args = parser.parse_args()

    database.init_db()

    print("=== SOC-Lite Brute-Force Detection Demo ===")
    print(f"Target User: {args.user} | Source IP: {args.ip}")
    print("Simulating 6 rapid failed login attempts (threshold = 5 in 300s)...\n")

    if not args.auto and sys.stdin.isatty():
        try:
            input("Press Enter to begin simulated brute-force sequence...")
        except EOFError:
            pass

    for attempt in range(1, 7):
        raw_payload = (
            f"SimulatedEvent=4625 TargetUserName={args.user} "
            f"IpAddress={args.ip} Attempt={attempt}"
        )
        engine.handle_failed_login(
            username=args.user,
            ip_address=args.ip,
            raw_data=raw_payload,
            source="Simulated Demo (4625)",
        )
        expected_tier = "HIGH (BRUTE_FORCE_ATTEMPT, T1110.001)" if attempt >= 5 else "LOW (FAILED_LOGON, T1078)"
        print(f"  -> Attempt {attempt}/6 recorded | Expected classification: {expected_tier}")
        time.sleep(0.25)

    print("\nDemo complete. Refresh the SOC-Lite dashboard to inspect the alerts.")


if __name__ == "__main__":
    main()
