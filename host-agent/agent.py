
import argparse
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import requests


def post_event(api, event):
    """Send an event to the backend, retrying temporary failures."""
    url = api.rstrip("/") + "/ingest"

    for attempt in range(3):
        try:
            response = requests.post(url, json=event, timeout=5)
            response.raise_for_status()
            return True
        except requests.RequestException as exc:
            print(
                f"Backend unavailable (attempt {attempt + 1}/3): {exc}",
                file=sys.stderr
            )
            time.sleep(1 * (attempt + 1))

    return False


def normalize_allocation_event(raw):
    """Convert allocator JSON into the existing Event API format."""
    standard_fields = {
        "source",
        "event",
        "pid",
        "name",
        "timestamp_ms",
        "working_set_bytes",
        "private_bytes",
        "cpu_percent",
        "extra"
    }

    event = {
        "source": raw.get("source", "allocator"),
        "event": raw.get("event", "UNKNOWN"),
        "pid": raw.get("pid"),
        "name": raw.get("name"),
        "timestamp_ms": raw.get("timestamp_ms"),
        "working_set_bytes": raw.get("working_set_bytes"),
        "private_bytes": raw.get("private_bytes"),
        "cpu_percent": raw.get("cpu_percent"),
        "extra": raw.get("extra", {})
    }

    # Preserve allocation-specific fields inside extra.
    for key, value in raw.items():
        if key not in standard_fields:
            event["extra"][key] = value

    return event


def allocation_reader(log_path, api, stop_event, from_start=False):
    """Continuously read new JSONL allocation events."""
    path = Path(log_path)
    position = 0 if from_start else None

    print(f"Watching allocation log: {path}")

    while not stop_event.is_set():
        try:
            if not path.exists():
                time.sleep(1)
                continue

            with path.open("r", encoding="utf-8", errors="replace") as file:
                if position is None:
                    # Ignore old events by default; process new events only.
                    file.seek(0, 2)
                else:
                    file.seek(position)

                while not stop_event.is_set():
                    line = file.readline()

                    if not line:
                        position = file.tell()
                        time.sleep(0.5)

                        # Detect log truncation or replacement.
                        try:
                            if path.stat().st_size < position:
                                position = 0
                                break
                        except OSError:
                            break

                        continue

                    position = file.tell()

                    try:
                        raw = json.loads(line)
                    except json.JSONDecodeError:
                        print("Skipping invalid allocation JSON line.", file=sys.stderr)
                        continue

                    event = normalize_allocation_event(raw)

                    if post_event(api, event):
                        print(
                            f"Allocation event sent: {event['event']} "
                            f"(PID {event.get('pid')})"
                        )

        except OSError as exc:
            print(f"Allocation log read error: {exc}", file=sys.stderr)
            time.sleep(1)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--collector", required=True)
    parser.add_argument("--api", default="http://localhost:8000")
    parser.add_argument("--launch")
    parser.add_argument("--launch-args", nargs="*", default=[])

    parser.add_argument(
        "--allocation-log",
        default="allocation-events.jsonl"
    )
    parser.add_argument(
        "--allocation-from-start",
        action="store_true",
        help="Read existing allocation log entries as well"
    )

    args = parser.parse_args()

    launched = (
        subprocess.Popen([args.launch, *args.launch_args])
        if args.launch else None
    )

    stop_event = threading.Event()

    allocation_thread = threading.Thread(
        target=allocation_reader,
        args=(
            args.allocation_log,
            args.api,
            stop_event,
            args.allocation_from_start
        ),
        daemon=True
    )
    allocation_thread.start()

    proc = subprocess.Popen(
        [args.collector, "--interval-ms", "2000"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1
    )

    print(f"Collector PID {proc.pid}; posting to {args.api}")

    try:
        for line in proc.stdout:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if not post_event(args.api, event):
                print("Process event could not be delivered.", file=sys.stderr)

    except KeyboardInterrupt:
        print("Stopping host agent...")

    finally:
        stop_event.set()

        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

        allocation_thread.join(timeout=3)

        if launched and launched.poll() is None:
            print("Launched application left running.")

        print("Host agent stopped.")


if __name__ == "__main__":
    main()
