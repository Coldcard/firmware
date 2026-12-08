#!/usr/bin/env python3
"""
Host runner & REPL helper for Coldcard STM32 PQ signature benchmarks.

Two ways to use:

1) Directly in Coldcard MicroPython REPL (USB VCP or UART1 @ 115200):
   Connect with screen / minicom / picocom / tio, press Ctrl-C to get `>>> `, then run:

       import pq_bench
       pq_bench.selftest()              # Verify HW SHA-256 == SW SHA-256 + raw speedup
       pq_bench.compare(iters=1)        # Side-by-side HW vs SW SHA-256 speedup table
       pq_bench.run(iters=3, hw=True)   # Full HW-accelerated benchmark (all 5 schemes)
       pq_bench.run(iters=1, hw=True, include_swn140=True)  # Include SHRINCS-L swn=140

2) Automated over USB serial from your host machine (requires pyserial):
       python3 testing/pq_bench_repl.py --port /dev/ttyACM0 --mode selftest
       python3 testing/pq_bench_repl.py --port /dev/ttyACM0 --mode compare --iters 1
       python3 testing/pq_bench_repl.py --port /dev/ttyACM0 --mode full --iters 3
       python3 testing/pq_bench_repl.py --port /dev/ttyACM0 --mode full --iters 1 --swn140
"""

import argparse
import glob
import sys
import time


def auto_detect_port():
    for pattern in ("/dev/ttyACM*", "/dev/ttyUSB*", "/dev/cu.usbmodem*", "/dev/cu.usbserial*"):
        matches = sorted(glob.glob(pattern))
        if matches:
            return matches[0]
    return None


def build_repl_cmd(args):
    if args.mode == "selftest":
        return "import pq_bench; pq_bench.selftest(full=True)"
    if args.mode == "hash":
        return "import pq_bench; pq_bench.raw_hash_bench(iters=20000, msg_len=112)"
    if args.mode == "compare":
        return (
            "import pq_bench; pq_bench.selftest(); "
            "pq_bench.compare(iters=%d)" % args.iters
        )
    # mode == "full"
    return (
        "import pq_bench; pq_bench.selftest(); "
        "pq_bench.run(iters=%d, hw=%s, include_swn140=%s)"
        % (args.iters, "False" if args.sw else "True", "True" if args.swn140 else "False")
    )


def main():
    p = argparse.ArgumentParser(description="Run PQ signature benchmarks on Coldcard via REPL")
    p.add_argument("--port", default=None, help="Serial device (e.g. /dev/ttyACM0 or /dev/cu.usbmodem...)")
    p.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200)")
    p.add_argument(
        "--mode",
        choices=("selftest", "hash", "compare", "full"),
        default="compare",
        help="Benchmark mode (default: compare)",
    )
    p.add_argument("--iters", type=int, default=1, help="Iterations per scheme (default: 1)")
    p.add_argument("--sw", action="store_true", help="Force SW SHA-256 in --mode full")
    p.add_argument("--swn140", action="store_true", help="Include slow SHRINCS-L swn=140 overgrinding")
    p.add_argument("--timeout", type=float, default=600.0, help="Idle timeout in seconds (default: 600)")
    p.add_argument("--print-only", action="store_true", help="Print the REPL command without opening serial")
    args = p.parse_args()

    cmd = build_repl_cmd(args)
    if args.print_only:
        print(cmd)
        return 0

    try:
        import serial
    except ImportError:
        print("pyserial not installed. Run directly in REPL:\n\n  %s\n" % cmd, file=sys.stderr)
        return 1

    port = args.port or auto_detect_port()
    if not port:
        print("No serial port found. Specify --port, or run in REPL:\n\n  %s\n" % cmd, file=sys.stderr)
        return 1

    print("Opening %s @ %d..." % (port, args.baud))
    ser = serial.Serial(port, args.baud, timeout=0.2)
    try:
        # Interrupt running firmware UI into MicroPython REPL (requires DEBUG_BUILD=1)
        for _ in range(3):
            ser.write(b"\r\x03")
            time.sleep(0.15)
        time.sleep(0.3)
        banner = ser.read(4096)
        if banner:
            sys.stdout.write(banner.decode("utf-8", errors="replace"))
            sys.stdout.flush()

        sentinel = "__PQ_BENCH_DONE__"
        # Split the literal in the command so REPL echo never contains `sentinel` verbatim.
        line = '%s; print("__PQ_BENCH_" + "DONE__")\r\n' % cmd
        print("\n>>> Sending: %s\n" % cmd)
        ser.write(line.encode("utf-8"))
        ser.flush()

        pending = ""
        saw_done = False
        saw_error = False
        saw_output_line = False
        last_rx = time.monotonic()
        while True:
            chunk = ser.read(256)
            if chunk:
                last_rx = time.monotonic()
                text = chunk.decode("utf-8", errors="replace")
                sys.stdout.write(text)
                sys.stdout.flush()
                pending += text
                while "\n" in pending:
                    out_line, pending = pending.split("\n", 1)
                    stripped = out_line.strip("\r ")
                    if stripped == sentinel:
                        saw_done = True
                        break
                    if stripped.startswith("Traceback (most recent call last):"):
                        saw_error = True
                    if stripped and not stripped.startswith(">>>"):
                        saw_output_line = True
                if saw_done:
                    break
                if saw_error and pending.endswith(">>> "):
                    break
                if saw_output_line and pending.endswith(">>> ") and not saw_done:
                    # REPL returned to prompt without printing completion sentinel
                    saw_error = True
                    break
            elif time.monotonic() - last_rx > args.timeout:
                print("\nTimed out waiting for REPL completion.", file=sys.stderr)
                return 1
    except KeyboardInterrupt:
        ser.write(b"\x03")
        print("\nInterrupted.")
        return 130
    finally:
        ser.close()
    if saw_error or not saw_done:
        print("\nBenchmark failed (REPL did not complete cleanly).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
