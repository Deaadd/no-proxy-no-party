"""Repeated real loopback requests through one owned fixture manager and pinned Xray.

No production manager, system policy, real credentials, proxy profile, or internet.
The debug CLI --self-test-gateway-hold starts a synthetic gateway on an ephemeral
loopback port, exactly as fixture_gateway.crash_test does. This measures the
isolated data plane, not live firewall-verification timing or Windows leakproofness.
"""
import argparse
from pathlib import Path
import subprocess
import time
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixture_gateway as f


def exercise(exe, protocol, count=20):
    handler = f.HttpUpstream if protocol == "http" else f.SocksUpstream
    with f.serve(f.Destination) as dest, f.serve(
            handler, mode="ok", destination=dest.port) as upstream:
        lp = f.free_port()
        assert lp not in (dest.port, upstream.port, 18819), "fixture port conflict"
        args = [str(exe), "--self-test-gateway-hold", protocol,
                str(upstream.port), str(lp), str(dest.port)]
        with subprocess.Popen(args, cwd=str(exe.parent),
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL,
                              creationflags=f.NO_WINDOW) as own:
            try:
                assert dest.ready_marker.wait(timeout=15), "fixture gateway failed to start"
                assert own.poll() is None
                assert f.listener_addresses(lp) == [f.HOST]
                start_events = len(dest.events)
                started = time.monotonic()
                upstream_before = len(upstream.events)
                for i in range(count):
                    assert own.poll() is None, "fixture manager exited before request"
                    assert f.MARKER in f.get_through(lp, dest.port), f"request {i+1} failed"
                elapsed = time.monotonic()-started
                assert own.poll() is None, "fixture manager exited after requests"
                assert len(dest.events)-start_events == count, "request loss/duplication"
                key = ("http", True, True) if protocol == "http" else ("socks-auth", True)
                assert upstream.events[upstream_before:].count(key) == count, "upstream bypass/auth"
                assert not upstream.errors and not dest.errors
                old_received = len(dest.events)
                own.kill()
                own.wait(timeout=5)
                f.wait_closed(lp)
                try:
                    denied = f.get_through(lp, dest.port)
                except OSError:
                    denied = b""
                assert f.MARKER not in denied and len(dest.events) == old_received
                print(f"PASS {protocol}: {count} requests, one owned gateway, "
                      f"{elapsed*1000:.0f} ms total synthetic loopback, no direct fallback",
                      flush=True)
            finally:
                if own.poll() is None:
                    own.kill()
                    own.wait(timeout=5)
                f.wait_closed(lp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True)
    opt = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    expected = (root / ".toolchain/core-target/debug/proxy-manager-core.exe").resolve(strict=True)
    exe = Path(opt.exe).resolve(strict=True)
    assert exe == expected, "Refuse any executable other than locally built fixture core"
    for protocol in ("http", "socks5"):
        exercise(exe, protocol)
    print("PASS 40 repeated loopback requests and 2 closed-gateway denial checks; no live policy.",
          flush=True)


if __name__ == "__main__":
    main()
