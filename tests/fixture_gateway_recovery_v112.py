"""Private, synthetic recovery acceptance: pinned Xray via the manager's isolated CLI.
Confirms the data plane path, *not* VPN interoperability or the GUI recovery state.
Uses only a disposable 127.0.0.1 gateway/upstream/destination and synthetic creds.
"""
from pathlib import Path
import os
import subprocess
import threading
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fixture_gateway as f


def listener(port):
    """Key the evidence to our one ephemeral local port, including its owner PID."""
    r = subprocess.run([str(Path(os.environ["SystemRoot"])/"System32"/"netstat.exe"),
                        "-ano", "-p", "tcp"], capture_output=True, text=True,
                       errors="replace", timeout=10, creationflags=f.NO_WINDOW, check=True)
    found = [(p[1], int(p[-1])) for line in r.stdout.splitlines()
             if len(p := line.split()) >= 5 and p[0].upper() == "TCP"
             and p[1].endswith(":" + str(port)) and p[2].rsplit(":", 1)[-1] == "0"]
    assert len(found) == 1 and found[0][0] == f"{f.HOST}:{port}" and found[0][1] > 0
    return found[0]


def scenario(exe, protocol, base):
    offline = threading.Event()
    observed = threading.Event()

    class Toggle(base):
        def handle(self):
            if offline.is_set():
                observed.set()
                return
            return super().handle()

    with f.serve(f.Destination) as dest, f.serve(Toggle, mode="ok", destination=dest.port) as proxy:
        port = f.free_port()
        assert port not in (dest.port, proxy.port, 18819)
        with subprocess.Popen([str(exe), "--self-test-gateway-hold", protocol,
                               str(proxy.port), str(port), str(dest.port)], cwd=exe.parent,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              creationflags=f.NO_WINDOW) as own:
            try:
                assert dest.ready_marker.wait(12) and own.poll() is None
                before = listener(port)
                f.check_success_events(protocol, proxy, dest)
                n = len(dest.events)
                offline.set()
                assert f.MARKER not in f.get_through(port, dest.port, timeout=4)
                assert observed.wait(1), "failure was not observed on fixture upstream"
                assert len(dest.events) == n, "target got a request despite unavailable upstream"
                assert before == listener(port) and own.poll() is None
                offline.clear()
                n_proxy = len(proxy.events)
                assert f.MARKER in f.get_through(port, dest.port, timeout=5)
                new = proxy.events[n_proxy:]
                assert (("http", True, True) if protocol == "http" else ("socks-auth", True)) in new
                assert len(dest.events) == n+1 and not dest.errors and not proxy.errors
                assert before == listener(port) and own.poll() is None
            finally:
                if own.poll() is None:
                    own.kill()
                own.wait(timeout=6)
                f.wait_closed(port)
        print(f"PASS {protocol}: offline denied without direct delivery, restored authenticated traffic; same owned child PID + loopback listener; own CLI exit closed listener.")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    core = (root/".toolchain/core-target/debug/proxy-manager-core.exe").resolve(strict=True)
    assert core.parent == root/".toolchain/core-target/debug"
    scenario(core, "http", f.HttpUpstream)
    scenario(core, "socks5", f.SocksUpstream)
