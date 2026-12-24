"""Independent loopback-only gateway QA; no real proxy credentials, app/profile,
firewall changes, internet, or persistent settings. Run after building the project.

    python tests/fixture_gateway.py --exe dist/ProxyManager.exe
"""
import argparse
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

HOST = "127.0.0.1"
USER = b"fixture-user"
PASSWORD = b"fixture-pass"
AUTH = b"Basic " + base64.b64encode(USER + b":" + PASSWORD)
MARKER = b"PROXY_MANAGER_FIXTURE_OK"
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def read_exact(sock, n):
    result = bytearray()
    while len(result) < n:
        part = sock.recv(n - len(result))
        if not part:
            raise OSError("unexpected EOF")
        result.extend(part)
    return bytes(result)


def read_header(sock, limit=65536):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if len(data) >= limit:
            raise ValueError("fixture request header too long")
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("unexpected EOF")
        data.extend(chunk)
    header, rest = bytes(data).split(b"\r\n\r\n", 1)
    return header, rest


def relay(left, right):
    alive = {left: right, right: left}
    while alive:
        readable, _, _ = select.select(list(alive), [], [], 5)
        if not readable:
            return
        for source in readable:
            dest = alive[source]
            data = source.recv(65536)
            if data:
                dest.sendall(data)
            else:
                del alive[source]
                try:
                    dest.shutdown(socket.SHUT_WR)
                except OSError:
                    pass


class FixtureServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = False

    def __init__(self, handler, **kwargs):
        self.events = []
        self.ready_marker = threading.Event()
        self.hold_ready = threading.Event()
        self.hold_closed = threading.Event()
        self.errors = []
        self.__dict__.update(kwargs)
        super().__init__((HOST, 0), handler)

    @property
    def port(self):
        return self.server_address[1]

    def handle_error(self, request, client_address):
        self.errors.append("fixture handler exception")


@contextlib.contextmanager
def serve(handler, **kwargs):
    server = FixtureServer(handler, **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


class Destination(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            hdr, extra = read_header(self.request)
            lines = hdr.split(b"\r\n")
            names = [line.partition(b":")[0].lower() for line in lines[1:]]
            self.server.events.append(("destination", lines[0], b"proxy-authorization" in names))
            if b"proxy-authorization" in names or USER in hdr or PASSWORD in hdr:
                self.server.errors.append("proxy credentials leaked to destination")
            if extra:
                self.server.errors.append("unexpected request-body bytes")
            if lines[0] == b"GET /hold HTTP/1.1":
                self.request.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + MARKER)
                self.server.hold_ready.set()
                try:
                    while self.request.recv(1024):
                        pass
                finally:
                    self.server.hold_closed.set()
                return
            body = MARKER
            self.request.sendall(
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                + str(len(body)).encode("ascii") + b"\r\n\r\n" + body)
            self.server.ready_marker.set()
        except (OSError, ValueError):
            # A deliberately aborted client can close before any full request.
            return


class HttpUpstream(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            hdr, extra = read_header(self.request)
            fields = hdr.split(b"\r\n")
            parts = fields[0].split(b" ")
            target = f"{HOST}:{self.server.destination}".encode("ascii")
            auth = [line.partition(b":")[2].strip() for line in fields[1:]
                    if line.partition(b":")[0].lower() == b"proxy-authorization"]
            valid = len(parts) == 3 and parts[0] == b"CONNECT" and parts[1] in (target, f"localhost:{self.server.destination}".encode("ascii"))
            expected_auth = b"Basic " + base64.b64encode(USER + b":") if self.server.mode == "empty-password" else AUTH
            self.server.events.append(("http", valid, auth == [expected_auth]))
            if valid:
                self.server.events.append(("http-target", parts[1]))
            if not valid:
                self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            if auth != [expected_auth] or self.server.mode == "reject":
                self.request.sendall(
                    b'HTTP/1.1 407 Proxy Authentication Required\r\n'
                    b'Proxy-Authenticate: Basic realm="fixture"\r\nContent-Length: 0\r\n\r\n'
                )
                return
            if self.server.mode == "malformed":
                self.request.sendall(b"not-a-valid-http-response\r\n\r\n")
                return
            with socket.create_connection((HOST, self.server.destination), timeout=3) as dest:
                self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if extra:
                    dest.sendall(extra)
                relay(self.request, dest)
        except (OSError, ValueError):
            return


class SocksUpstream(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        try:
            version, n = read_exact(self.request, 2)
            methods = read_exact(self.request, n)
            self.server.events.append(("socks-method", version == 5, 2 in methods))
            if self.server.mode == "malformed":
                self.request.sendall(b"\x04\x02")
                return
            if version != 5 or 2 not in methods:
                self.request.sendall(b"\x05\xff")
                return
            self.request.sendall(b"\x05\x02")
            av, n = read_exact(self.request, 2)
            user = read_exact(self.request, n)
            plen = read_exact(self.request, 1)[0]
            password = read_exact(self.request, plen)
            expected_password = b"" if self.server.mode == "empty-password" else PASSWORD
            good = av == 1 and user == USER and password == expected_password
            self.server.events.append(("socks-auth", good))
            self.server.events.append(("socks-auth-lengths", len(user), plen))
            if not good or self.server.mode == "reject":
                self.request.sendall(b"\x01\x01")
                return
            self.request.sendall(b"\x01\x00")
            ver, command, reserved, atyp = read_exact(self.request, 4)
            if atyp == 1:
                host = socket.inet_ntoa(read_exact(self.request, 4))
            elif atyp == 3:
                size = read_exact(self.request, 1)[0]
                host = read_exact(self.request, size).decode("ascii")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, read_exact(self.request, 16))
            else:
                return
            port = struct.unpack("!H", read_exact(self.request, 2))[0]
            valid = (ver, command, reserved, port) == (5, 1, 0, self.server.destination) and host in (HOST, "localhost")
            self.server.events.append(("socks-connect", valid))
            if valid:
                self.server.events.append(("socks-target", host, atyp))
            if not valid:
                # Never resolve or connect arbitrary destinations even if the DUT
                # requests them. Fixture may only connect to its own loopback.
                self.request.sendall(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            with socket.create_connection((HOST, self.server.destination), timeout=3) as dest:
                self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" +
                                     struct.pack("!H", self.server.destination))
                relay(self.request, dest)
        except (OSError, ValueError, UnicodeError):
            return


@contextlib.contextmanager
def reserved_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((HOST, 0))
        sock.listen(4)
        yield sock


def free_port():
    with reserved_port() as sock:
        return sock.getsockname()[1]


def open_port(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(.3)
        return sock.connect_ex((HOST, port)) == 0


def wait_closed(port, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not open_port(port):
            return
        time.sleep(.15)
    raise AssertionError("gateway listener remains after process exit")


def run_owned(args, timeout=30):
    # kill only the process created by this exact Popen instance on timeout,
    # never enumerate/kill other processes. Its own Job Object must close Xray.
    with subprocess.Popen(args, cwd=str(Path(args[0]).resolve().parent),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          creationflags=NO_WINDOW) as child:
        try:
            child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate(timeout=5)
            raise AssertionError("self-test process exceeded its safe timeout")
        return child.returncode


def check_success_events(protocol, upstream, dest):
    if protocol == "http":
        assert ("http", True, True) in upstream.events, upstream.events
    else:
        assert ("socks-method", True, True) in upstream.events, upstream.events
        assert ("socks-auth", True) in upstream.events, upstream.events
        assert ("socks-connect", True) in upstream.events, upstream.events
    assert ("destination", b"GET /fixture HTTP/1.1", False) in dest.events, dest.events
    assert not dest.errors and not upstream.errors, (dest.errors, upstream.errors)


def listener_addresses(port):
    # Inspect only the fixture port from netstat; do not dump unrelated sockets.
    result = subprocess.run([os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                         "System32", "netstat.exe"), "-ano", "-p", "tcp"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            creationflags=NO_WINDOW, text=True, errors="replace", timeout=10)
    if result.returncode:
        raise AssertionError("netstat query failed")
    rows = []
    for line in result.stdout.splitlines():
        p = line.split()
        if len(p) >= 5 and p[0].upper() == "TCP" and p[1].endswith(":" + str(port)):
            # Localized Windows LISTENING state can differ; foreign endpoint port
            # zero is the listener, established connections have a nonzero port.
            if p[2].rsplit(":", 1)[-1] == "0":
                rows.append(p[1].rsplit(":", 1)[0])
    return rows


def exercise(exe, protocol, mode):
    handler = HttpUpstream if protocol == "http" else SocksUpstream
    with serve(Destination) as dest, serve(handler, mode=mode, destination=dest.port) as upstream:
        lp = free_port()
        args = [exe, "--self-test-gateway", protocol, str(upstream.port), str(lp), str(dest.port)]
        code = run_owned(args)
        wait_closed(lp)
        if mode == "ok":
            assert code == 0, f"self-test exit {code}"
            check_success_events(protocol, upstream, dest)
        else:
            assert code != 0, "accepted a rejected or invalid upstream handshake"
            assert not dest.events, "leaked/fell back directly to destination"
            assert upstream.events, "test didn't reach synthetic upstream"


def occupied_port(exe):
    with serve(Destination) as dest, serve(HttpUpstream, mode="ok",
            destination=dest.port) as upstream, reserved_port() as foreign:
        lp = foreign.getsockname()[1]
        args = [exe, "--self-test-gateway", "http", str(upstream.port), str(lp), str(dest.port)]
        code = run_owned(args)
        assert code != 0, "accepted unrelated listener"
        assert foreign.fileno() >= 0 and open_port(lp), "foreign listener was disrupted"
        assert not dest.events and not upstream.events, "attempted network despite port conflict"


def crash_test(exe, protocol):
    handler = HttpUpstream if protocol == "http" else SocksUpstream
    with serve(Destination) as dest, serve(handler, mode="ok", destination=dest.port) as upstream:
        lp = free_port()
        args = [exe, "--self-test-gateway-hold", protocol,
                str(upstream.port), str(lp), str(dest.port)]
        with subprocess.Popen(args, cwd=str(Path(exe).resolve().parent),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              creationflags=NO_WINDOW) as owned:
            try:
                assert dest.ready_marker.wait(timeout=15), "gateway hold self-test never reached destination"
                assert owned.poll() is None, "hold self-test exited early"
                check_success_events(protocol, upstream, dest)
                assert listener_addresses(lp) == [HOST], "gateway listener isn't exclusively IPv4 loopback"
                with socket.create_connection((HOST, lp), timeout=3) as held:
                    held.settimeout(8)
                    authority = f"{HOST}:{dest.port}"
                    held.sendall((f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").encode())
                    hdr, rest = read_header(held)
                    assert hdr.split(b" ", 2)[1] == b"200", "second CONNECT not established"
                    assert not rest
                    held.sendall((f"GET /hold HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").encode())
                    hdr, rest = read_header(held)
                    while len(rest) < len(MARKER):
                        piece = held.recv(1024)
                        assert piece
                        rest += piece
                    assert MARKER in rest and dest.hold_ready.wait(3)
                    # Terminate only our synthetic process (never the active
                    # Manager, GUI, browser, or user application).
                    owned.kill()
                    owned.wait(timeout=5)
                    try:
                        tail = held.recv(4096)
                    except (ConnectionResetError, ConnectionAbortedError):
                        tail = b""
                    assert tail == b"", "active tunnel survived manager crash"
                    assert dest.hold_closed.wait(4), "upstream tunnel survived manager crash"
                wait_closed(lp)
            finally:
                if owned.poll() is None:
                    owned.kill()
                    owned.wait(timeout=5)
                wait_closed(lp)


def tampered_runtime(exe, missing=False):
    """Manager must refuse an untrusted (or missing release) runtime, no fixture traffic."""
    temp_base = Path(tempfile.gettempdir()).resolve(strict=True)
    root = Path(tempfile.mkdtemp(prefix="proxy-manager-hash-fixture-",dir=temp_base)).resolve(strict=True)
    assert root.parent == temp_base and root.name.startswith("proxy-manager-hash-fixture-")
    own_manager = root / Path(exe).name
    runtime = root / "runtime"
    bad_engine = runtime / "xray.exe"
    copied_dlls = []
    try:
        runtime.mkdir()
        shutil.copyfile(exe, own_manager)
        # Negative control first, then a positive control of the same isolated
        # manager/path. This avoids overwriting a just-executed Windows image
        # that may remain mapped. No security settings are changed.
        # Missing GUI loader or incompatible manager cannot count as success.
        for name in ("WebView2Loader.dll", "libgcc_s_seh-1.dll", "libwinpthread-1.dll", "libstdc++-6.dll"):
            src = Path(exe).parent / name
            if src.is_file():
                out = root / name
                shutil.copyfile(src, out)
                copied_dlls.append(out)
        source_engine = Path(exe).parent / "runtime" / "xray.exe"
        if not source_engine.is_file():
            source_engine = Path(__file__).resolve().parents[1] / "vendor" / "xray" / "xray.exe"
        assert hashlib.sha256(source_engine.read_bytes()).hexdigest().upper() == PINNED_ENGINE_SHA256
        if not missing:
            bad_engine.write_bytes(b"synthetic invalid binary, must not execute")
        with serve(Destination) as dest, serve(HttpUpstream,mode="ok",
                destination=dest.port) as upstream:
            lp=free_port()
            code=run_owned([str(own_manager),"--self-test-gateway","http",
                            str(upstream.port),str(lp),str(dest.port)])
            assert code!=0, "accepted missing release or unpinned runtime executable"
            assert not upstream.events and not dest.events, "network attempt after integrity failure"
            wait_closed(lp)
        # Now put the original, hash-pinned bytes into the same empty path
        # and prove this exact manager/DLL combination can actually connect.
        if bad_engine.exists():
            bad_engine.unlink()
        shutil.copyfile(source_engine, bad_engine)
        assert hashlib.sha256(bad_engine.read_bytes()).hexdigest().upper() == PINNED_ENGINE_SHA256
        exercise(str(own_manager), "http", "ok")
    finally:
        # Exact paths only, no recursive delete and no project file mutation.
        for own_file in (bad_engine,own_manager,*copied_dlls):
            if own_file.exists():
                own_file.unlink()
        if runtime.exists():
            runtime.rmdir()
        root.rmdir()


def invalid_cli(exe):
    for proto, ports in (("bad-scheme", ["1","2","3"]),("http", ["0","2","3"]),
                         ("socks5", ["65536","2","3"]),("http", ["x","2","3"])):
        code = run_owned([exe, "--self-test-gateway", proto, *ports])
        assert code != 0, "invalid gateway test arguments accepted"


# Direct engine mode is explicitly not a substitute for manager process,
# Windows rules, packaging, key storage, or shortcut tests. All connection
# targets are owned fixture listeners on 127.0.0.1.
PINNED_ENGINE_SHA256 = "AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB"


def engine_config(protocol, upstream_port, local_port, wrong_password=False, blank_password=False):
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": HOST, "port": local_port, "protocol": "http",
            "settings": {"allowTransparent": False},
            "sniffing": {"enabled": False}
        }],
        "outbounds": [{
            "protocol": "http" if protocol == "http" else "socks",
            "settings": {"address": HOST, "port": upstream_port,
                         "user": USER.decode(), "pass": "incorrect" if wrong_password
                         else "" if blank_password else PASSWORD.decode()},
            "targetStrategy": "AsIs"
        }],
        "routing": {"domainStrategy": "AsIs"}
    }


@contextlib.contextmanager
def engine_process(engine, protocol, upstream, local, *, wrong_password=False,
                   blank_password=False, expect_ready=True):
    # JSON goes via stdin, no real or test passwords on argv or disk.
    args = [engine, "run", "-config", "stdin:", "-format", "json"]
    with subprocess.Popen(args, cwd=str(Path(engine).parent), stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          creationflags=NO_WINDOW) as own:
        try:
            own.stdin.write(json.dumps(engine_config(protocol, upstream, local,
                                                     wrong_password,blank_password)).encode("utf-8"))
            own.stdin.close()
            if expect_ready:
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    assert own.poll() is None, f"Xray fixture exited {own.returncode}"
                    if open_port(local):
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError("Xray listener not ready")
                assert listener_addresses(local) == [HOST], "unexpected listen address"
            yield own
        finally:
            # Own exact Popen only, no wildcard/process-name termination.
            if own.poll() is None:
                own.kill()
                own.wait(timeout=5)
            if expect_ready:
                wait_closed(local)


def get_through(local, destination, *, hostname=HOST, absolute=False, timeout=6):
    authority = f"{hostname}:{destination}"
    data = b""
    with socket.create_connection((HOST,local), timeout=3) as sock:
        sock.settimeout(timeout)
        try:
            if absolute:
                sock.sendall((f"GET http://{authority}/fixture HTTP/1.1\r\n"
                              f"Host: {authority}\r\nConnection: close\r\n"
                              "Proxy-Authorization: Basic dW51c2VkOnVudXNlZA==\r\n\r\n").encode())
            else:
                sock.sendall((f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").encode())
                hdr, rest = read_header(sock)
                data += hdr + b"\r\n\r\n" + rest
                if hdr.split(b" ",2)[1] != b"200":
                    return data
                sock.sendall((f"GET /fixture HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").encode())
            while MARKER not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if len(data) > 65536:
                    raise AssertionError("unexpected oversized fixture response")
        except (OSError, ValueError, IndexError):
            pass
    return data


def engine_case(engine, protocol, mode, *, hostname=HOST, absolute=False):
    handler = HttpUpstream if protocol == "http" else SocksUpstream
    with serve(Destination) as dest, serve(handler,
            mode=mode if mode != "wrong-password" else "ok", destination=dest.port) as upstream:
        lp = free_port()
        with engine_process(engine, protocol, upstream.port, lp,
                            wrong_password=mode == "wrong-password", blank_password=mode=="empty-password"):
            data = get_through(lp, dest.port, hostname=hostname, absolute=absolute)
            if mode in ("ok","empty-password"):
                assert MARKER in data, "fixture marker absent"
                check_success_events(protocol,upstream,dest)
                if mode=="empty-password" and protocol=="socks5":
                    assert ("socks-auth-lengths",len(USER),0) in upstream.events, upstream.events
                if hostname == "localhost":
                    if protocol == "http":
                        assert ("http-target",f"localhost:{dest.port}".encode()) in upstream.events
                    else:
                        assert ("socks-target","localhost",3) in upstream.events, upstream.events
            else:
                assert MARKER not in data and not dest.events, "unexpected fallback to destination"
                assert upstream.events, "test didn't reach synthetic upstream"
                if mode == "wrong-password":
                    assert (("http",True,False) if protocol=="http" else
                            ("socks-auth",False)) in upstream.events, upstream.events
            assert not upstream.errors and not dest.errors


def engine_down(engine, protocol):
    with serve(Destination) as dest:
        upstream = free_port()
        lp = free_port()
        assert upstream != lp
        with engine_process(engine, protocol, upstream, lp):
            data = get_through(lp, dest.port, timeout=4)
            assert MARKER not in data and not dest.events, "fallback to local destination when upstream down"


def engine_occupied(engine):
    with serve(Destination) as dest, serve(HttpUpstream,mode="ok",
            destination=dest.port) as upstream, reserved_port() as foreign:
        lp = foreign.getsockname()[1]
        with engine_process(engine,"http",upstream.port,lp,expect_ready=False) as own:
            try:
                code = own.wait(timeout=8)
            except subprocess.TimeoutExpired as exc:
                raise AssertionError("Xray did not reject occupied listener") from exc
            assert code != 0
            assert not upstream.events and not dest.events
            assert open_port(lp), "foreign port affected"


def engine_tunnel_kill(engine, protocol):
    handler = HttpUpstream if protocol=="http" else SocksUpstream
    with serve(Destination) as dest, serve(handler, mode="ok",destination=dest.port) as upstream:
        lp = free_port()
        with engine_process(engine,protocol,upstream.port,lp) as own:
            authority = f"{HOST}:{dest.port}"
            with socket.create_connection((HOST,lp), timeout=3) as held:
                held.settimeout(8)
                held.sendall((f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").encode())
                hdr,rest=read_header(held)
                assert hdr.split(b" ",2)[1] == b"200" and not rest
                held.sendall((f"GET /hold HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").encode())
                hdr,rest=read_header(held)
                while len(rest)<len(MARKER):
                    piece=held.recv(1024)
                    assert piece
                    rest+=piece
                assert MARKER in rest and dest.hold_ready.wait(3)
                # Engine crash only; not evidence of manager Job Object cleanup.
                own.kill()
                own.wait(timeout=5)
                try:
                    data=held.recv(1024)
                except (ConnectionResetError,ConnectionAbortedError):
                    data=b""
                assert not data, "local tunnel survived engine termination"
                assert dest.hold_closed.wait(4), "upstream tunnel survived engine termination"
        wait_closed(lp)


def direct_cases(engine):
    sha = hashlib.sha256(Path(engine).read_bytes()).hexdigest().upper()
    assert sha == PINNED_ENGINE_SHA256, "refusing to execute unpinned test engine"
    tests = [(f"{p}-{m}", lambda p=p,m=m:engine_case(engine,p,m))
             for p in ("http","socks5") for m in ("ok","reject","wrong-password","malformed","empty-password")]
    tests += [(f"{p}-named-authority",lambda p=p:engine_case(engine,p,"ok",hostname="localhost"))
              for p in ("http","socks5")]
    tests += [(f"{p}-absolute-http",lambda p=p:engine_case(engine,p,"ok",absolute=True))
              for p in ("http","socks5")]
    tests += [(f"{p}-upstream-down",lambda p=p:engine_down(engine,p))
              for p in ("http","socks5")]
    tests += [("occupied-port",lambda:engine_occupied(engine))]
    tests += [(f"{p}-engine-kill",lambda p=p:engine_tunnel_kill(engine,p))
              for p in ("http","socks5")]
    return tests



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", default=str(Path(__file__).resolve().parents[1] / "dist" / "ProxyManager.exe"))
    parser.add_argument("--engine", help="direct pinned Xray fixture mode; not manager security QA")
    parser.add_argument("--skip-crash", action="store_true", help="skip if hold self-test not implemented")
    parser.add_argument("--release", action="store_true", help="also require missing runtime refusal (release has no dev fallback)")
    args = parser.parse_args()
    if args.engine:
        print("DIRECT PINNED ENGINE ONLY; no manager/firewall/shortcut/DPAPI validation", flush=True)
        cases = direct_cases(str(Path(args.engine).resolve(strict=True)))
    else:
        exe = str(Path(args.exe).resolve(strict=True))
        cases = [(f"{p}-{m}", lambda p=p,m=m:exercise(exe,p,m))
                 for p in ("http","socks5") for m in ("ok","reject","malformed")]
        cases += [("occupied-port", lambda:occupied_port(exe)),
                  ("invalid-cli", lambda:invalid_cli(exe)),
                  ("tampered-runtime-refused",lambda:tampered_runtime(exe))]
        if args.release:
            cases += [("missing-release-runtime-refused",lambda:tampered_runtime(exe,missing=True))]
        if not args.skip_crash:
            cases += [(f"{p}-manager-crash", lambda p=p:crash_test(exe,p)) for p in ("http","socks5")]
    failed = 0
    for name, test in cases:
        try:
            test()
            print(f"PASS {name}", flush=True)
        except Exception as exc:
            failed += 1
            print(f"FAIL {name}: {type(exc).__name__}: {exc}", flush=True)
    print(f"{len(cases)-failed}/{len(cases)} PASS ({failed} failed)", flush=True)
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())

