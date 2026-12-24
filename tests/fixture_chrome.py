"""Real headless Chrome with unique temporary profile and loopback-only fake
upstream/destination. Never opens normal Chrome profile or real websites.
Requires already-installed Playwright and a trusted installed Chrome binary.
No OS firewall or system/browser proxy settings are changed.
"""
import argparse
import hashlib
from pathlib import Path
import shutil
import stat
import tempfile
import time

from playwright.sync_api import sync_playwright, Error
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fixture_gateway as f


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", required=True, help="already trusted installed Chrome path")
    parser.add_argument("--engine", required=True, help="official pinned fixture Xray path")
    args=parser.parse_args()
    chrome=Path(args.chrome).resolve(strict=True)
    engine=Path(args.engine).resolve(strict=True)
    assert chrome.name.lower()=="chrome.exe"
    assert hashlib.sha256(engine.read_bytes()).hexdigest().upper()==f.PINNED_ENGINE_SHA256
    base=Path(tempfile.gettempdir()).resolve(strict=True)
    root=Path(tempfile.mkdtemp(prefix="pm-chrome-fixture-",dir=base)).resolve(strict=True)
    assert root.parent==base and root.name.startswith("pm-chrome-fixture-")
    profile=root/"ChromeProxy"
    context=None
    try:
        with f.serve(f.Destination) as dest, f.serve(f.HttpUpstream,mode="ok",
                destination=dest.port) as upstream:
            local=f.free_port()
            with f.engine_process(str(engine),"http",upstream.port,local) as owned:
                with sync_playwright() as pw:
                    context=pw.chromium.launch_persistent_context(str(profile),
                        executable_path=str(chrome), headless=True,
                        args=[
                            f"--proxy-server=http://127.0.0.1:{local}",
                            "--proxy-bypass-list=<-loopback>",
                            "--disable-quic",
                            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                            "--disable-extensions",
                            "--disable-background-networking",
                            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                            "--disable-component-update",
                            "--disable-domain-reliability",
                            "--disable-sync",
                            "--no-first-run",
                            "--no-default-browser-check",
                        ],
                        timeout=20000,
                    )
                    try:
                        page=context.new_page()
                        url=f"http://127.0.0.1:{dest.port}/fixture"
                        response=page.goto(url,wait_until="domcontentloaded",timeout=12000)
                        assert response is not None and response.status==200,"synthetic page did not return HTTP 200"
                        assert f.MARKER.decode() in page.locator("body").inner_text(timeout=3000)
                        assert ("http",True,True) in upstream.events,"synthetic authenticated upstream not used"
                        assert ("destination",b"GET /fixture HTTP/1.1",False) in dest.events
                        assert profile.is_dir() and any(profile.iterdir()),"temporary Chrome profile not created"
                        assert not upstream.errors and not dest.errors
                        print("PASS Chrome fresh temporary profile + actual authenticated fixture HTTP navigation",flush=True)
                        # Kill only the engine process from our own Popen. The
                        # browser remains open with same flags and fresh profile.
                        owned.kill();owned.wait(timeout=5);f.wait_closed(local)
                        failed=False
                        try:
                            page.goto(url+"?offline-fixture",wait_until="domcontentloaded",timeout=8000)
                        except Error:
                            failed=True
                        # The IP literal is deliberately reachable directly, so
                        # a default implicit loopback bypass would hit the fixture.
                        assert failed,"navigation unexpectedly worked after proxy stopped"
                        assert not any(e[0]=="destination" and b"offline-fixture" in e[1] for e in dest.events), \
                            "Chrome bypassed the stopped proxy and reached destination directly"
                        print("PASS Chrome same open isolated profile cannot bypass stopped proxy to loopback fixture",flush=True)
                    finally:
                        context.close()
                        context=None
    finally:
        # Cleanup only the unique directory created by this exact test, verified
        # to be non-reparse and directly within the original resolved temp root.
        if context is not None:
            context.close()
        if root.exists():
            assert root.resolve(strict=True)==root and root.parent==base
            if getattr(root.lstat(),"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400):
                raise RuntimeError("refusing to clean redirected test profile")
            for attempt in range(5):
                try:
                    shutil.rmtree(root)
                    break
                except PermissionError:
                    if attempt==4:
                        raise
                    time.sleep(.5)
    print("2/2 PASS. Actual isolated Chrome fixture; not a system kill switch or proof against all leaks.",flush=True)
    return 0


if __name__=="__main__":
    raise SystemExit(main())


