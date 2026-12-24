"""Native Tauri debug-only UI QA. Run only on a confirmed --fixture-ui build.
All IPC is in-memory fixture, with unique local process environment and WebView2 data.
No production proxy/firewall/app launch/shortcut actions."""
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
import json, os, socket, subprocess, sys, tempfile, time, urllib.request
from PIL import Image, ImageStat
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"tests"/"ui-evidence"
OUT.mkdir(exist_ok=True)
assert len(sys.argv)==2, "Pass exact supervisor-confirmed fixture debug EXE"
EXE=Path(sys.argv[1]).resolve(strict=True)
assert EXE.is_file() and EXE.suffix.lower()==".exe" and EXE.is_relative_to(ROOT.resolve())
assert any("debug" in part.lower() or "fixture" in part.lower() for part in EXE.parts), "Refuse release executable"
u=C.WinDLL("user32",use_last_error=True)
# Process-local awareness only: never change the owner's Windows display settings.
try:
    u.SetProcessDpiAwarenessContext.argtypes=[C.c_void_p]
    u.SetProcessDpiAwarenessContext.restype=W.BOOL
    u.SetProcessDpiAwarenessContext(C.c_void_p(-4))
except AttributeError:
    pass
g=C.WinDLL("gdi32",use_last_error=True)
HWND=W.HWND; HDC=W.HDC; HBITMAP=W.HANDLE; HANDLE=W.HANDLE; BOOL=W.BOOL
u.GetWindowRect.argtypes=[HWND,C.POINTER(W.RECT)];u.GetWindowRect.restype=BOOL
u.GetWindowThreadProcessId.argtypes=[HWND,C.POINTER(W.DWORD)];u.GetWindowThreadProcessId.restype=W.DWORD
u.GetWindowTextW.argtypes=[HWND,W.LPWSTR,C.c_int];u.GetWindowTextW.restype=C.c_int
u.IsWindowVisible.argtypes=[HWND];u.IsWindowVisible.restype=BOOL
u.ShowWindow.argtypes=[HWND,C.c_int];u.ShowWindow.restype=BOOL
u.GetWindowDC.argtypes=[HWND];u.GetWindowDC.restype=HDC
u.ReleaseDC.argtypes=[HWND,HDC];u.ReleaseDC.restype=C.c_int
u.PrintWindow.argtypes=[HWND,HDC,W.UINT];u.PrintWindow.restype=BOOL
u.PostMessageW.argtypes=[HWND,W.UINT,W.WPARAM,W.LPARAM];u.PostMessageW.restype=BOOL
u.SetWindowPos.argtypes=[HWND,HWND,C.c_int,C.c_int,C.c_int,C.c_int,W.UINT];u.SetWindowPos.restype=BOOL
u.GetDpiForWindow.argtypes=[HWND];u.GetDpiForWindow.restype=W.UINT
u.GetWindowLongW.argtypes=[HWND,C.c_int];u.GetWindowLongW.restype=W.LONG
g.CreateCompatibleDC.argtypes=[HDC];g.CreateCompatibleDC.restype=HDC
g.CreateCompatibleBitmap.argtypes=[HDC,C.c_int,C.c_int];g.CreateCompatibleBitmap.restype=HBITMAP
g.SelectObject.argtypes=[HDC,HANDLE];g.SelectObject.restype=HANDLE
g.DeleteObject.argtypes=[HANDLE];g.DeleteObject.restype=BOOL
g.DeleteDC.argtypes=[HDC];g.DeleteDC.restype=BOOL
class BITMAPINFOHEADER(C.Structure):
    _fields_=[("biSize",W.DWORD),("biWidth",W.LONG),("biHeight",W.LONG),("biPlanes",W.WORD),("biBitCount",W.WORD),("biCompression",W.DWORD),("biSizeImage",W.DWORD),("biXPelsPerMeter",W.LONG),("biYPelsPerMeter",W.LONG),("biClrUsed",W.DWORD),("biClrImportant",W.DWORD)]
class RGBQUAD(C.Structure):
    _fields_=[("rgbBlue",W.BYTE),("rgbGreen",W.BYTE),("rgbRed",W.BYTE),("rgbReserved",W.BYTE)]
class BITMAPINFO(C.Structure):
    _fields_=[("bmiHeader",BITMAPINFOHEADER),("bmiColors",RGBQUAD*1)]
g.GetDIBits.argtypes=[HDC,HBITMAP,W.UINT,W.UINT,C.c_void_p,C.POINTER(BITMAPINFO),W.UINT];g.GetDIBits.restype=C.c_int
EnumProc=C.WINFUNCTYPE(BOOL,HWND,W.LPARAM)
u.EnumWindows.argtypes=[EnumProc,W.LPARAM];u.EnumWindows.restype=BOOL
def find_window(pid):
    choices=[]
    @EnumProc
    def callback(hwnd,lparam):
        owner=W.DWORD();u.GetWindowThreadProcessId(hwnd,C.byref(owner))
        if owner.value==pid and u.IsWindowVisible(hwnd):
            title=C.create_unicode_buffer(256);u.GetWindowTextW(hwnd,title,256)
            if title.value in ("No Proxy, No Party - fixture",):choices.append(int(hwnd))
        return True
    u.EnumWindows(callback,0)
    if choices:return choices[0]
    # Some remote Windows executor desktops do not enumerate GUI windows in the
    # Python process; use an exact PID query as a read-only native fallback.
    try:
        command=f"$p=Get-Process -Id {int(pid)} -ErrorAction Stop; if($p.MainWindowTitle -eq 'No Proxy, No Party - fixture'){{[long]$p.MainWindowHandle}}"
        output=subprocess.check_output([r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe","-NoProfile","-NonInteractive","-Command",command],creationflags=subprocess.CREATE_NO_WINDOW,stderr=subprocess.DEVNULL,timeout=4).decode(errors="replace").strip()
        if output.isdigit() and int(output)>0:return int(output)
    except (OSError,subprocess.SubprocessError):pass
    return None
def rect(hwnd):
    r=W.RECT();assert u.GetWindowRect(hwnd,C.byref(r))
    return (r.left,r.top,r.right,r.bottom)
def capture_window(hwnd,path):
    x,y,r,b=rect(hwnd);w=r-x;h=b-y
    assert 200<w<3000 and 200<h<3000
    dc=u.GetWindowDC(hwnd);assert dc
    mem=g.CreateCompatibleDC(dc);assert mem
    bitmap=g.CreateCompatibleBitmap(dc,w,h);assert bitmap
    old=g.SelectObject(mem,bitmap);assert old
    try:
        # Capture the exact owned HWND without desktop screenshot or focus changes.
        ok=u.PrintWindow(hwnd,mem,2)
        assert ok, "PrintWindow failed"
        # Restore previous bitmap before GetDIBits.
        g.SelectObject(mem,old)
        info=BITMAPINFO()
        info.bmiHeader=BITMAPINFOHEADER(C.sizeof(BITMAPINFOHEADER),w,-h,1,32,0,w*h*4,0,0,0,0)
        data=C.create_string_buffer(w*h*4)
        assert g.GetDIBits(dc,bitmap,0,h,data,C.byref(info),0)==h
        im=Image.frombuffer("RGB",(w,h),data,"raw","BGRX",0,1).copy()
        # Trim only the invisible DWM resize border outside the actual native
        # window frame; keep the entire visible title bar and WebView client.
        try:
            dwm=C.WinDLL("dwmapi",use_last_error=True)
            dwm.DwmGetWindowAttribute.argtypes=[HWND,W.DWORD,C.c_void_p,W.DWORD]
            dwm.DwmGetWindowAttribute.restype=W.LONG
            visible=W.RECT()
            if dwm.DwmGetWindowAttribute(hwnd,9,C.byref(visible),C.sizeof(visible))==0:
                box=(visible.left-x,visible.top-y,visible.right-x,visible.bottom-y)
                if 0<=box[0]<box[2]<=w and 0<=box[1]<box[3]<=h and box[2]-box[0]>200 and box[3]-box[1]>200:
                    im=im.crop(box)
        except (OSError,AttributeError):pass
        iw,ih=im.size
        middle=im.crop((iw//8,ih//8,7*iw//8,7*ih//8))
        st=ImageStat.Stat(middle)
        if max(st.stddev)<3:
            raise RuntimeError("Owned window render is blank/uniform; capture only client via CDP instead")
        im.save(path)
        return {"dimensions":list(im.size),"full_rect_dimensions":[w,h],"mean":[round(x,2) for x in st.mean],"stdev":[round(x,2) for x in st.stddev]}
    finally:
        if old:g.SelectObject(mem,old)
        g.DeleteObject(bitmap);g.DeleteDC(mem);u.ReleaseDC(hwnd,dc)
def geometry(page):
    return page.evaluate("""() => ({width:innerWidth,height:innerHeight,dpr:devicePixelRatio,scrollWidth:document.documentElement.scrollWidth,scrollHeight:document.documentElement.scrollHeight,lastActionBottom:document.querySelector('[data-shortcut=antigravity]').getBoundingClientRect().bottom})""")
def assert_geo(page):
    q=geometry(page);assert q["scrollWidth"]<=q["width"],q;return q
def wait_for(fn, timeout=30):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        v=fn()
        if v:return v
        time.sleep(.15)
    raise TimeoutError("Timed out waiting for fixture")
def endpoint(port):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/json/version",timeout=.4) as r:
            return json.loads(r.read())
    except Exception:return None
def btn(page,id):return page.locator("#"+id)
def manage_profiles(page):
    btn(page,"profile-menu").click();expect(page.locator("#profile-management")).to_be_visible()

temp=tempfile.TemporaryDirectory(prefix="proxy-manager-xqa-");folder=Path(temp.name).resolve();env=os.environ.copy()
for key,name in [("LOCALAPPDATA","localappdata"),("APPDATA","appdata"),("TEMP","temp"),("TMP","temp"),("WEBVIEW2_USER_DATA_FOLDER","webview")]:
    d=folder/name;d.mkdir(exist_ok=True);env[key]=str(d)
with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
env["NO_PROXY"]="127.0.0.1,localhost";env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"]=f"--remote-debugging-port={port} --remote-debugging-address=127.0.0.1 --disable-background-networking"
proc=subprocess.Popen([str(EXE),"--fixture-ui"],cwd=str(ROOT),env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW);hwnd=None
try:
    hwnd=wait_for(lambda:find_window(proc.pid) if proc.poll() is None else None,60);wait_for(lambda:endpoint(port),45)
    with sync_playwright() as pw:
        browser=pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}",timeout=30000);page=wait_for(lambda:next((p for ctx in browser.contexts for p in ctx.pages if "tauri" in p.url),None),30)
        expect(page.locator("#fixture-marker")).to_be_visible(timeout=15000)
        def close_state():
            s=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
            return {k:s[k] for k in ("fixture","closeBehavior","closePromptPending","connected","busy")}
        def restore():
            # Prefer the same Tauri window show action as tray, only on fixture.
            result=page.evaluate("""async () => {try {const api=window.__TAURI__?.webviewWindow?.getCurrentWebviewWindow?.();if(!api)return 'not available';await api.show();return 'Tauri show';}catch(_){return 'Tauri show denied';}}""")
            if result!="Tauri show":u.ShowWindow(hwnd,5);result+="; owned Win32 show"
            wait_for(lambda:u.IsWindowVisible(hwnd),7);print("restore:",result,flush=True)
        def state_and_visibility(label):
            print(label,close_state(),"visible",bool(u.IsWindowVisible(hwnd)),"dialog",page.locator("#close-choice-dialog").is_visible(),"err",page.locator("#close-choice-error").inner_text(),flush=True)
        assert close_state()["fixture"] and close_state()["closeBehavior"]=="unset"
        page.locator("#proxy-host").fill("fixture.example.test");page.locator("#proxy-port").fill("1080");btn(page,"connection-action").click();expect(page.locator("#state-code")).to_have_text("ON",timeout=10000)
        assert u.PostMessageW(hwnd,0x0010,0,0);expect(page.locator("#close-choice-dialog")).to_be_visible(timeout=15000);expect(page.locator("#close-remember")).not_to_be_checked()
        page.locator("#close-remember").check();assert page.locator("#close-remember").is_checked();page.locator("[data-close-action='tray']").click()
        page.wait_for_timeout(500);state_and_visibility("remembered choice first")
        assert close_state()["closeBehavior"]=="tray" and close_state()["connected"]
        wait_for(lambda:not u.IsWindowVisible(hwnd),10)
        restore();page.reload(wait_until="domcontentloaded");expect(page.locator("#fixture-marker")).to_be_visible(timeout=15000);assert close_state()["closeBehavior"]=="tray"
        assert u.PostMessageW(hwnd,0x0010,0,0);page.wait_for_timeout(500);state_and_visibility("remembered subsequent X")
        wait_for(lambda:not u.IsWindowVisible(hwnd),10)
        restore();btn(page,"settings-button").click();expect(page.locator("#close-behavior")).to_have_value("tray");page.locator("#close-behavior").select_option("unset")
        page.wait_for_function("async () => (await window.__TAURI__.core.invoke('get_state')).status.closeBehavior === 'unset'",timeout=10000);page.locator("#settings-dialog button[value='close']").click()
        assert u.PostMessageW(hwnd,0x0010,0,0);expect(page.locator("#close-choice-dialog")).to_be_visible(timeout=15000);expect(page.locator("#close-remember")).not_to_be_checked()
        page.locator("[data-close-action='exit']").click(timeout=5000);proc.wait(timeout=20);assert proc.returncode==0
    print("PASS: remembered tray first selection hidden, subsequent native X hides automatically, reset Ask/full exit once.",flush=True)
finally:
    if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
    for i in range(8):
        try:temp.cleanup();break
        except OSError:
            if i==7:print("Fixture temporary directory remains locked:",folder,flush=True)
            else:time.sleep(.65)
