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
    return page.evaluate("""() => {
      const controls=[...document.querySelectorAll('#connection-action,#settings-button,#profile-selector,#profile-menu,#proxy-scheme,#proxy-host,#proxy-port,#proxy-username,#proxy-password,#save-profile,#test-proxy,#history-button,#apps-details-button,[data-launch],[data-shortcut]')];
      return {width:innerWidth,height:innerHeight,dpr:devicePixelRatio,
        scrollWidth:Math.max(document.documentElement.scrollWidth,document.body.scrollWidth),
        scrollHeight:document.documentElement.scrollHeight,
        lastActionBottom:document.querySelector('[data-shortcut=antigravity]').getBoundingClientRect().bottom,
        controls:controls.filter(e=>e.getClientRects().length && getComputedStyle(e).visibility!=='hidden')
          .map(e=>{const r=e.getBoundingClientRect();return {id:e.id||e.dataset.launch||e.dataset.shortcut,left:r.left,right:r.right,width:r.width,height:r.height}})};
    }""")
def assert_geo(page):
    q=geometry(page)
    assert q["scrollWidth"]<=q["width"],q
    assert q["controls"] and all(c["width"]>0 and c["height"]>0 and c["left"]>=-1 and c["right"]<=q["width"]+1 for c in q["controls"]),q
    return q
def wait_for(fn, timeout=30):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        v=fn()
        if v:return v
        time.sleep(.15)
    raise TimeoutError("Timed out waiting for fixture")

def wait_for_eval(page, expression, arg=None, timeout=10):
    # Playwright's wait_for_function compiles a string in the page and is
    # blocked by the application's CSP. Evaluate only the supplied predicate.
    return wait_for(lambda: page.evaluate(expression,arg),timeout)

def open_connected_parameters(page):
    disclosure=page.locator("#profile-disclosure")
    expect(disclosure).to_be_visible()
    expect(disclosure).to_have_attribute("aria-expanded","false")
    expect(page.locator("#profile-fields")).to_be_hidden()
    for selector in ("#profile-selector",):
        expect(page.locator(selector)).to_be_visible()
        expect(page.locator(selector)).to_be_disabled()
    expect(page.locator("#profile-menu")).to_be_enabled()
    expect(page.locator("#save-profile")).to_be_hidden()
    disclosure.click()
    expect(disclosure).to_have_attribute("aria-expanded","true")
    expect(page.locator("#profile-fields")).to_be_visible()
    expect(page.locator("#proxy-host")).to_be_disabled()
def endpoint(port):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/json/version",timeout=.4) as r:
            return json.loads(r.read())
    except Exception:return None
def btn(page,id):return page.locator("#"+id)
def manage_profiles(page):
    btn(page,"profile-menu").click();expect(page.locator("#profile-management")).to_be_visible()
results={};errors=[]
temp=tempfile.TemporaryDirectory(prefix="proxy-manager-native-")
folder=Path(temp.name).resolve()
# Scope CDP loopback proxy bypass to this test process and its children only.
os.environ["NO_PROXY"]="127.0.0.1,localhost"
env=os.environ.copy()
# Isolate every filesystem root used by the fixture.
for key,name in [("LOCALAPPDATA","localappdata"),("APPDATA","appdata"),("TEMP","temp"),("TMP","temp"),("WEBVIEW2_USER_DATA_FOLDER","webview")]:
    d=folder/name;d.mkdir(exist_ok=True);env[key]=str(d)
with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
env["NO_PROXY"]="127.0.0.1,localhost"
env["PM_FIXTURE_RESTORE"]="1"
env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"]=f"--remote-debugging-port={port} --remote-debugging-address=127.0.0.1 --disable-background-networking"
proc=None;hwnd=None
try:
    proc=subprocess.Popen([str(EXE),"--fixture-ui"],cwd=str(ROOT),env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
    print("fixture PID",proc.pid,"CDP port",port,flush=True)
    hwnd=wait_for(lambda: find_window(proc.pid) if proc.poll() is None else None,60)
    print("owned HWND",hwnd,flush=True)
    dpi=int(u.GetDpiForWindow(hwnd));style=int(u.GetWindowLongW(hwnd,-16))
    assert style&0x00C00000, "Native Windows caption frame absent"
    orig=rect(hwnd)
    results["window"]={"hwnd":hwnd,"dpi":dpi,"bounds":orig,"native_caption":True}
    wait_for(lambda:endpoint(port),45)
    with sync_playwright() as pw:
        browser=pw.chromium.connect_over_cdp(f"http://127.0.0.1:{port}",timeout=30000)
        page=wait_for(lambda:next((p for ctx in browser.contexts for p in ctx.pages if "tauri" in p.url),None),30)
        page.on("pageerror",lambda e: errors.append(str(e)))
        expect(page.locator("#fixture-marker")).to_be_visible(timeout=15000)
        expect(page.locator("#fixture-marker")).to_have_text("Тестовый режим")
        # Double guard: real native window must explicitly report fixture from Rust IPC.
        state=page.evaluate("window.__TAURI__.core.invoke('get_state')")
        assert state["status"]["fixture"] is True
        # 1.0.14 removes the extra compatibility UI and IPC. The fixture
        # identity above is mandatory before checking even removed commands.
        assert page.locator("[id^='antigravity-compat'],[id^='antigravity-patch']").count()==0
        assert "antigravityCompatibility" not in state["status"]
        assert "antigravityPatch" not in state["status"]
        assert state["status"]["appAvailability"]["antigravity"] is True
        assert "antigravity" in state["status"]["appProtection"]
        assert page.locator("[data-app='antigravity'] [data-launch='antigravity']").count()==1
        assert page.locator("[data-app='antigravity'] [data-shortcut='antigravity']").count()==1
        removed=page.evaluate("""async () => {
          const s=await window.__TAURI__.core.invoke('get_state');
          if(s.status.fixture!==true)throw new Error('not fixture');
          const outcomes=[];
          for(const name of ["check_antigravity_compatibility","apply_antigravity_patch","restore_antigravity_patch"]){
            try{await window.__TAURI__.core.invoke(name);outcomes.push(false);}
            catch(_){outcomes.push(true);}
          }
          return outcomes;
        }""")
        assert removed==[True,True,True],removed
        after=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
        assert after["fixture"] is True and "antigravityCompatibility" not in after and "antigravityPatch" not in after
        results["antigravity_normal_fixture"]="Extra controls and IPC removed; ordinary launch, shortcut and protection entries retained."
        print("PASS native Antigravity ordinary controls and removed IPC names rejected",flush=True)
        assert isinstance(state.get("profiles"),list) and state["profiles"], "Use rebuilt fixture with approved profile features"
        assert state["status"].get("autostart") is False
        assert state["status"].get("closeBehavior")=="unset" and state["status"].get("closePromptPending") is False
        assert isinstance(state["status"].get("history"),list)
        assert page.locator("#exit-app").count()==0
        assert page.evaluate("Array.from(document.querySelectorAll('.app-row-logo')).every(x=>x.complete&&x.naturalWidth===32)")
        expect(page.locator("#state-code")).to_have_text("OFF")
        assert page.locator("[data-launch]:disabled").count()==3
        results["off"]=assert_geo(page)
        page.screenshot(path=str(OUT/"native-off-client.png"),full_page=True,animations="disabled")
        try:results["off-frame"]=capture_window(hwnd,OUT/"native-off-frame.png")
        except Exception as e:results["off-frame"]={"limitation":str(e)}
        # WS_THICKFRAME and WS_MAXIMIZEBOX must both be absent.
        assert not style & (0x40000 | 0x10000), hex(style)
        def resize_client(w,h):
            value={(440,600):"compact",(560,720):"normal",(900,540):"wide"}[w,h]
            btn(page,"settings-button").click()
            selector=page.locator("#window-size-select")
            expect(selector).to_be_enabled()
            selector.select_option(value)
            wait_for_eval(page,"([w,h]) => Math.abs(innerWidth-w)<=2 && Math.abs(innerHeight-h)<=2",arg=[w,h],timeout=25)
            expect(selector).to_have_value(value)
            expect(selector).to_be_enabled()
            assert not u.GetWindowLongW(hwnd,-16) & (0x40000 | 0x10000)
            page.wait_for_timeout(200)
            page.screenshot(path=str(OUT/f"settings-{value}.png"),animations="disabled")
            page.locator("#settings-dialog button[value='close']").click()
            page.evaluate("window.scrollTo(0,0)");page.wait_for_timeout(175);return assert_geo(page)
        q=resize_client(900,540);assert q["lastActionBottom"]<=q["height"]+1,q
        results["wide-off"]=q
        page.screenshot(path=str(OUT/"v104-after-wide-client.png"),animations="disabled")
        try:results["wide-off-frame"]=capture_window(hwnd,OUT/"v104-after-wide-frame.png")
        except Exception as e:results["wide-off-frame"]={"limitation":str(e)}
        resize_client(560,720)
        # Complete through actual visible controls, not invoking operational IPC directly.
        page.locator("body").click(position={"x":5,"y":5})
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.id")=="help-catalog"
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.id")=="settings-button"
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.id")=="connection-action"
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.id")=="verify-protection"
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.id")=="setup-protection"
        btn(page,"verify-protection").click()
        expect(btn(page,"verify-protection")).to_be_enabled(timeout=10000)
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["fixture"] is True
        # The UI now catches bad DNS labels immediately. Also verify the Rust
        # validator independently against the already confirmed in-memory fixture.
        page.locator("#proxy-host").fill("bad_host")
        page.locator("#proxy-port").fill("1080")
        btn(page,"connection-action").click()
        expect(page.locator("#state-text")).to_have_text("Отключено",timeout=10000)
        expect(page.locator("#state-code")).to_have_text("OFF")
        expect(page.locator("#field-error")).to_contain_text("адрес сервера")
        expect(page.locator("#proxy-host")).to_have_attribute("aria-invalid","true")
        assert page.locator("[data-launch]:disabled").count()==3
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["fixture"] is True
        assert page.evaluate("""async () => {
          const profile={scheme:'socks5',host:'bad_host',port:1080,username:'',password:'',hasPassword:false,chromeExecutable:''};
          try { await window.__TAURI__.core.invoke('save_profile',{profile}); return false; }
          catch (_) { return true; }
        }""")
        expect(page.locator("#field-help")).to_be_visible()
        btn(page,"field-help").click();expect(page.locator("#help-dialog")).to_be_visible()
        expect(page.locator("#help-article-title")).not_to_have_text("")
        expect(page.locator("#help-topic-field")).to_be_hidden()
        page.wait_for_timeout(225)
        try:results["help-frame"]=capture_window(hwnd,OUT/"native-help-frame.png")
        except Exception as e:results["help-frame"]={"limitation":str(e)}
        page.locator("#help-dialog button[value='close']").click()
        results["native-invalid-host"]=assert_geo(page)
        page.screenshot(path=str(OUT/"native-error-client.png"),full_page=True,animations="disabled")
        page.locator("#proxy-host").fill("fixture.example.test")
        page.locator("#proxy-port").fill("65536")
        btn(page,"connection-action").click()
        expect(page.locator("#field-error")).to_contain_text("65535")
        page.locator("#proxy-port").fill("1080")
        page.locator("#proxy-scheme").select_option("socks5")
        page.locator("#proxy-username").fill("fixture")
        page.locator("#proxy-password").fill("synthetic-test")
        expect(page.locator("#proxy-password")).to_have_attribute("type","password")
        btn(page,"test-proxy").click()
        expect(page.locator("#diagnostics-dialog")).to_be_visible(timeout=10000)
        expect(btn(page,"repeat-diagnostic")).to_be_enabled(timeout=10000)
        expect(page.locator("#diagnostic-latency")).not_to_have_text("Проверка…")
        expect(page.locator("#diagnostics-dialog dt")).to_have_text(["Задержка","Авторизация","Соединение","Скорость"])
        expect(page.locator("#diagnostic-result")).to_have_text("Работает")
        expect(btn(page,"speed-test")).to_have_text("Проверить скорость")
        page.wait_for_timeout(240);page.screenshot(path=str(OUT/"diagnostics-client.png"),animations="disabled")
        page.locator("#diagnostics-dialog button[value='close']").click()
        expect(btn(page,"test-proxy")).to_be_enabled(timeout=10000)
        expect(page.locator("#proxy-password")).to_have_value("")
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["profile"]["password"]==""
        # Profile quick switch, rename, and explicit comparison in the native fixture.
        original=page.evaluate("window.__TAURI__.core.invoke('get_state')")["selectedProfileId"]
        selector=page.locator("#profile-selector")
        selector.select_option("__new_profile__")
        expect(page.locator("#profile-name-dialog")).to_be_visible()
        page.locator("#profile-name-input").fill("Тестовый резерв")
        btn(page,"profile-name-confirm").click()
        expect(selector.locator("option:checked")).to_have_text("Тестовый резерв")
        second=selector.input_value();assert second!=original
        page.locator("#proxy-host").fill("reserve.example.test")
        page.locator("#proxy-port").fill("3128")
        page.locator("#proxy-scheme").select_option("http")
        btn(page,"save-profile").click()
        expect(page.locator("#unsaved")).to_be_hidden(timeout=10000)
        selector.select_option(original)
        expect(selector).to_have_value(original)
        expect(page.locator("#proxy-host")).to_have_value("fixture.example.test")
        manage_profiles(page)
        btn(page,"compare-profiles-action").click()
        expect(page.locator("#comparison-dialog")).to_be_visible()
        assert not page.locator("#comparison-speed").is_checked()
        page.locator("#comparison-speed").check()
        btn(page,"run-comparison").click()
        expect(btn(page,"run-comparison")).to_be_enabled(timeout=20000)
        native_state=page.evaluate("window.__TAURI__.core.invoke('get_state')")
        assert native_state["status"]["fixture"] is True and not native_state["status"]["connected"]
        assert native_state["selectedProfileId"]==original
        assert isinstance(native_state["status"]["comparison"],list) and len(native_state["status"]["comparison"])>=2
        expect(page.locator("#comparison-results")).to_be_visible()
        page.screenshot(path=str(OUT/"native-comparison-client.png"))
        try:results["comparison-frame"]=capture_window(hwnd,OUT/"native-comparison-frame.png")
        except Exception as e:results["comparison-frame"]={"limitation":str(e)}
        btn(page,"close-comparison").click()
        # Import/export are allowed only after double fixture guards above. No real picker/file writes in fixture.
        manage_profiles(page)
        btn(page,"export-profiles-action").click()
        expect(btn(page,"connection-action")).to_be_enabled(timeout=20000)
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["fixture"] is True
        manage_profiles(page)
        btn(page,"import-profiles-action").click()
        expect(page.locator("#confirmation")).to_be_visible()
        btn(page,"confirmation-confirm").click()
        expect(btn(page,"connection-action")).to_be_enabled(timeout=20000)
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["selectedProfileId"]==original
        # Optional autostart setting is fixture state; never actual registration.
        btn(page,"settings-button").click()
        # Startup connection and Windows logon are independent opt-ins.
        # Toggling either preference must not connect this current fixture.
        auto_connect=page.locator("#autoconnect-toggle")
        expect(auto_connect).not_to_be_checked()
        expect(page.locator("#autostart-toggle")).not_to_be_checked()
        auto_connect.check()
        wait_for_eval(page,"async () => {const s=(await window.__TAURI__.core.invoke('get_state')).status;return s.fixture&&s.autoConnect===true&&!s.autostart&&!s.connected;}")
        expect(auto_connect).to_be_enabled()
        auto_connect.uncheck()
        wait_for_eval(page,"async () => {const s=(await window.__TAURI__.core.invoke('get_state')).status;return s.fixture&&s.autoConnect===false&&!s.autostart&&!s.connected;}")
        expect(auto_connect).to_be_enabled()
        toggle=page.locator("#autostart-toggle")
        expect(toggle).not_to_be_checked()
        toggle.check()
        wait_for_eval(page,"async () => (await window.__TAURI__.core.invoke('get_state')).status.autostart === true")
        expect(toggle).to_be_enabled()
        expect(page.locator("#autostart-mode")).to_have_value("tray")
        page.locator("#autostart-mode").select_option("window")
        wait_for_eval(page,"async () => (await window.__TAURI__.core.invoke('get_state')).status.autostartMode === 'window'")
        expect(toggle).to_be_enabled()
        toggle.uncheck()
        wait_for_eval(page,"async () => (await window.__TAURI__.core.invoke('get_state')).status.autostart === false")
        expect(page.locator("#autostart-mode")).to_be_hidden()
        # Theme is explicitly selected and persistent in the isolated WebView profile.
        page.locator("#theme-select").select_option("dark")
        wait_for_eval(page,"() => !document.documentElement.classList.contains('theme-changing')")
        assert page.evaluate("getComputedStyle(document.documentElement).colorScheme")=="dark"
        page.locator("#settings-dialog button[value='close']").click()
        page.reload(wait_until="domcontentloaded")
        expect(page.locator("#fixture-marker")).to_be_visible(timeout=15000)
        assert page.evaluate("document.documentElement.dataset.theme")=="dark"
        btn(page,"settings-button").click();page.locator("#theme-select").select_option("light")
        page.locator("#settings-dialog button[value='close']").click()
        # Protection confirmation must operate in debug fixture only.
        btn(page,"setup-protection").click()
        expect(page.locator("#confirmation")).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator("#confirmation")).to_be_hidden()
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["protectionConfigured"] is False
        btn(page,"setup-protection").click()
        btn(page,"confirmation-confirm").click()
        wait_for_eval(page,"async () => (await window.__TAURI__.core.invoke('get_state')).status.protectionConfigured")
        # Native command registration and confirmation. All mutations stay in the fixture.
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["fixture"] is True
        report=page.evaluate("window.__TAURI__.core.invoke('check_legacy_migration')")["status"]
        assert report["fixture"] and report["legacyMigration"]["checked"] and not report["connected"]
        expect(btn(page,"adopt-protection")).to_be_visible(timeout=5000)
        expect(btn(page,"connection-action")).to_be_disabled()
        page.screenshot(path=str(OUT/"transition.png"),animations="disabled")
        btn(page,"adopt-protection").click()
        expect(page.locator("#confirmation-text")).to_contain_text("Antigravity")
        page.wait_for_timeout(220)
        page.screenshot(path=str(OUT/"transition-confirm.png"),animations="disabled")
        page.keyboard.press("Escape")
        expect(page.locator("#confirmation")).to_be_hidden()
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["legacyMigration"]["present"]
        btn(page,"adopt-protection").click()
        btn(page,"confirmation-confirm").click()
        expect(page.locator("#legacy-panel")).to_be_hidden(timeout=5000)
        state=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
        assert state["fixture"] and not state["connected"] and state["protectionConfigured"] and not state["hasError"]
        results["transition"]="PASS"
        # Register a hidden synthetic proxy-only app through the actual native
        # management menu after the existing fixture has a valid profile.
        # The fixture ID is always required; the controller's fixture chooser
        # bypasses the real file picker and never creates a real Desktop link.
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["fixture"] is True
        page.locator("#apps-details-button").click()
        expect(page.locator("#apps-details-dialog")).to_be_visible(timeout=10000)
        page.locator("#custom-app-open").click()
        expect(page.locator("#custom-app-picker-dialog")).to_be_visible(timeout=10000)
        page.locator("#custom-app-mode").select_option("proxy")
        page.locator("#custom-app-shortcut-hidden").click()
        expect(page.locator("#custom-app-picker-dialog")).to_be_hidden(timeout=15000)
        custom_snapshot=page.evaluate("window.__TAURI__.core.invoke('get_state')")
        assert custom_snapshot["status"]["fixture"] is True
        custom_rows=custom_snapshot["customApps"]
        assert len(custom_rows)==1
        entry=custom_rows[0];custom_id=entry["id"]
        import re
        assert re.fullmatch(r"custom-[0-9a-f]{32}",custom_id)
        assert entry["mode"]=="proxy" and entry["visible"] is False
        assert any(p["id"]==custom_id and p["visible"] is False for p in custom_snapshot["appMenu"])
        assert page.locator(f"[data-launch='{custom_id}']:visible,[data-shortcut='{custom_id}']:visible").count()==0
        row=page.locator(f"[data-app-menu-id='{custom_id}']")
        expect(row).to_be_visible(timeout=10000)
        expect(row.locator(f"[data-menu-show='{custom_id}']")).not_to_be_checked()
        expect(row.locator("img")).to_have_attribute("src","icons/app-generic.svg")
        assert wait_for(lambda:row.locator("img").evaluate("img=>img.complete&&img.naturalWidth>0"),5)
        expect(row.locator(f"[data-menu-shortcut='{custom_id}']")).to_be_enabled()
        row.locator(f"[data-menu-shortcut='{custom_id}']").click()
        expect(row.locator(".app-menu-feedback")).to_have_text("Тестовая проверка ярлыка завершена",timeout=10000)
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["fixture"] is True
        # Exercise every other exposed custom IPC route (only the confirmed
        # Rust fixture). Check specific domain rejections so missing capability
        # grants cannot be mistaken for an expected refusal.
        def fixture_call(name,args,expected_error=None):
            result=page.evaluate("""async ({name,args})=>{
              const invoke=window.__TAURI__.core.invoke;
              const s=await invoke("get_state");
              if(s.status.fixture!==true)throw new Error("not fixture");
              try{return {ok:true,snapshot:await invoke(name,args)};}
              catch(e){return {ok:false,error:String(e)};}
            }""",{"name":name,"args":args})
            if expected_error is not None:
                accepted=(expected_error,) if isinstance(expected_error,str) else expected_error
                assert not result["ok"] and any(e in result["error"] for e in accepted),(name,result)
                return None
            assert result["ok"],(name,result.get("error"))
            assert result["snapshot"]["status"]["fixture"] is True
            return result["snapshot"]
        def current_custom(s):
            return next(x for x in s["customApps"] if x["id"]==custom_id)
        visible=fixture_call("set_app_visibility",{"id":custom_id,"visible":True})
        assert current_custom(visible)["visible"] is True
        expect(page.locator(f"[data-launch='{custom_id}']")).to_be_visible(timeout=10000)
        hidden=fixture_call("set_app_visibility",{"id":custom_id,"visible":False})
        assert current_custom(hidden)["visible"] is False
        expect(page.locator(f"[data-launch='{custom_id}']")).to_be_hidden(timeout=10000)
        initial_order=[x["id"] for x in hidden["appMenu"]]
        first_index=initial_order.index(custom_id)
        assert first_index>0
        up=fixture_call("move_app",{"id":custom_id,"direction":"up"})
        assert [x["id"] for x in up["appMenu"]].index(custom_id)==first_index-1
        down=fixture_call("move_app",{"id":custom_id,"direction":"down"})
        assert [x["id"] for x in down["appMenu"]]==initial_order
        protected=fixture_call("set_custom_app_mode",{"id":custom_id,"mode":"protected"})
        assert current_custom(protected)["mode"]=="protected"
        fixture_call("launch_custom_app",{"id":custom_id},("Защита приложения не подтверждена","Защита Windows не подтверждена"))
        configured=fixture_call("configure_custom_app",{"id":custom_id})
        assert current_custom(configured)["protectionState"]=="verified"
        verified=fixture_call("verify_custom_app",{"id":custom_id})
        assert current_custom(verified)["protectionState"]=="verified"
        fixture_call("rebind_custom_app",{"id":custom_id,"confirmed":False},"Операция отменена")
        rebound=fixture_call("rebind_custom_app",{"id":custom_id,"confirmed":True})
        assert current_custom(rebound)["protectionState"]!="verified"
        fixture_call("launch_custom_app",{"id":custom_id},("Защита приложения не подтверждена","Защита Windows не подтверждена"))
        proxy=fixture_call("set_custom_app_mode",{"id":custom_id,"mode":"proxy"})
        assert current_custom(proxy)["mode"]=="proxy" and current_custom(proxy)["visible"] is False
        # A protected-membership mutation revokes the previous global proof.
        checked=fixture_call("verify_protection",{})
        assert checked["status"]["protectionSessionReady"] is True
        page.screenshot(path=str(OUT/"native-custom-hidden.png"),animations="disabled")
        page.locator("#apps-details-dialog button[value='close']").click()
        expect(page.locator("#apps-details-dialog")).to_be_hidden()
        expect(btn(page,"connection-action")).to_be_enabled()
        btn(page,"connection-action").click()
        expect(page.locator("#state-code")).to_have_text("ON",timeout=10000)
        assert page.locator("[data-launch]:enabled:visible").count()==3
        page.locator("#apps-details-button").click()
        row=page.locator(f"[data-app-menu-id='{custom_id}']")
        expect(row).to_be_visible(timeout=10000)
        expect(row.locator(f"[data-menu-launch='{custom_id}']")).to_be_enabled(timeout=10000)
        row.locator(f"[data-menu-launch='{custom_id}']").click()
        expect(row.locator(".app-menu-feedback")).to_have_text("Тестовый запуск подтверждён",timeout=10000)
        launched=page.evaluate("window.__TAURI__.core.invoke('get_state')")
        assert launched["status"]["fixture"] is True and launched["status"]["connected"] is True and launched["status"]["hasError"] is False
        assert any(p["id"]==custom_id and p["visible"] is False for p in launched["appMenu"])
        assert page.locator(f"[data-launch='{custom_id}']:visible").count()==0
        # The hidden app still shows its exact process status in management.
        custom_action=row.locator(f"[data-menu-launch='{custom_id}']")
        expect(custom_action).to_have_text("Запущено",timeout=12000)
        expect(custom_action).to_be_disabled()
        expect(row.locator(f"[data-menu-shortcut='{custom_id}']")).to_be_enabled()
        assert next(x for x in launched["appMenu"] if x["id"]==custom_id)["runningState"]=="running"
        second=fixture_call("launch_custom_app",{"id":custom_id})
        assert next(x for x in second["appMenu"] if x["id"]==custom_id)["runningState"]=="running"
        assert not second["status"]["hasError"],"Known running custom EXE must be an informational no-op"
        removed=fixture_call("remove_custom_app",{"id":custom_id})
        assert not any(x["id"]==custom_id for x in removed["customApps"])
        assert not any(x["id"]==custom_id for x in removed["appMenu"])
        fixture_call("launch_custom_app",{"id":custom_id},"Приложение не найдено")
        fixture_call("create_custom_app_shortcut",{"id":custom_id},"Приложение не найдено")
        expect(row).to_have_count(0,timeout=10000)
        page.locator("#apps-details-dialog button[value='close']").click()
        expect(page.locator("#apps-details-dialog")).to_be_hidden()
        results["custom_hidden_fixture"]="Actual native picker, hidden stable ID, visibility/order/mode, protected refusal/configure/verify/rebind, menu launch/shortcut, deletion and stale ID refusal, explicit fallback; no real EXE or Desktop link created."
        print("PASS native hidden custom shortcut + launch, fallback icon, stable ID retained",flush=True)
        open_connected_parameters(page)
        results["on-expanded"]=assert_geo(page)
        page.locator("#profile-disclosure").click()
        expect(page.locator("#profile-fields")).to_be_hidden()
        results["on"]=assert_geo(page)
        page.screenshot(path=str(OUT/"native-on-client.png"),full_page=True,animations="disabled")
        try:results["on-frame"]=capture_window(hwnd,OUT/"native-on-frame.png")
        except Exception as e:results["on-frame"]={"limitation":str(e)}
        # Egress info and speed are explicitly invoked only in the native in-memory fixture.
        btn(page,"check-connection-info").click()
        expect(btn(page,"check-connection-info")).to_be_enabled(timeout=12000)
        native_state=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
        assert native_state["fixture"] and native_state["connected"] and native_state["connectionInfo"]["ip"]=="203.0.113.42"
        expect(page.locator("#connection-info-primary")).to_contain_text("203.0.113.42")
        page.screenshot(path=str(OUT/"native-info-client.png"),full_page=True,animations="disabled")
        try:results["info-frame"]=capture_window(hwnd,OUT/"native-info-frame.png")
        except Exception as e:results["info-frame"]={"limitation":str(e)}
        btn(page,"test-proxy").click()
        expect(page.locator("#diagnostics-dialog")).to_be_visible()
        expect(btn(page,"speed-test")).to_be_enabled(timeout=12000)
        btn(page,"speed-test").click()
        expect(btn(page,"speed-test")).to_be_enabled(timeout=15000)
        native_state=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
        assert isinstance(native_state["diagnostics"]["speedMbps"],(int,float))
        page.screenshot(path=str(OUT/"native-diagnostics-client.png"))
        page.locator("#diagnostics-dialog button[value='close']").click()
        for target in ["chrome","chatgpt","antigravity"]:
            p=page.locator(f"[data-launch='{target}']")
            expect(p).to_be_enabled(timeout=10000)
            p.click()
            expect(p).to_have_text("Запущено",timeout=12000)
            expect(p).to_be_disabled()
            snapshot=page.evaluate("window.__TAURI__.core.invoke('get_state')")
            assert snapshot["status"]["fixture"] and not snapshot["status"]["hasError"]
            assert next(x for x in snapshot["appMenu"] if x["id"]==target)["runningState"]=="running"
            # Check the backend duplicate guard itself, not just the disabled control.
            again=fixture_call("launch_app",{"target":target})
            assert not again["status"]["hasError"]
            assert next(x for x in again["appMenu"] if x["id"]==target)["runningState"]=="running"
            p=page.locator(f"[data-shortcut='{target}']");p.click();expect(p).to_be_enabled(timeout=10000)
            native_state=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
            assert native_state["fixture"] and not native_state["hasError"] and "ярлык" in native_state["message"].lower()
        # Language is switched through the real settings control, not by
        # rewriting the DOM. Check native preference and its mirror after reload
        # while fixture apps remain running; no production app or settings touched.
        btn(page,"settings-button").click()
        language=page.locator("#language-select")
        expect(language).to_have_value("ru")
        language.select_option("en")
        wait_for_eval(page,"async () => (await window.__TAURI__.core.invoke('get_state')).status.language==='en'")
        expect(page.locator("html")).to_have_attribute("lang","en",timeout=12000)
        expect(page.locator("#settings-title")).to_have_text("Settings",timeout=12000)
        page.locator("#settings-dialog button[value='close']").click()
        page.reload(wait_until="domcontentloaded")
        expect(page.locator("#fixture-marker")).to_have_text("Test mode",timeout=15000)
        expect(page.locator("html")).to_have_attribute("lang","en",timeout=12000)
        expect(page.locator("#apps-heading")).to_have_text("Applications")
        en_snapshot=page.evaluate("window.__TAURI__.core.invoke('get_state')")
        assert en_snapshot["status"]["fixture"] is True and en_snapshot["status"]["connected"] is True
        assert en_snapshot["status"]["language"]=="en" and en_snapshot["selectedProfileId"]==original
        articles=page.evaluate("window.__TAURI__.core.invoke('get_help')")
        english_help={a["code"]:a["title"] for a in articles}
        assert english_help["general"]=="Troubleshooting" and english_help["custom_app_missing"]=="App not found"
        assert not any(re.search(r"[А-Яа-яЁё]",field) for a in articles for field in [a["title"],a["when"],*a["steps"]])
        for target in ("chrome","chatgpt","antigravity"):
            button=page.locator(f"[data-launch='{target}']")
            expect(button).to_have_text("Running",timeout=12000)
            expect(button).to_be_disabled()
        btn(page,"apps-details-button").click()
        expect(page.locator("#apps-details-dialog")).to_be_visible(timeout=10000)
        for target in ("chrome","chatgpt","antigravity"):
            action=page.locator(f"[data-menu-launch='{target}']")
            expect(action).to_have_text("Running",timeout=12000)
            expect(action).to_be_disabled()
        page.locator("#apps-details-dialog button[value='close']").click()
        btn(page,"settings-button").click()
        language=page.locator("#language-select")
        expect(language).to_have_value("en")
        language.select_option("ru")
        wait_for_eval(page,"async () => (await window.__TAURI__.core.invoke('get_state')).status.language==='ru'")
        expect(page.locator("html")).to_have_attribute("lang","ru",timeout=12000)
        expect(page.locator("#settings-title")).to_have_text("Настройки",timeout=12000)
        page.locator("#settings-dialog button[value='close']").click()
        expect(page.locator("[data-launch='chrome']")).to_have_text("Запущено")
        results["language_and_running"]="PASS actual settings switch, EN after reload, localized running launch buttons in both menus, restored RU."
        print("PASS native RU/EN persisted across reload and confirmed running targets in both menus",flush=True)
        # Native read-only history/apps views; never raw proxy fields or source secrets.
        btn(page,"apps-details-button").click();expect(page.locator("#apps-details-list")).to_contain_text("Chrome Proxy")
        page.locator("#apps-details-dialog button[value='close']").click();btn(page,"history-button").click()
        expect(page.locator("#history-list")).to_be_visible(timeout=10000)
        assert "fixture.example.test" not in page.locator("#history-dialog").inner_text()
        page.locator("#history-dialog button[value='close']").click()
        btn(page,"settings-button").click();expect(page.locator("#settings-dialog")).to_be_visible()
        assert page.locator("#settings-dialog #profile-menu,#settings-dialog #history-button,#settings-dialog #apps-details-button").count()==0
        page.wait_for_timeout(250)
        try:results["settings-frame"]=capture_window(hwnd,OUT/"native-settings-frame.png")
        except Exception as e:results["settings-frame"]={"limitation":str(e)}
        page.locator("#settings-dialog button[value='close']").click()
        # Exact native client sizes; full standard wide workspace fits without horizontal or vertical clipping.
        for w,h in [(900,540),(440,600),(560,720)]:
            q=resize_client(w,h);results[f"native-{w}x{h}"]=q
            centers=page.evaluate("""()=>['profile-selector','connection-action'].map(id=>{const r=document.getElementById(id).getBoundingClientRect();return r.top+r.height/2})""")
            assert abs(centers[0]-centers[1])<=1,(w,h,centers)
            q["profileButtonCenters"]=centers
            if w>=700:
                assert q["lastActionBottom"]<=h+1,q
                assert page.evaluate("() => document.querySelector('.connection').getBoundingClientRect().left >= document.querySelector('.applications').getBoundingClientRect().right")
            else:
                # Short/narrow windows retain keyboard access via vertical scroll.
                last=page.locator("[data-shortcut=antigravity]");btn(page,"settings-button").focus();last.focus();last.scroll_into_view_if_needed();assert page.evaluate("() => document.querySelector('[data-shortcut=antigravity]').getBoundingClientRect().bottom<=innerHeight+1")
                page.evaluate("window.scrollTo(0,0)")
            if (w,h) in [(900,540),(440,600)]:
                page.screenshot(path=str(OUT/f"v104-native-{w}x{h}-on-client.png"),animations="disabled")
                try:results[f"native-{w}x{h}-frame"]=capture_window(hwnd,OUT/f"v104-native-{w}x{h}-on-frame.png")
                except Exception as e:results[f"native-{w}x{h}-frame"]={"limitation":str(e)}
        resize_client(560,720)
        # First native X asks; Escape cancels and leaves the connected gateway intact.
        assert u.PostMessageW(hwnd,0x0010,0,0)
        expect(page.locator("#close-choice-dialog")).to_be_visible(timeout=15000)
        expect(page.locator("#close-remember")).not_to_be_checked()
        page.wait_for_timeout(240)
        try:results["close-choice-frame"]=capture_window(hwnd,OUT/"native-close-choice-frame.png")
        except Exception as e:results["close-choice-frame"]={"limitation":str(e)}
        page.keyboard.press("Escape")
        expect(page.locator("#close-choice-dialog")).to_be_hidden(timeout=15000)
        state=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
        assert state["closeBehavior"]=="unset" and state["closePromptPending"] is False and state["connected"]
        assert u.PostMessageW(hwnd,0x0010,0,0)
        expect(page.locator("#close-choice-dialog")).to_be_visible(timeout=15000)
        expect(page.locator("#close-remember")).not_to_be_checked()
        page.locator("[data-close-action='tray']").click()
        wait_for(lambda:not u.IsWindowVisible(hwnd),10)
        state=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
        assert state["connected"] and state["closePromptPending"] is False and state["closeBehavior"]=="unset"
        # The debug fixture calls the same dispatch as the tray. Check the original HWND.
        wait_for(lambda:u.IsWindowVisible(hwnd),10)
        expect(page.locator("#close-choice-dialog")).to_be_hidden(timeout=10000)
        assert u.PostMessageW(hwnd,0x0010,0,0)
        expect(page.locator("#close-choice-dialog")).to_be_visible(timeout=15000)
        expect(page.locator("#close-remember")).not_to_be_checked();page.locator("#close-remember").check()
        # Exercise the keyboard path after a restore as well as the pointer above.
        tray_choice=page.locator("[data-close-action='tray']")
        expect(tray_choice).to_be_enabled()
        tray_choice.focus()
        expect(tray_choice).to_be_focused()
        tray_choice.press("Enter")
        try: wait_for(lambda:not u.IsWindowVisible(hwnd),10)
        except TimeoutError:
            print("Close result",page.evaluate("""async()=>{const {status:s}=await window.__TAURI__.core.invoke('get_state');return [s.fixture,s.closeBehavior,s.closePromptPending,document.querySelector('#close-choice-dialog').open,document.querySelector('#close-choice-error').hidden,document.activeElement.id]}"""))
            raise
        state=page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]
        assert state["connected"] and state["closeBehavior"]=="tray"
        wait_for(lambda:u.IsWindowVisible(hwnd),10)
        page.reload(wait_until="domcontentloaded");expect(page.locator("#fixture-marker")).to_be_visible(timeout=15000)
        assert page.evaluate("window.__TAURI__.core.invoke('get_state')")["status"]["closeBehavior"]=="tray"
        assert u.PostMessageW(hwnd,0x0010,0,0);wait_for(lambda:not u.IsWindowVisible(hwnd),10)
        wait_for(lambda:u.IsWindowVisible(hwnd),10)
        expect(page.locator("#close-choice-dialog")).to_be_hidden(timeout=10000)
        btn(page,"settings-button").click()
        expect(page.locator("#close-behavior")).to_have_value("tray")
        page.locator("#close-behavior").select_option("unset")
        wait_for_eval(page,"async () => (await window.__TAURI__.core.invoke('get_state')).status.closeBehavior === 'unset'")
        page.locator("#theme-select").select_option("dark")
        wait_for_eval(page,"() => !document.documentElement.classList.contains('theme-changing')")
        page.locator("#settings-dialog button[value='close']").click()
        page.evaluate("window.scrollTo(0,0)");page.wait_for_timeout(250)
        results["dark"]=assert_geo(page)
        q=resize_client(900,540);assert q["lastActionBottom"]<=540+1,q;results["wide-dark"]=q
        page.screenshot(path=str(OUT/"v104-native-900x540-dark-client.png"),animations="disabled")
        try:results["wide-dark-frame"]=capture_window(hwnd,OUT/"v104-native-900x540-dark-frame.png")
        except Exception as e:results["wide-dark-frame"]={"limitation":str(e)}
        resize_client(560,720)
        page.screenshot(path=str(OUT/"native-dark-client.png"),full_page=True,animations="disabled")
        try:results["dark-frame"]=capture_window(hwnd,OUT/"native-dark-frame.png")
        except Exception as e:results["dark-frame"]={"limitation":str(e)}
        # Native X again; unchecked full exit is one-time and ends only the fixture process.
        assert u.PostMessageW(hwnd,0x0010,0,0)
        expect(page.locator("#close-choice-dialog")).to_be_visible(timeout=15000)
        expect(page.locator("#close-remember")).not_to_be_checked()
        try:page.locator("[data-close-action='exit']").click(timeout=5000)
        except Exception:
            if proc.poll() is None:raise
        proc.wait(timeout=20)
        assert proc.returncode==0
        assert not errors,errors
    results["result"]="PASS"
    results["page_errors"]=errors
    (OUT/"native-results.json").write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding="utf-8")
    print(json.dumps(results,ensure_ascii=False,indent=2))
finally:
    if proc is not None and proc.poll() is None:
        if hwnd:u.PostMessageW(hwnd,0x0010,0,0)
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            # Only the exact process created above; never a search by executable name.
            proc.terminate();proc.wait(timeout=10)
    # Unique directory created by this script; never use a user's real profile directory.
    for attempt in range(8):
        try:
            temp.cleanup()
            break
        except OSError:
            if attempt==7:print("Fixture temporary directory remains locked:",folder,flush=True)
            else:time.sleep(.65)
