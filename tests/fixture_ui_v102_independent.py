"""Independent 1.0.2 focused browser QA, synthetic IPC only."""
from pathlib import Path
from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
from threading import Thread
from functools import partial
from playwright.sync_api import sync_playwright,expect
import ast,json

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/"tests"/"ui-v102-independent"
OUT.mkdir(exist_ok=True)
tree=ast.parse((ROOT/"tests"/"ui_smoke.py").read_text(encoding="utf-8-sig"))
mock_node=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="MOCK" for t in n.targets))
MOCK=ast.literal_eval(mock_node.value)
# The shared mock has only one catalog item. Add a synthetic TLS article so
# we can verify actual per-error selection independently from offline fallback.
MOCK=MOCK.replace('if(command==="get_help") return [{','if(command==="get_help") return [{code:"tls",title:"TLS fixture cause",when:"Secure connection could not be verified.",steps:["Check the configured proxy.","Retry the connection check."],warning:null},{',1)
CHROME=Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
assert CHROME.is_file()

class Handler(SimpleHTTPRequestHandler):
    def log_message(self,*_): pass

server=ThreadingHTTPServer(("127.0.0.1",0),partial(Handler,directory=str(ROOT/"frontend")))
Thread(target=server.serve_forever,daemon=True).start()
url=f"http://127.0.0.1:{server.server_port}/"
errors=[]
results=[]
private=r"C:\Users\FixturePrivate\gateway\secret.exe login=sentinel_user password=sentinel_pass IP=203.0.113.177 count=973849 https://proxy.fixture-private.test:54321/?token=sentinel_token"
sentinels=["FixturePrivate","secret.exe","sentinel_user","sentinel_pass","203.0.113.177","973849","proxy.fixture-private.test","sentinel_token"]
def no_private(text):
    assert not any(x in text for x in sentinels),"raw synthetic sensitive value escaped error/help boundary"
def close(p,id):
    d=p.locator("#"+id)
    d.locator("button[value=cancel]" if id=="profile-management" else "button[value=close]").click(timeout=5000)
    expect(d).not_to_be_visible()
def check_dialog(p,id,width,height):
    d=p.locator("#"+id)
    expect(d).to_be_visible()
    g=d.evaluate("""n=>({w:n.clientWidth,sw:n.scrollWidth,r:n.getBoundingClientRect().toJSON()})""")
    assert g["sw"]<=g["w"]+1,(id,"horizontal overflow",width,g)
    assert g["r"]["left"]>=-1 and g["r"]["right"]<=width+1 and g["r"]["top"]>=-1 and g["r"]["bottom"]<=height+1,(id,"dialog cropped",g)
def geometry(p,name,width,height,selectors):
    p.evaluate("window.scrollTo(0,0)")
    metrics=p.evaluate("""()=>({w:document.documentElement.clientWidth,h:document.documentElement.clientHeight,sw:Math.max(document.documentElement.scrollWidth,document.body.scrollWidth),dh:Math.max(document.documentElement.scrollHeight,document.body.scrollHeight),appBottom:document.querySelector('[data-shortcut="antigravity"]').getBoundingClientRect().bottom})""")
    assert metrics["sw"]<=metrics["w"]+1,(name,"horizontal clipping",metrics)
    reachable=0
    above=0
    for s in selectors:
        q=p.locator(s)
        assert q.count()==1,(name,"missing/duplicate",s)
        expect(q).to_be_visible()
        r=q.bounding_box()
        assert r and r["width"]>0 and r["height"]>0,(name,"zero area",s)
        if r["y"]>=-1 and r["y"]+r["height"]<=height+1:above+=1
        q.scroll_into_view_if_needed()
        q.evaluate("(e)=>e.scrollIntoView({block:'center',inline:'nearest',behavior:'instant'})")
        hit=q.evaluate("""e=>{const r=e.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2;let n=document.elementFromPoint(x,y);return {r:r.toJSON(),hit:!!n&&(e===n||e.contains(n)),disabled:e.matches(':disabled')}}""")
        r=hit["r"]
        assert r["left"]>=-1 and r["right"]<=width+1 and r["top"]>=-1 and r["bottom"]<=height+1,(name,"control unreachable",s,hit)
        if not hit["disabled"]:assert hit["hit"],(name,"covered",s,hit)
        reachable+=1
        p.evaluate("window.scrollTo(0,0)")
    results.append({"case":name,"size":[width,height],"reachable":reachable,"initial_fully_visible":above,"metrics":metrics})
    return metrics
def screenshot(p,name):
    p.evaluate("window.scrollTo(0,0)")
    p.screenshot(path=str(OUT/(name+".png")),animations="disabled")
def inject(p,patch):p.evaluate("(patch)=>window.__fixture.setStatus(patch)",patch)

fields=["#proxy-scheme","#proxy-host","#proxy-port","#proxy-username","#proxy-password"]
base=["#help-catalog","#settings-button","#connection-action","#verify-protection","#setup-protection","#profile-selector","#profile-menu","#history-button","#test-proxy","#apps-details-button"]+[f'[data-{action}="{app}"]' for app in ("chrome","chatgpt","antigravity") for action in ("launch","shortcut")]
editable=base+fields+["#save-profile"]
connected=base+["#profile-disclosure","#check-connection-info"]
try:
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=str(CHROME),headless=True,args=["--no-first-run","--disable-default-apps","--disable-background-networking","--disable-extensions","--disable-sync","--disable-component-update"])
        for width,height in [(1024,510),(800,500),(720,480),(440,510)]:
            ctx=browser.new_context(viewport={"width":width,"height":height},device_scale_factor=1,permissions=[])
            ctx.route("**/*",lambda route:route.continue_() if route.request.url.startswith(url) else route.abort())
            ctx.add_init_script(MOCK)
            p=ctx.new_page()
            p.on("pageerror",lambda e: errors.append(str(e)))
            p.goto(url,wait_until="domcontentloaded")
            expect(p.locator("#state-code")).to_have_text("OFF")
            m=geometry(p,"normal",width,height,editable)
            assert not p.locator("#notice-help").is_visible()
            # Wide/short controls should fit on first screen in normal state at
            # 1024x510; smaller sizes must remain reachable through vertical scroll.
            if width==1024:assert m["appBottom"]<=height+1,("wide short normal app rows below fold",m)
            screenshot(p,f"{width}x{height}-normal")
            p.locator("#settings-button").click()
            check_dialog(p,"settings-dialog",width,height)
            settings=p.locator("#settings-dialog")
            expected=["language-select","theme-select","window-size-select","protection-check-interval","autostart-toggle","autostart-mode","autoconnect-toggle","close-behavior"]
            assert settings.locator("select,input").evaluate_all("n=>n.map(x=>x.id)")==expected
            for forbidden in ("profile-menu","settings-history","settings-diagnostic","settings-apps","settings-help","help-catalog"):
                assert not settings.locator("#"+forbidden).count(),("misplaced setting control",forbidden)
            close(p,"settings-dialog")
            for button,dialog in [("profile-menu","profile-management"),("history-button","history-dialog"),("apps-details-button","apps-details-dialog")]:
                p.locator("#"+button).click()
                check_dialog(p,dialog,width,height)
                close(p,dialog)
            p.locator("#help-catalog").click()
            check_dialog(p,"help-dialog",width,height)
            expect(p.locator("#help-topic-field")).to_be_visible()
            assert p.locator("#help-topic option").count()>=3
            no_private(p.locator("#help-dialog").inner_text())
            close(p,"help-dialog")
            inject(p,{"hasError":True,"errorCode":"tls","helpTopic":"tls","message":"TLS "+private})
            expect(p.locator("#notice-help")).to_be_visible(timeout=5000)
            no_private(p.locator("#notice").inner_text())
            geometry(p,"error",width,height,editable+["#notice-help"])
            p.locator("#notice-help").click()
            check_dialog(p,"help-dialog",width,height)
            expect(p.locator("#help-topic-field")).not_to_be_visible()
            no_private(p.locator("#help-dialog").inner_text())
            expect(p.locator("#help-article-title")).to_have_text("TLS fixture cause",timeout=5000)
            screenshot(p,f"{width}x{height}-context-help")
            close(p,"help-dialog")
            inject(p,{"hasError":True,"errorCode":"legacy_proxygateway","helpTopic":"legacy_proxygateway","message":"ProxyGateway "+private,"firewall":"ProxyGateway","legacyMigration":{"present":True,"eligible":False,"checked":True,"reason":"Migration refused "+private,"blockers":["Uncovered legacy helper "+private,"Running task "+private,"Invalid rule "+private]}})
            expect(p.locator("#legacy-panel")).to_be_visible(timeout=5000)
            expect(p.locator("#legacy-details")).to_be_visible(timeout=5000)
            p.locator("#legacy-details summary").click()
            no_private(p.locator("#legacy-panel").inner_text())
            geometry(p,"legacy-expanded",width,height,editable+["#check-legacy-migration"])
            screenshot(p,f"{width}x{height}-legacy")
            inject(p,{"hasError":False,"errorCode":None,"helpTopic":None,"message":"","firewall":"\u041f\u0440\u0430\u0432\u0438\u043b\u0430 \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u044b","gateway":"127.0.0.1:17891","legacyMigration":{"present":False,"eligible":False,"checked":False,"reason":"","blockers":[]},"connected":True,"canLaunch":True,"canLaunchChrome":True,"protectionConfigured":True,"chatReady":True,"antiReady":True})
            expect(p.locator("#state-code")).to_have_text("ON",timeout=5000)
            expect(p.locator("#legacy-panel")).not_to_be_visible()
            assert p.locator("[data-launch='chrome']").is_enabled()
            expect(p.locator("#state-text")).to_have_text("Подключено")
            expect(p.locator("#profile-endpoint")).to_have_text("SOCKS5 · proxy.example.test:1080")
            expect(p.locator("#profile-fields")).to_be_hidden()
            expect(p.locator("#save-profile")).to_be_hidden()
            for selector in ("#profile-selector",):
                expect(p.locator(selector)).to_be_visible()
                expect(p.locator(selector)).to_be_disabled()
            expect(p.locator("#profile-menu")).to_be_enabled()
            geometry(p,"connected",width,height,connected)
            screenshot(p,f"{width}x{height}-connected")
            disclosure=p.locator("#profile-disclosure")
            expect(disclosure).to_have_attribute("aria-expanded","false")
            disclosure.click()
            expect(disclosure).to_have_attribute("aria-expanded","true")
            expect(p.locator("#locked-hint")).to_be_visible()
            expect(p.locator("#proxy-host")).to_be_disabled()
            geometry(p,"connected-expanded",width,height,connected+fields)
            disclosure.click()
            expect(p.locator("#profile-fields")).to_be_hidden()
            p.locator("#test-proxy").click()
            check_dialog(p,"diagnostics-dialog",width,height)
            expect(p.locator("#diagnostic-latency")).to_have_text("175 \u043c\u0441",timeout=5000)
            # Exact backend 1.0.2 canonical auth status: presence of configured
            # credentials + a working tunnel is not proof auth policy accepted.
            inject(p,{"diagnostics":{"latencyMs":175,"authStatus":"\u0417\u0430\u0434\u0430\u043d\u0430; \u0441\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u0435 \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u043e","message":"\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 \u0441\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u044f \u043f\u0440\u043e\u0439\u0434\u0435\u043d\u0430.","speedMbps":None}})
            expect(p.locator("#diagnostic-auth")).to_have_text("\u0417\u0430\u0434\u0430\u043d\u0430",timeout=5000)
            labels=p.locator("#diagnostics-dialog dt").all_text_contents()
            for label in ["\u0417\u0430\u0434\u0435\u0440\u0436\u043a\u0430","\u0410\u0432\u0442\u043e\u0440\u0438\u0437\u0430\u0446\u0438\u044f","\u0421\u043e\u0435\u0434\u0438\u043d\u0435\u043d\u0438\u0435"]:
                assert label in labels,("diagnostics label",label,labels)
            expect(p.locator("#speed-test")).to_have_text("\u041f\u0440\u043e\u0432\u0435\u0440\u0438\u0442\u044c \u0441\u043a\u043e\u0440\u043e\u0441\u0442\u044c")
            diag=p.locator("#diagnostics-dialog").inner_text()
            assert "ICMP" not in diag and diag.count("HTTPS")<=1,("technical overload in main diagnostics",diag)
            no_private(diag)
            screenshot(p,f"{width}x{height}-diagnostics")
            close(p,"diagnostics-dialog")
            if width==1024:
                # Failed IPC must not silently exit; then one-time tray reopens
                # Ask, and only explicit checked remember persists preference.
                p.evaluate("window.__fixture.requestClose()")
                check_dialog(p,"close-choice-dialog",width,height)
                expect(p.locator("#close-remember")).not_to_be_checked()
                p.evaluate("window.__fixture.failNext('resolve_close')")
                p.locator("[data-close-action='exit']").click()
                expect(p.locator("#close-choice-error")).to_be_visible(timeout=5000)
                expect(p.locator("#close-choice-dialog")).to_be_visible()
                assert not p.evaluate("window.__fixture.windowState().quit")
                assert p.evaluate("window.__fixture.state().status.connected")
                no_private(p.locator("#close-choice-error").inner_text())
                p.locator("#close-remember").check()
                p.locator("[data-close-action='cancel']").click()
                expect(p.locator("#close-choice-dialog")).not_to_be_visible(timeout=5000)
                assert p.evaluate("window.__fixture.state().status.closeBehavior")=="unset"
                p.evaluate("window.__fixture.requestClose()")
                expect(p.locator("#close-choice-dialog")).to_be_visible(timeout=5000)
                expect(p.locator("#close-remember")).not_to_be_checked()
                p.locator("[data-close-action='tray']").click()
                expect(p.locator("#close-choice-dialog")).not_to_be_visible(timeout=5000)
                assert p.evaluate("window.__fixture.windowState().hidden")
                assert p.evaluate("window.__fixture.state().status.closeBehavior")=="unset"
                assert p.evaluate("window.__fixture.state().status.connected")
                p.evaluate("window.__fixture.reopen();window.__fixture.requestClose()")
                expect(p.locator("#close-choice-dialog")).to_be_visible(timeout=5000)
                expect(p.locator("#close-remember")).not_to_be_checked()
                p.locator("#close-remember").check()
                p.locator("[data-close-action='tray']").click()
                expect(p.locator("#close-choice-dialog")).not_to_be_visible(timeout=5000)
                assert p.evaluate("window.__fixture.state().status.closeBehavior")=="tray"
                p.evaluate("window.__fixture.reopen();window.__fixture.requestClose()")
                assert p.evaluate("window.__fixture.windowState().hidden")
                assert not p.evaluate("window.__fixture.windowState().quit")
            # No real actions through mock bridge: profile import/export,
            # launch, shortcuts, protection/migration and user registry untouched.
            actions=p.evaluate("window.__fixture.calls.map(x=>x.command)")
            assert not set(actions)&{"connect","disconnect","launch_app","create_shortcut","setup_protection","check_legacy_migration","set_autostart"}
            ctx.close()
        browser.close()
        assert not errors,errors
    (OUT/"results.json").write_text(json.dumps({"result":"PASS","geometry":results,"page_errors":errors},indent=2),encoding="utf-8")
    print("PASS responsive states and expanded parameters, settings/catalog/context privacy, no live IPC.")
    for m in results:print(m["case"],m["size"],"reachable",m["reachable"],"above",m["initial_fully_visible"],"height",m["metrics"]["dh"],"appBottom",round(m["metrics"]["appBottom"],1))
finally:
    server.shutdown();server.server_close()
