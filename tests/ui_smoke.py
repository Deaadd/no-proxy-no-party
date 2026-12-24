"""Isolated UI contract tests. No native IPC, live proxy, firewall, shortcuts or profile access."""
from pathlib import Path
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from threading import Thread
from functools import partial
import json, re
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tests" / "ui-evidence"
OUT.mkdir(exist_ok=True)
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
assert CHROME.is_file()

MOCK = r"""
(() => {
  const snapshot = {
    status: {message:"",gateway:"Не запущен",firewall:"Не настроена",connected:false,busy:false,canLaunch:false,protectionConfigured:false,protectionSessionReady:true,protectionCheckedAt:1770000000,protectionCheckInterval:"weekly",protectionNextCheckAt:1770604800,protectionCacheSaved:true,fixture:true,hasError:false,chromeAvailability:"Отдельный профиль Chrome; системная блокировка не применяется.",canLaunchChrome:false,connectionInfo:null,connectionInfoError:null,chatReady:false,antiReady:false,appAvailability:{chatgpt:true,antigravity:true,chrome:true},autostart:false,autostartMode:"tray",closeBehavior:"unset",closePromptPending:false,helpTopic:null,errorCode:null,legacyMigration:{present:false,eligible:false,checked:false,reason:"",blockers:[]},history:[],appProtection:{chatgpt:{installed:true,version:"1.2.3",protected:false,changed:false},antigravity:{installed:true,version:"2.3.4",protected:false,changed:false},chrome:{installed:true,version:"123.4.5",protected:false,changed:false}},comparison:[],comparisonError:null,diagnostics:{latencyMs:null,authStatus:null,message:null,speedMbps:null}},
    profile: {scheme:"socks5",host:"proxy.example.test",port:1080,username:"demo",password:"",hasPassword:true,chromeExecutable:""},
    profiles:[{id:"default",name:"Основной",selected:true}], selectedProfileId:"default"
  };
  const profileStore = {default:{...snapshot.profile}};
  let profileSerial=1;
  const switchProfile = id => {
    if(snapshot.status.connected || !profileStore[id]) throw "Профиль недоступен.";
    profileStore[snapshot.selectedProfileId]={...snapshot.profile};
    snapshot.selectedProfileId=id;
    snapshot.profile={...profileStore[id]};
    snapshot.profiles.forEach(p=>p.selected=p.id===id);
    Object.assign(snapshot.status,{connectionInfo:null,connectionInfoError:null,diagnostics:{latencyMs:null,authStatus:null,message:null,speedMbps:null}});
  };
  const calls = [];
  let fail = "";
  let cancelled = false;
  let hidden = false;
  let quit = false;
  let unavailable = false;
  let windowSize = "normal";
  const copy = () => JSON.parse(JSON.stringify(snapshot));
  window.__fixture = {
    calls, failNext(command) { fail = command; },
    setUnavailable(value) { unavailable = value; },
    setStatus(patch) { Object.assign(snapshot.status, patch);if(patch.legacyMigration && !("protectionSessionReady" in patch))snapshot.status.protectionSessionReady=!patch.legacyMigration.present; },
    state: copy,
    windowState:()=>({hidden,quit}),
    requestClose() { if(snapshot.status.closeBehavior==="unset") snapshot.status.closePromptPending=true; else if(snapshot.status.closeBehavior==="tray") hidden=true; else {quit=true; snapshot.status.connected=false;} },
    reopen() { hidden=false; }
  };
  window.__TAURI__ = {core:{async invoke(command,args={}) {
    calls.push({command, args: JSON.parse(JSON.stringify(args))});
    if(command==="get_help") return [{code:"legacy_proxygateway",title:"Прежний ProxyGateway (fixture)",when:"Старая конфигурация обнаружена.",steps:["Не удаляйте существующие правила.","Проверьте перенос без изменения правил."],warning:"Перенос пока не разрешён."}];
    if(command==="get_window_size") return windowSize;
    if (command === "get_state") {
      if (unavailable) throw "Тестовый сбой IPC";
      return copy();
    }
    if (command === "compare_profiles" || command === "speed_test") {
      cancelled = false;
      await new Promise(resolve => setTimeout(resolve,1100));
    } else await new Promise(resolve => setTimeout(resolve,35));
    if (fail === command) {
      fail = "";
      snapshot.status.hasError = true; snapshot.status.helpTopic="network";
      snapshot.status.message = "Тестовая ошибка: прокси недоступен.";
      if (command === "check_connection_info") snapshot.status.connectionInfoError = snapshot.status.message;
      throw snapshot.status.message;
    }
    snapshot.status.hasError = false; snapshot.status.helpTopic=null;
    switch (command) {
      case "save_profile": {
        const p = args.profile;
        snapshot.profile = {...p,hasPassword:!!(p.password||p.hasPassword),password:""};
        profileStore[snapshot.selectedProfileId]={...snapshot.profile};
        snapshot.status.message = "Настройки сохранены.";
        snapshot.status.connectionInfo = null; snapshot.status.connectionInfoError = null;
        break;
      }
      case "create_profile": {
        if(snapshot.status.connected || snapshot.profiles.length>=40) throw "Нельзя создать профиль.";
        const id="fixture-profile-"+(++profileSerial);
        profileStore[id]={scheme:"socks5",host:"",port:1080,username:"",password:"",hasPassword:false,chromeExecutable:""};
        snapshot.profiles.push({id,name:args.name,selected:false});switchProfile(id);
        snapshot.status.message="Профиль создан.";break;
      }
      case "select_profile": switchProfile(args.id);snapshot.status.message="Профиль выбран.";break;
      case "rename_profile": {
        if(snapshot.status.connected) throw "Отключите прокси.";
        snapshot.profiles.find(p=>p.id===args.id).name=args.name;snapshot.status.message="Профиль переименован.";break;
      }
      case "delete_profile": {
        if(snapshot.status.connected || snapshot.profiles.length<=1) throw "Нельзя удалить профиль.";
        if(snapshot.selectedProfileId===args.id) switchProfile(snapshot.profiles.find(p=>p.id!==args.id).id);
        delete profileStore[args.id];snapshot.profiles=snapshot.profiles.filter(p=>p.id!==args.id);snapshot.status.message="Профиль удалён.";break;
      }
      case "compare_profiles": {
        if(snapshot.status.connected) throw "Отключите прокси.";
        snapshot.status.comparisonError = cancelled ? "Сравнение отменено; показаны полученные результаты." : null;
        snapshot.status.comparison=cancelled ? [] : snapshot.profiles.slice(0,8).map((p,i)=>({id:p.id,name:p.name,available:i!==1,latencyMs:i===1?null:135,authStatus:i===1?"Отклонена":"Авторизация задана; соединение проверено",message:i===1?"Прокси недоступен.":"Доступен (fixture).",speedMbps:args.includeSpeed && i!==1?22.5:null}));
        snapshot.status.message=snapshot.status.comparisonError || "Сравнение завершено.";
        break;
      }
      case "cancel_speed_test": cancelled=true; return copy();
      case "verify_protection": snapshot.status.message="Проверка правил: "+(snapshot.status.protectionConfigured?"настроены":"не настроены")+" (fixture)."; break;
      case "export_profiles": {
        if(snapshot.status.connected) throw "Отключите прокси.";
        snapshot.status.message="Экспорт: 2 профилей без логинов/паролей. Пропущено: 0."; break;
      }
      case "import_profiles": {
        const id="fixture-profile-"+(++profileSerial);
        profileStore[id]={scheme:"http",host:"imported.example.test",port:3128,username:"",password:"",hasPassword:false,chromeExecutable:""};
        snapshot.profiles.push({id,name:"Импортированный",selected:false}); snapshot.status.message="Импортирован 1 профиль (fixture)."; break;
      }
      case "set_autostart": snapshot.status.autostart=!!args.enabled;snapshot.status.message="Автозапуск обновлён (fixture).";break;
      case "set_protection_check_interval": snapshot.status.protectionCheckInterval=args.interval;snapshot.status.protectionNextCheckAt=args.interval==="startup"?null:snapshot.status.protectionCheckedAt+(args.interval==="daily"?86400:604800);break;
      case "set_autostart_mode": snapshot.status.autostartMode=args.mode;snapshot.status.message="Режим автозапуска обновлён (fixture).";break;
      case "set_close_behavior": snapshot.status.closeBehavior=args.behavior;break;
      case "set_window_size": if(!["compact","normal","wide"].includes(args.size))throw "Размер окна недоступен.";return windowSize=args.size;
      case "ack_close_prompt": if(!snapshot.status.closePromptPending)throw "Нет запроса закрытия.";return copy();
      case "resolve_close": {
        if(!snapshot.status.closePromptPending) throw "Нет запроса закрытия.";
        snapshot.status.closePromptPending=false;
        if(args.action==="tray"){if(args.remember===true)snapshot.status.closeBehavior="tray";hidden=true;}
        else if(args.action==="exit"){if(args.remember===true)snapshot.status.closeBehavior="exit";quit=true;Object.assign(snapshot.status,{connected:false,canLaunch:false,canLaunchChrome:false});}
        break;
      }
      case "adopt_protection":
        if (args.profileId!==snapshot.selectedProfileId || !snapshot.status.legacyMigration.checked || snapshot.status.connected) throw "ProxyGateway";
        Object.assign(snapshot.status,{hasError:false,helpTopic:null,firewall:"Подтверждена",protectionConfigured:true,protectionSessionReady:true,chatReady:true,antiReady:true,legacyMigration:{present:false,checked:false},message:"Новая защита проверена."});
        break;
      case "check_legacy_migration": snapshot.status.legacyMigration={present:true,eligible:false,checked:true,reason:"Перенос пока небезопасен (fixture).",blockers:["Работает защищаемое приложение.","Не подтверждён владелец прежних правил."]};snapshot.status.helpTopic="legacy_proxygateway";snapshot.status.hasError=true;snapshot.status.protectionSessionReady=false;snapshot.status.message="Нельзя безопасно перенести прежний ProxyGateway.";break;
      case "clear_history": snapshot.status.history=[];break;
      case "test_proxy":
        snapshot.status.diagnostics={latencyMs:175,authStatus:snapshot.profile.username?"Задана; соединение проверено":"Не задана",message:"Прокси доступен (тестовый режим).",speedMbps:null};
        snapshot.status.message = "Прокси доступен (тестовый режим).";
        break;
      case "speed_test":
        if(!snapshot.status.connected) throw "Подключите прокси.";
        if(cancelled) { snapshot.status.message="Измерение отменено.";break; }
        snapshot.status.diagnostics={...snapshot.status.diagnostics,speedMbps:12.34,message:"Скорость оценена (fixture)."};snapshot.status.message="Скорость оценена (fixture).";break;
      case "setup_protection":
        snapshot.status.protectionConfigured = true;snapshot.status.protectionSessionReady=true; snapshot.status.chatReady=true; snapshot.status.antiReady=true;
        snapshot.status.firewall = "Настроена";snapshot.status.appProtection.chatgpt.protected=true;snapshot.status.appProtection.antigravity.protected=true;
        snapshot.status.message = "Защита настроена (тестовый режим).";
        break;
      case "connect":
        snapshot.status.connected = true;
        snapshot.status.canLaunch = snapshot.status.protectionConfigured;
        snapshot.status.canLaunchChrome = true;
        snapshot.status.gateway = "127.0.0.1:17891";
        snapshot.status.message = "Подключено";
        break;
      case "check_connection_info":
        if (!snapshot.status.connected) throw "Нет активного прокси.";
        snapshot.status.connectionInfo = {ip:"203.0.113.42",country:"Test Country",provider:"Synthetic Network",asn:"AS64512",dataCenter:null,checkedAt:Math.floor(Date.now()/1000)};
        snapshot.status.connectionInfoError = null;
        snapshot.status.message = "Сведения получены (тестовый режим).";
        break;
      case "disconnect":
        Object.assign(snapshot.status,{connected:false,canLaunch:false,canLaunchChrome:false,gateway:"Не запущен",message:"Отключено",connectionInfo:null,connectionInfoError:null});
        break;
      case "launch_app":
        if (!snapshot.status.connected || !(args.target === "chrome" ? snapshot.status.canLaunchChrome : snapshot.status.canLaunch)) throw "Запуск недоступен.";
        snapshot.status.message = "Запуск выполнен (тестовый режим).";
        break;
      case "create_shortcut":
        snapshot.status.message = "Ярлык создан (тестовый режим).";
        break;
      case "exit_app":
        Object.assign(snapshot.status,{connected:false,canLaunch:false,canLaunchChrome:false,gateway:"Не запущен",message:"Завершено"});
        break;
      default: throw "Неизвестная команда";
    }
    const historyKind={test_proxy:"diagnostic",speed_test:"speed",check_connection_info:"geo",compare_profiles:"compare",verify_protection:"protection"}[command];
    if(historyKind)snapshot.status.history.unshift({kind:historyKind,checkedAt:Math.floor(Date.now()/1000),ok:!snapshot.status.hasError,latencyMs:historyKind==="diagnostic"?175:null,speedMbps:historyKind==="speed"?12.34:null,code:snapshot.status.helpTopic||null});
    return copy();
  }}};
})();
"""

class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_): pass

def call_count(page, cmd):
    return page.evaluate("(c)=>window.__fixture.calls.filter(x=>x.command===c).length", cmd)

def button(page, id):
    return page.locator("#"+id)

def open_management(page):
    button(page,"profile-menu").click()
    expect(page.locator("#profile-management")).to_be_visible()

def open_connected_parameters(page):
    # ON starts with a compact summary. Opening it must expose the same fields
    # read-only, without enabling profile changes.
    disclosure=page.locator("#profile-disclosure")
    expect(disclosure).to_be_visible()
    expect(disclosure).to_have_attribute("aria-expanded","false")
    expect(page.locator("#profile-fields")).to_be_hidden()
    for selector in ("#profile-selector",):
        expect(page.locator(selector)).to_be_visible()
        expect(page.locator(selector)).to_be_disabled()
    expect(page.locator("#profile-menu")).to_be_enabled()
    disclosure.click()
    expect(disclosure).to_have_attribute("aria-expanded","true")
    expect(page.locator("#profile-fields")).to_be_visible()
    expect(page.locator("#proxy-host")).to_be_disabled()

def close_connected_parameters(page):
    page.locator("#profile-disclosure").click()
    expect(page.locator("#profile-disclosure")).to_have_attribute("aria-expanded","false")
    expect(page.locator("#profile-fields")).to_be_hidden()

def dismiss_confirmation(page):
    # Dialog close is asynchronous; wait for its close event before another user action.
    page.locator("#confirmation").evaluate("d=>{window.__confirmationClosed=false;d.addEventListener('close',()=>window.__confirmationClosed=true,{once:true})}")
    page.keyboard.press("Escape")
    page.wait_for_function("window.__confirmationClosed === true")

def check_geometry(page, name, require_exit=False):
    result = page.evaluate("""() => {
      const w=document.documentElement.clientWidth, h=document.documentElement.clientHeight;
      const scrollWidth=Math.max(document.documentElement.scrollWidth,document.body.scrollWidth);
      const exit=document.querySelector('[data-shortcut="antigravity"]').getBoundingClientRect();
      const fields=['proxy-scheme','proxy-host','proxy-port','proxy-username','proxy-password'];
      const names=['connection-action','settings-button','profile-selector','profile-menu',
        ...(document.getElementById('profile-fields').getClientRects().length?fields:[])];
      const bounds=names.map(id=>{const e=document.getElementById(id),r=e.getBoundingClientRect();return {id,width:r.width,height:r.height,left:r.left,right:r.right}});
      return {viewport:[w,h],scrollWidth,height:document.documentElement.scrollHeight,exitBottom:exit.bottom,bounds};
    }""")
    assert result["scrollWidth"] <= result["viewport"][0], (name, result)
    assert all(x["width"] > 0 and x["height"] > 0 and x["left"] >= -1 and x["right"] <= result["viewport"][0]+1 for x in result["bounds"]), (name,result)
    if require_exit:
        assert result["exitBottom"] <= result["viewport"][1]+1, (name,result)
    return result

server = ThreadingHTTPServer(("127.0.0.1",0),partial(QuietHandler,directory=str(ROOT/"frontend")))
Thread(target=server.serve_forever,daemon=True).start()
url=f"http://127.0.0.1:{server.server_port}/"
results={}
errors=[]
try:
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=str(CHROME),headless=True,args=["--no-first-run","--disable-default-apps","--disable-background-networking","--disable-extensions"])
        def context_page(width=560,height=640,dpr=1,color="light",fixture=True,forced_colors="none",reduced_motion="no-preference"):
            ctx=browser.new_context(viewport={"width":width,"height":height},device_scale_factor=dpr,color_scheme=color,forced_colors=forced_colors,reduced_motion=reduced_motion,permissions=[])
            ctx.route("**/*", lambda route: route.continue_() if route.request.url.startswith(url) else route.abort())
            if fixture:ctx.add_init_script(MOCK)
            pg=ctx.new_page()
            pg.on("pageerror",lambda e: errors.append(str(e)))
            pg.goto(url,wait_until="domcontentloaded")
            if fixture:
                expect(pg.locator("#state-code")).to_have_text("OFF")
            return ctx,pg

        ctx,p=context_page()
        expect(p.locator("#fixture-marker")).to_be_visible()
        expect(p.locator("#proxy-password")).to_have_value("")
        expect(p.locator("#proxy-password")).to_have_attribute("placeholder","Пароль сохранён")
        assert call_count(p,"connect")==0 and call_count(p,"launch_app")==0 and call_count(p,"setup_protection")==0
        assert call_count(p,"check_connection_info")==0
        expect(p.locator("#connection-info-row")).to_be_hidden()
        assert p.locator("[data-launch]:disabled").count()==3
        assert p.locator("[data-shortcut]:enabled").count()==3
        p.screenshot(path=str(OUT/"01-off-100.png"),full_page=True,animations="disabled")
        results["off"]=check_geometry(p,"OFF",require_exit=True)
        # Windows ellipsis indicates an action requiring confirmation or further selection.
        assert p.evaluate("Array.from(document.querySelectorAll('button,option')).every(e=>e.hidden||!/[.…]{2,}|…/.test(e.textContent.trim())||['setup-protection','adopt-protection','custom-app-open'].includes(e.id)&&e.textContent.trim().endsWith('…'))")
        assert p.locator("#settings-button").get_attribute("aria-label")=="Настройки"
        assert p.locator(".app-row-logo").count()==3
        assert p.evaluate("Array.from(document.querySelectorAll('.app-row-logo')).every(x=>x.complete&&x.naturalWidth===32)")
        assert p.evaluate("getComputedStyle(document.getElementById('state-indicator')).transitionDuration")!="0s"
        button(p,"settings-button").click()
        assert p.locator("#close-behavior option").all_text_contents()==["Спрашивать","Свернуть в трей","Закрыть полностью"]
        assert p.locator("#autostart-mode option").all_text_contents()==["В трее","Открывать окно"]
        p.locator("#window-size-select").select_option("wide")
        p.wait_for_function("() => window.__fixture.calls.some(c=>c.command==='set_window_size'&&c.args.size==='wide')")
        assert p.locator("#window-size-select").input_value()=="wide"
        p.locator("#window-size-select").select_option("normal")
        expect(p.locator("#settings-dialog")).to_be_visible()
        assert p.evaluate("getComputedStyle(document.getElementById('settings-dialog')).transitionDuration !== '0s' || getComputedStyle(document.getElementById('settings-dialog')).animationDuration !== '0s'")
        p.locator("#settings-dialog button[value='close']").click()
        assert p.locator("#exit-app").count()==0

        # Keyboard navigation and visible focus.
        p.locator("body").click(position={"x":5,"y":5})
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="help-catalog"
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="settings-button"
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="connection-action"
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="verify-protection"
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="setup-protection"
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="profile-selector"
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="profile-menu"
        p.keyboard.press("Tab")
        assert p.evaluate("document.activeElement.id")=="proxy-scheme"
        assert p.evaluate("getComputedStyle(document.activeElement).outlineStyle")!="none"
        assert call_count(p,"verify_protection")==0
        button(p,"verify-protection").click()
        expect(button(p,"verify-protection")).to_be_enabled()
        expect(p.locator("#firewall")).to_have_text("Не настроена")
        assert "не настроены" in p.evaluate("window.__fixture.state().status.message")
        assert call_count(p,"verify_protection")==1 and call_count(p,"setup_protection")==0

        # Saved password must not be sent to a different proxy identity.
        p.locator("#proxy-host").fill("changed.example.test")
        expect(p.locator("#unsaved")).to_be_visible()
        button(p,"connection-action").click()
        expect(p.locator("#field-error")).to_contain_text("введите пароль заново")
        expect(p.locator("#field-help")).to_be_visible()
        button(p,"field-help").click();expect(p.locator("#help-article-title")).to_have_text("Авторизация не подтверждена")
        p.locator("#help-dialog button[value='close']").click()
        assert call_count(p,"save_profile")==0 and call_count(p,"connect")==0
        p.locator("#proxy-port").fill("65536")
        button(p,"save-profile").click()
        expect(p.locator("#field-error")).to_contain_text("65535")
        expect(p.locator("#proxy-port")).to_have_attribute("aria-invalid","true")
        expect(p.locator("#proxy-port")).to_have_attribute("aria-describedby",re.compile(r"\bfield-error\b"))
        p.locator("#proxy-username").fill("other-demo")
        expect(p.locator("#field-error")).to_contain_text("65535")
        expect(p.locator("#proxy-port")).to_have_attribute("aria-invalid","true")
        p.locator("#proxy-username").fill("demo")
        p.locator("#proxy-port").fill("1081")
        expect(p.locator("#field-error")).to_be_hidden()
        assert p.locator("#proxy-port").get_attribute("aria-invalid") is None
        p.locator("#proxy-password").fill("mock-only-pass")
        assert p.locator("#proxy-password").get_attribute("type")=="password"
        button(p,"toggle-password").click()
        assert p.locator("#proxy-password").get_attribute("type")=="text"
        button(p,"settings-button").click()
        expect(p.locator("#settings-dialog")).to_be_visible()
        assert p.locator("#proxy-password").get_attribute("type")=="password"
        p.locator("#settings-dialog button[value='close']").click()
        assert p.locator("#proxy-password").get_attribute("type")=="password"
        expect(p.locator("#proxy-password")).to_have_value("mock-only-pass")
        button(p,"test-proxy").click()
        expect(p.locator("#diagnostics-dialog")).to_be_visible()
        expect(p.locator("#diagnostic-result")).to_have_text("Работает")
        expect(p.locator("#diagnostics-dialog dt")).to_have_text(["Задержка","Авторизация","Соединение","Скорость"])
        expect(p.locator("#speed-test")).to_have_text("Проверить скорость")
        assert "1 МБ" not in p.locator("#speed-test").inner_text()
        p.locator("[data-help='diagnostic_info']").click()
        expect(p.locator("#help-dialog")).to_be_visible();expect(p.locator("#help-topic-field")).to_be_hidden()
        expect(p.locator("#help-article-when")).to_contain_text("ICMP")
        p.locator("#help-dialog button[value='close']").click()
        expect(p.locator("#diagnostic-latency")).to_have_text("175 мс")
        # The fixture reports configured credentials, not an accepted auth policy.
        expect(p.locator("#diagnostic-auth")).to_have_text("Задана")
        # Exercise the distinct backend outcomes without treating a working
        # tunnel as evidence that authentication was accepted.
        original_diagnostics=p.evaluate("window.__fixture.state().status.diagnostics")
        for raw,shown in [("Не задана","Не задана"),("Успешна","Успешна"),("Авторизация отклонена","Не подтверждена")]:
            p.evaluate("([raw])=>window.__fixture.setStatus({diagnostics:{latencyMs:175,authStatus:raw,message:raw==='Авторизация отклонена'?'Ошибка авторизации.':raw,speedMbps:null}})",[raw])
            expect(p.locator("#diagnostic-auth")).to_have_text(shown,timeout=5000)
        expect(p.locator("#diagnostic-result")).to_have_text("Не подтверждено")
        p.evaluate("d=>window.__fixture.setStatus({diagnostics:d})",original_diagnostics)
        expect(p.locator("#diagnostic-auth")).to_have_text("Задана",timeout=5000)
        expect(p.locator("#diagnostic-result")).to_have_text("Работает")
        expect(p.locator("#speed-test")).to_be_disabled()
        assert call_count(p,"speed_test")==0
        p.locator("#diagnostics-dialog button[value='close']").click()
        expect(p.locator("#diagnostics-dialog")).to_be_hidden()
        assert call_count(p,"save_profile")==1 and call_count(p,"test_proxy")==1
        expect(p.locator("#proxy-password")).to_have_value("")
        expect(p.locator("#proxy-password")).to_have_attribute("placeholder","Пароль сохранён")
        expect(p.locator("#password-status")).to_be_visible()
        expect(p.locator("#unsaved")).to_be_hidden()

        # A separate Chrome-only connection is allowed without falsely enabling
        # protected ChatGPT or Antigravity before firewall setup.
        button(p,"connection-action").click()
        expect(p.locator("#state-code")).to_have_text("ON")
        expect(p.locator("[data-launch='chrome']")).to_be_enabled()
        expect(p.locator("[data-launch='chatgpt']")).to_be_disabled()
        expect(p.locator("[data-launch='antigravity']")).to_be_disabled()
        for target in ("chatgpt","antigravity"):
            expect(p.locator(f"[data-app-note='{target}']")).to_have_text("Нужна защита")
        button(p,"connection-action").click()
        expect(p.locator("#state-code")).to_have_text("OFF")
        assert p.locator("[data-launch]:disabled").count()==3

        # Protection requires explicit confirmation, cancel must not invoke.
        button(p,"setup-protection").click()
        expect(p.locator("#confirmation")).to_be_visible()
        expect(p.locator("#confirmation-text")).to_contain_text("сохранятся после выхода")
        p.screenshot(path=str(OUT/"02-protection-confirm.png"),full_page=True,animations="disabled")
        dismiss_confirmation(p)
        expect(p.locator("#confirmation")).to_be_hidden()
        assert call_count(p,"setup_protection")==0
        button(p,"setup-protection").click()
        p.locator("#confirmation-confirm").click()
        expect(p.locator("#firewall")).to_have_text("Сверена")
        assert call_count(p,"setup_protection")==1

        # Structured diagnostics identify a blocking process without echoing
        # arbitrary backend error text; protection failures explain the cause.
        p.evaluate("window.__fixture.setStatus({hasError:true,errorCode:'app_running',message:'Синтетическая ошибка без деталей',blocker:{name:'Example App.exe',pid:4321,unverified:false}})")
        expect(p.locator("#notice")).to_contain_text("Мешает процесс Example App.exe (PID 4321)",timeout=5000)
        assert p.locator("#notice").inner_text().count("Example App.exe")==1
        p.evaluate("window.__fixture.setStatus({errorCode:'protection',helpTopic:'protection',protectionIssue:'remaining',message:'Защита Windows не подтверждена',blocker:{name:'Unknown.exe',pid:987,unverified:true}})")
        expect(p.locator("#notice")).to_contain_text("Очистка пропущена, правила защиты могут остаться в Windows.",timeout=5000)
        expect(p.locator("#notice")).to_contain_text("Windows не удалось проверить процесс Unknown.exe (PID 987)")
        p.evaluate("window.__fixture.setStatus({errorCode:'firewall_unverified',protectionIssue:'address',blocker:null})")
        expect(p.locator("#notice")).to_contain_text("Windows отвергла адрес",timeout=5000)
        p.evaluate("window.__fixture.setStatus({errorCode:'proxy_port',protectionIssue:null,blocker:{name:'example.exe',pid:33,unverified:false}})")
        expect(p.locator("#notice")).to_contain_text("Порт 18819 занят процессом example.exe (PID 33)",timeout=5000)
        p.evaluate("window.__fixture.setStatus({hasError:true,errorCode:'app_running',helpTopic:'apps',protectionIssue:null,blocker:{name:'bad/path.exe',pid:2,unverified:false},message:'Синтетическая ошибка без деталей'})")
        expect(p.locator("#notice")).not_to_contain_text("example.exe",timeout=5000)
        body=p.locator("#notice").inner_text()
        assert "bad/path.exe" not in body and "Синтетическая ошибка" not in body,body
        p.evaluate("window.__fixture.setStatus({hasError:false,errorCode:null,helpTopic:null,protectionIssue:null,blocker:null,message:'Защита настроена (тестовый режим).'})")
        expect(p.locator("#notice")).to_be_hidden(timeout=5000)

        # Connect, all three distinct launch actions, and all shortcuts.
        button(p,"connection-action").click()
        expect(p.locator("#state-code")).to_have_text("ON")
        expect(p.locator("#state-text")).to_have_text("Подключено")
        assert p.locator("[data-launch]:enabled").count()==3
        open_connected_parameters(p)
        # Polling must preserve an explicitly opened disclosure.
        polls=call_count(p,"get_state")
        for _ in range(40):
            if call_count(p,"get_state")>polls:break
            p.wait_for_timeout(100)
        assert call_count(p,"get_state")>polls,"fixture polling stopped"
        expect(p.locator("#profile-disclosure")).to_have_attribute("aria-expanded","true")
        results["on-expanded"]=check_geometry(p,"ON expanded")
        close_connected_parameters(p)
        # Disclosure works from the keyboard and keeps focus on its trigger.
        disclosure=p.locator("#profile-disclosure")
        disclosure.focus();disclosure.press("Enter")
        expect(disclosure).to_have_attribute("aria-expanded","true")
        disclosure.press("Space")
        expect(disclosure).to_have_attribute("aria-expanded","false")
        expect(disclosure).to_be_focused()
        p.screenshot(path=str(OUT/"03-on-100.png"),full_page=True,animations="disabled")
        results["on"]=check_geometry(p,"ON")
        open_management(p)
        expect(p.locator("#connected-profile-list [aria-current]")).to_contain_text("Подключено")
        expect(p.locator("#create-profile-action")).to_be_disabled()
        expect(p.locator("#rename-profile-action")).to_be_hidden()
        p.keyboard.press("Escape")
        expect(p.locator("#profile-management")).to_be_hidden()
        # Background operations keep the last confirmed connection visible.
        p.evaluate("window.__fixture.setStatus({busy:true})")
        expect(p.locator("#operation-status")).to_contain_text("Выполняется",timeout=5000)
        expect(p.locator("#state-text")).to_have_text("Подключено")
        expect(p.locator("#connection-action")).to_be_disabled()
        p.evaluate("window.__fixture.setStatus({busy:false})")
        expect(p.locator("#operation-status")).to_be_hidden(timeout=5000)
        # External egress lookup is explicit and only while connected, no periodic calls.
        expect(p.locator("#connection-info-primary")).to_have_text("Не проверен")
        assert call_count(p,"check_connection_info")==0
        button(p,"check-connection-info").click()
        expect(p.locator("#connection-info-primary")).to_have_text("203.0.113.42 · Test Country")
        p.locator("#connection-info-details summary").click()
        expect(p.locator("#connection-info-secondary")).to_be_visible()
        expect(p.locator("#connection-info-secondary")).to_contain_text("Synthetic Network · AS64512 · IP.SB")
        assert "Дата-центр" not in p.locator("#connection-info-secondary").inner_text()
        assert call_count(p,"check_connection_info")==1
        p.screenshot(path=str(OUT/"08-connection-info.png"),full_page=True,animations="disabled")
        results["info"]=check_geometry(p,"connection-info")
        p.evaluate("window.__fixture.setStatus({connectionInfo:{...window.__fixture.state().status.connectionInfo,dataCenter:'Synthetic DC'}})")
        expect(p.locator("#connection-info-secondary")).to_contain_text("Дата-центр: Synthetic DC",timeout=5000)
        assert call_count(p,"check_connection_info")==1
        p.evaluate("window.__fixture.failNext('check_connection_info')")
        button(p,"check-connection-info").click()
        expect(p.locator("#connection-info-primary")).to_have_text("Не удалось проверить внешний IP")
        expect(p.locator("#connection-info-secondary")).to_be_hidden()
        expect(p.locator("#state-code")).to_have_text("ON")
        button(p,"check-connection-info").click()
        expect(p.locator("#connection-info-primary")).to_have_text("203.0.113.42 · Test Country")
        assert call_count(p,"check_connection_info")==3
        button(p,"test-proxy").click()
        expect(p.locator("#diagnostics-dialog")).to_be_visible()
        expect(p.locator("#diagnostic-latency")).to_have_text("175 мс")
        assert call_count(p,"speed_test")==0
        expect(p.locator("#speed-test")).to_be_enabled()
        button(p,"speed-test").click()
        expect(p.locator("#diagnostic-speed")).to_contain_text("12,34")
        assert call_count(p,"speed_test")==1
        p.screenshot(path=str(OUT/"09-diagnostics.png"),full_page=True,animations="disabled")
        p.locator("#diagnostics-dialog button[value='close']").click()
        expect(p.locator("#diagnostics-dialog")).to_be_hidden()
        expect(p.locator("#profile-selector")).to_be_disabled()
        for target in ["chrome","chatgpt","antigravity"]:
            p.locator(f"[data-launch='{target}']").click()
            expect(p.locator(f"[data-app-note='{target}']")).to_contain_text("Тестовый запуск подтверждён")
            expect(p.locator(f"[data-launch='{target}']")).to_be_enabled()
            p.locator(f"[data-shortcut='{target}']").click()
            expect(p.locator(f"[data-app-note='{target}']")).to_contain_text("Тестовая проверка ярлыка завершена")
            expect(p.locator(f"[data-shortcut='{target}']")).to_be_enabled()
        assert call_count(p,"launch_app")==3 and call_count(p,"create_shortcut")==3
        button(p,"connection-action").click()
        expect(p.locator("#state-code")).to_have_text("OFF")
        assert p.locator("[data-launch]:disabled").count()==3

        expect(p.locator("#connection-info-row")).to_be_hidden()
        assert p.evaluate("window.__fixture.state().status.connectionInfo") is None

        # Fail closed on connect error. Retry is an intentional action.
        p.evaluate("window.__fixture.failNext('connect')")
        button(p,"connection-action").click()
        expect(p.locator("#state-text")).to_have_text("Отключено")
        expect(p.locator("#state-code")).to_have_text("OFF")
        expect(p.locator("#notice")).to_have_text("Прокси недоступен")
        assert p.locator("[data-launch]:disabled").count()==3
        expect(p.locator("#notice-help")).to_be_visible()
        button(p,"notice-help").click();expect(p.locator("#help-dialog")).to_be_visible()
        expect(p.locator("#help-article-title")).to_have_text("Прокси недоступен")
        expect(p.locator("#help-topic-field")).to_be_hidden()
        p.screenshot(path=str(OUT/"16-error-help.png"),full_page=True,animations="disabled")
        p.locator("#help-dialog button[value='close']").click()
        p.screenshot(path=str(OUT/"04-error-100.png"),full_page=True,animations="disabled")
        results["error"]=check_geometry(p,"ERROR")

        # Poll loss must preserve unsaved input, not reuse an old ON indication.
        p.locator("#proxy-host").fill("unsaved.example.test")
        p.evaluate("window.__fixture.setUnavailable(true)")
        expect(p.locator("#retry-state")).to_be_visible(timeout=5000)
        expect(p.locator("#proxy-host")).to_have_value("unsaved.example.test")
        assert p.locator("[data-launch]:disabled").count()==3
        p.evaluate("window.__fixture.setUnavailable(false)")
        button(p,"retry-state").click()
        expect(p.locator("#proxy-host")).to_be_enabled()
        expect(p.locator("#proxy-host")).to_have_value("unsaved.example.test")
        expect(p.locator("#unsaved")).to_be_visible()
        # Explicit password clear, save with no auth.
        p.locator("#proxy-username").fill("")
        button(p,"clear-password").click()
        button(p,"save-profile").click()
        expect(p.locator("#proxy-password")).to_have_value("")
        expect(p.locator("#proxy-password")).to_have_attribute("placeholder","")
        expect(p.locator("#password-status")).to_be_hidden()
        p.wait_for_function("() => window.__fixture.state().profile.hasPassword === false")
        # Native X simulated via fixture: ask, Escape cancel, then remember tray without disconnect.
        assert p.locator("#exit-app").count()==0
        p.evaluate("window.__fixture.requestClose()")
        expect(p.locator("#close-choice-dialog")).to_be_visible(timeout=5000)
        expect(p.locator("#close-remember")).not_to_be_checked()
        assert call_count(p,"ack_close_prompt")==1
        p.screenshot(path=str(OUT/"14-close-choice.png"),full_page=True,animations="disabled")
        p.keyboard.press("Escape")
        expect(p.locator("#close-choice-dialog")).to_be_hidden(timeout=5000)
        assert p.evaluate("window.__fixture.state().status.closeBehavior")=="unset"
        assert call_count(p,"resolve_close")==1
        button(p,"connection-action").click()
        expect(p.locator("#state-code")).to_have_text("ON")
        p.evaluate("window.__fixture.requestClose()")
        expect(p.locator("#close-choice-dialog")).to_be_visible(timeout=5000)
        expect(p.locator("#close-remember")).not_to_be_checked()
        p.locator("[data-close-action='tray']").click()
        expect(p.locator("#close-choice-dialog")).to_be_hidden(timeout=5000)
        assert p.evaluate("window.__fixture.windowState().hidden") is True
        assert p.evaluate("window.__fixture.state().status.closeBehavior")=="unset"
        expect(p.locator("#state-code")).to_have_text("ON")
        p.evaluate("window.__fixture.reopen();window.__fixture.requestClose()")
        expect(p.locator("#close-choice-dialog")).to_be_visible(timeout=5000)
        expect(p.locator("#close-remember")).not_to_be_checked()
        p.locator("#close-remember").check();p.locator("[data-close-action='tray']").click()
        expect(p.locator("#close-choice-dialog")).to_be_hidden(timeout=5000)
        assert p.evaluate("window.__fixture.state().status.closeBehavior")=="tray"
        p.evaluate("window.__fixture.reopen();window.__fixture.requestClose()")
        assert p.evaluate("window.__fixture.windowState().hidden") is True
        expect(p.locator("#close-choice-dialog")).to_be_hidden()
        p.evaluate("window.__fixture.reopen()")
        button(p,"settings-button").click()
        expect(p.locator("#close-behavior")).to_have_value("tray")
        p.locator("#close-behavior").select_option("unset")
        p.wait_for_function("() => window.__fixture.state().status.closeBehavior === 'unset'")
        p.locator("#settings-dialog button[value='close']").click()
        p.evaluate("window.__fixture.requestClose()")
        expect(p.locator("#close-choice-dialog")).to_be_visible(timeout=5000)
        p.locator("[data-close-action='exit']").click()
        expect(p.locator("#close-choice-dialog")).to_be_hidden(timeout=5000)
        assert p.evaluate("window.__fixture.state().status.closeBehavior")=="unset"
        assert p.evaluate("window.__fixture.calls.filter(x=>x.command==='resolve_close').at(-1).args.remember") is False
        assert p.evaluate("window.__fixture.windowState().quit") is True
        assert call_count(p,"exit_app")==0
        ctx.close()

        for width,height,dpr,key in [(560,640,1.25,"125"),(560,640,1.5,"150"),(440,510,1,"min"),(360,640,1,"narrow"),(320,568,1,"320")]:
            ctx,p=context_page(width,height,dpr)
            results[key]=check_geometry(p,key)
            p.screenshot(path=str(OUT/f"05-off-{key}.png"),full_page=True,animations="disabled")
            ctx.close()
        ctx,p=context_page(560,640,1,"dark")
        results["dark"]=check_geometry(p,"dark")
        p.screenshot(path=str(OUT/"06-dark.png"),full_page=True,animations="disabled")
        ctx.close()

        # Approximate 200% page zoom at a 560 px logical width using 280 px reflow.
        ctx,p=context_page(280,320,1)
        results["zoom200-reflow"]=check_geometry(p,"280px reflow")
        p.locator("[data-shortcut='antigravity']").focus()
        assert p.evaluate("document.querySelector('[data-shortcut=antigravity]').getBoundingClientRect().bottom <= innerHeight+1")
        ctx.close()
        ctx,p=context_page(560,640,1,"light",forced_colors="active",reduced_motion="reduce")
        results["forced-colors"]=check_geometry(p,"forced colors")
        assert p.evaluate("getComputedStyle(document.getElementById('proxy-host')).transitionDuration") == "0s"
        button(p,"settings-button").click()
        expect(p.locator("#settings-dialog")).to_be_visible()
        assert p.evaluate("document.getElementById('settings-dialog').getAnimations().length===0")
        assert p.evaluate("getComputedStyle(document.getElementById('state-indicator')).transitionDuration")=="0s"
        p.locator("#settings-dialog button[value='close']").click()
        p.screenshot(path=str(OUT/"07-forced-colors.png"),full_page=True,animations="disabled")
        ctx.close()

        # Full proxy URL and host:port paste are parsed locally into masked fields,
        # preserve explicit default port 80, and never invoke save/connect.
        ctx,p=context_page()
        def paste(value):
            p.locator("#proxy-host").evaluate("""(node,value)=>{const dt=new DataTransfer();dt.setData('text/plain',value);node.dispatchEvent(new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true}));}""",value)
        paste("socks5://demo%2Dpaste:secret%40test@proxy.example.test:1080")
        expect(p.locator("#proxy-scheme")).to_have_value("socks5")
        expect(p.locator("#proxy-host")).to_have_value("proxy.example.test")
        expect(p.locator("#proxy-port")).to_have_value("1080")
        expect(p.locator("#proxy-username")).to_have_value("demo-paste")
        expect(p.locator("#proxy-password")).to_have_value("secret@test")
        expect(p.locator("#proxy-password")).to_have_attribute("type","password")
        assert call_count(p,"save_profile")==0 and call_count(p,"connect")==0
        paste("http://user%40example:pass%3Aword@proxy.example.test:80")
        expect(p.locator("#proxy-scheme")).to_have_value("http")
        expect(p.locator("#proxy-port")).to_have_value("80")
        expect(p.locator("#proxy-username")).to_have_value("user@example")
        expect(p.locator("#proxy-password")).to_have_value("pass:word")
        paste("http://forbidden:never-echo@proxy.example.test:99999")
        expect(p.locator("#field-error")).to_contain_text("Некорректный прокси")
        expect(p.locator("#proxy-host")).to_have_value("proxy.example.test")
        assert "never-echo" not in p.locator("body").inner_text()
        paste("other.example.test:3128")
        expect(p.locator("#proxy-host")).to_have_value("other.example.test")
        expect(p.locator("#proxy-port")).to_have_value("3128")
        expect(p.locator("#proxy-username")).to_have_value("")
        expect(p.locator("#proxy-password")).to_have_value("")
        paste("socks5://demo@proxy.example.test:8000")
        expect(p.locator("#proxy-scheme")).to_have_value("socks5")
        expect(p.locator("#proxy-host")).to_have_value("proxy.example.test")
        expect(p.locator("#proxy-port")).to_have_value("8000")
        expect(p.locator("#proxy-username")).to_have_value("demo")
        expect(p.locator("#proxy-password")).to_have_value("")
        assert call_count(p,"save_profile")==0 and call_count(p,"connect")==0
        button(p,"save-profile").click()
        expect(p.locator("#unsaved")).to_be_hidden()
        assert p.evaluate("window.__fixture.state().profile.hasPassword") is False
        assert p.evaluate("window.__fixture.state().profile.username") == "demo"
        assert call_count(p,"save_profile")==1 and call_count(p,"connect")==0
        paste("socks5://[2001:db8::1]:1080")
        expect(p.locator("#proxy-host")).to_have_value("2001:db8::1")
        expect(p.locator("#proxy-port")).to_have_value("1080")
        assert call_count(p,"save_profile")==1 and call_count(p,"connect")==0
        button(p,"connection-action").click()
        expect(p.locator("#state-code")).to_have_text("ON")
        expect(p.locator("#profile-endpoint")).to_have_text("SOCKS5 · [2001:db8::1]:1080")
        expect(p.locator("#profile-fields")).to_be_hidden()
        ctx.close()

        # Named profiles: explicit create, quick switch, dirty cancel/confirm,
        # rename/delete and one-profile guard. Password from one profile never seeds another.
        ctx,p=context_page()
        selector=p.locator("#profile-selector")
        expect(selector).to_be_visible()
        expect(selector).to_have_value("default")
        selector.select_option("__new_profile__")
        expect(p.locator("#profile-name-dialog")).to_be_visible()
        p.locator("#profile-name-input").fill("Работа")
        p.locator("#profile-name-input").press("Enter")
        expect(selector).to_have_value("fixture-profile-2")
        expect(p.locator("#proxy-host")).to_have_value("")
        expect(p.locator("#proxy-password")).to_have_value("")
        assert call_count(p,"create_profile")==1 and call_count(p,"connect")==0
        p.locator("#proxy-host").fill("work.example.test")
        p.locator("#proxy-username").fill("worker")
        p.locator("#proxy-password").fill("mock-work-pass")
        button(p,"save-profile").click()
        expect(p.locator("#unsaved")).to_be_hidden()
        p.locator("#proxy-host").fill("draft.example.test")
        selector.select_option("default")
        expect(p.locator("#confirmation")).to_be_visible()
        dismiss_confirmation(p)
        expect(selector).to_have_value("fixture-profile-2")
        expect(p.locator("#proxy-host")).to_have_value("draft.example.test")
        assert call_count(p,"select_profile")==0
        selector.select_option("default")
        p.locator("#confirmation-confirm").click()
        expect(selector).to_have_value("default")
        expect(p.locator("#proxy-host")).to_have_value("proxy.example.test")
        expect(p.locator("#proxy-password")).to_have_value("")
        expect(p.locator("#proxy-password")).to_have_attribute("placeholder","Пароль сохранён")
        open_management(p)
        expect(p.locator("#profile-management")).to_be_visible()
        button(p,"rename-profile-action").click()
        expect(p.locator("#profile-name-dialog")).to_be_visible()
        p.locator("#profile-name-input").fill("Личный")
        button(p,"profile-name-confirm").click()
        expect(selector.locator("option:checked")).to_have_text("Личный")
        assert call_count(p,"rename_profile")==1
        p.screenshot(path=str(OUT/"10-profiles.png"),full_page=True,animations="disabled")
        # Comparison is explicit, off-only, reports per-profile results and never switches.
        assert call_count(p,"compare_profiles")==0
        open_management(p)
        p.screenshot(path=str(OUT/"12-profile-menu.png"),full_page=True,animations="disabled")
        button(p,"compare-profiles-action").click()
        expect(p.locator("#comparison-dialog")).to_be_visible()
        assert not p.locator("#comparison-speed").is_checked()
        button(p,"run-comparison").click()
        expect(p.locator("#comparison-progress")).to_have_text("Проверено: 2")
        expect(p.locator("#comparison-results")).to_contain_text("Личный")
        expect(p.locator("#comparison-results")).to_contain_text("Недоступен")
        assert "Мбит/с" not in p.locator("#comparison-results").inner_text()
        assert call_count(p,"compare_profiles")==1
        expect(p.locator("#comparison-sort")).to_have_value("latency")
        p.locator("#comparison-sort").select_option("name")
        assert call_count(p,"compare_profiles")==1
        p.locator("#comparison-speed").check()
        button(p,"run-comparison").click()
        expect(p.locator("#comparison-results")).to_contain_text("22,5 Мбит/с")
        p.screenshot(path=str(OUT/"13-comparison.png"),full_page=True,animations="disabled")
        button(p,"run-comparison").click()
        expect(button(p,"cancel-comparison")).to_be_visible()
        button(p,"cancel-comparison").click()
        expect(p.locator("#comparison-progress")).to_contain_text("Проверка остановлена")
        assert call_count(p,"cancel_speed_test")==1
        assert call_count(p,"connect")==0 and selector.input_value()=="default"
        button(p,"close-comparison").click()
        # Export discards draft only after explicit confirmation; file dialog belongs to core.
        p.locator("#proxy-host").fill("unsaved-export.example.test")
        open_management(p)
        button(p,"export-profiles-action").click()
        expect(p.locator("#confirmation")).to_be_visible()
        dismiss_confirmation(p)
        expect(p.locator("#proxy-host")).to_have_value("unsaved-export.example.test")
        assert call_count(p,"export_profiles")==0
        open_management(p)
        button(p,"export-profiles-action").click()
        button(p,"confirmation-confirm").click()
        expect(p.locator("#profile-feedback")).to_contain_text("Экспорт выполнен")
        expect(p.locator("#proxy-host")).to_have_value("proxy.example.test")
        assert call_count(p,"export_profiles")==1
        assert p.evaluate("window.__fixture.calls.filter(x=>x.command==='export_profiles')[0].args") == {}
        selector.select_option("fixture-profile-2")
        expect(selector).to_have_value("fixture-profile-2")
        expect(p.locator("#proxy-host")).to_have_value("work.example.test")
        open_management(p)
        button(p,"delete-profile-action").click()
        expect(p.locator("#confirmation")).to_be_visible()
        p.locator("#confirmation-confirm").click()
        expect(selector).to_have_value("default")
        assert call_count(p,"delete_profile")==1 and call_count(p,"connect")==0
        open_management(p)
        expect(button(p,"delete-profile-action")).to_be_disabled()
        p.locator("#profile-management button[value='cancel']").click()
        # Import append-only, no login/password or selection change. Cancel is harmless.
        open_management(p)
        button(p,"import-profiles-action").click()
        expect(p.locator("#confirmation")).to_be_visible()
        dismiss_confirmation(p)
        assert call_count(p,"import_profiles")==0
        open_management(p)
        button(p,"import-profiles-action").click()
        button(p,"confirmation-confirm").click()
        expect(p.locator("#profile-feedback")).to_contain_text("Профили добавлены")
        expect(selector).to_have_value("default")
        selector.select_option("fixture-profile-3")
        expect(p.locator("#proxy-host")).to_have_value("imported.example.test")
        expect(p.locator("#proxy-username")).to_have_value("")
        expect(p.locator("#proxy-password")).to_have_value("")
        assert call_count(p,"import_profiles")==1 and call_count(p,"connect")==0
        # Explicit autostart only, default off, no gateway start.
        assert call_count(p,"set_autostart")==0
        button(p,"settings-button").click()
        expect(p.locator("#settings-dialog")).to_be_visible()
        toggle=p.locator("#autostart-toggle")
        assert not toggle.is_checked()
        toggle.check()
        p.wait_for_function("() => window.__fixture.state().status.autostart === true")
        expect(toggle).to_be_enabled()
        expect(p.locator("#autostart-mode")).to_be_visible()
        expect(p.locator("#autostart-mode")).to_have_value("tray")
        p.locator("#autostart-mode").select_option("window")
        p.wait_for_function("() => window.__fixture.state().status.autostartMode === 'window'")
        expect(toggle).to_be_enabled()
        p.screenshot(path=str(OUT/"11-autostart.png"),full_page=True,animations="disabled")
        toggle.uncheck()
        p.wait_for_function("() => window.__fixture.state().status.autostart === false")
        assert call_count(p,"set_autostart")==2 and call_count(p,"connect")==0
        expect(p.locator("#autostart-mode")).to_be_hidden()
        assert p.evaluate("window.__fixture.state().status.autostartMode")=="window"
        # Theme override, persistence, system follow; only nonsecret enum key is stored.
        p.locator("#theme-select").select_option("dark")
        assert p.evaluate("document.documentElement.dataset.theme")=="dark"
        assert p.evaluate("getComputedStyle(document.documentElement).colorScheme")=="dark"
        assert p.evaluate("Object.keys(localStorage)")==["no-proxy-no-party.theme"]
        p.wait_for_function("!document.documentElement.classList.contains('theme-changing')")
        p.screenshot(path=str(OUT/"15-settings-dark.png"),full_page=True,animations="disabled")
        p.locator("#settings-dialog button[value='close']").click()
        p.reload(wait_until="domcontentloaded")
        expect(p.locator("#state-code")).to_have_text("OFF")
        assert p.evaluate("document.documentElement.dataset.theme")=="dark"
        button(p,"settings-button").click()
        p.locator("#theme-select").select_option("light")
        p.emulate_media(color_scheme="dark")
        assert p.evaluate("getComputedStyle(document.documentElement).colorScheme")=="light"
        p.locator("#theme-select").select_option("system")
        assert p.evaluate("getComputedStyle(document.documentElement).colorScheme")=="dark"
        p.emulate_media(color_scheme="light")
        assert p.evaluate("getComputedStyle(document.documentElement).colorScheme")=="light"
        # Gear contains only global preferences, local actions are near their respective sections.
        for id in ("profile-menu","test-proxy","history-button","apps-details-button","help-catalog"):
            assert p.locator("#settings-dialog #"+id).count()==0
        p.locator("#settings-dialog button[value='close']").click()
        button(p,"apps-details-button").click()
        expect(p.locator("#apps-details-dialog")).to_be_visible()
        expect(p.locator("#apps-details-list")).to_contain_text("Версия 1.2.3")
        expect(p.locator("#apps-details-list")).to_contain_text("Системная блокировка не применяется")
        p.locator("#apps-details-dialog button[value='close']").click()
        button(p,"help-catalog").click()
        expect(p.locator("#help-dialog")).to_be_visible();expect(p.locator("#help-topic-field")).to_be_visible()
        expect(p.locator("#help-article-title")).not_to_have_text("")
        p.locator("#help-dialog button[value='close']").click()
        button(p,"verify-protection").click()
        expect(button(p,"verify-protection")).to_be_enabled()
        button(p,"history-button").click()
        expect(p.locator("#history-list")).to_contain_text("Защита")
        assert "proxy.example.test" not in p.locator("#history-dialog").inner_text()
        button(p,"clear-history").click();expect(p.locator("#confirmation")).to_be_visible()
        dismiss_confirmation(p);expect(p.locator("#history-list")).to_be_visible()
        p.evaluate("window.__fixture.failNext('clear_history')")
        button(p,"clear-history").click();button(p,"confirmation-confirm").click()
        expect(p.locator("#history-error-help")).to_be_visible()
        button(p,"history-error-help").click();expect(p.locator("#help-dialog")).to_be_visible()
        p.locator("#help-dialog button[value='close']").click()
        button(p,"clear-history").click();button(p,"confirmation-confirm").click()
        expect(p.locator("#history-empty")).to_be_visible()
        p.locator("#history-dialog button[value='close']").click()
        # Auto-discovery: a missing application is visibly unavailable, no broken shortcut.
        p.evaluate("window.__fixture.setStatus({appAvailability:{chatgpt:false,antigravity:true,chrome:true}})")
        expect(p.locator("[data-app-note='chatgpt']")).to_have_text("Не найдено",timeout=5000)
        expect(p.locator("[data-shortcut='chatgpt']")).to_be_disabled()
        assert p.locator("[data-shortcut='chrome']").is_enabled()
        ctx.close()

        # Secondary dialogs must also reflow in the narrow and 200%-zoom equivalents.
        for width,height in [(440,510),(320,568),(280,320)]:
            ctx,p=context_page(width,height)
            def dialog_geometry(id):
                d=p.locator("#"+id)
                g=d.evaluate("node=>({width:node.clientWidth,scrollWidth:node.scrollWidth,rect:node.getBoundingClientRect().toJSON()})")
                assert g["scrollWidth"] <= g["width"]+1,(id,width,g)
                assert g["rect"]["left"]>=-1 and g["rect"]["right"]<=width+1,(id,width,g)
            open_management(p);dialog_geometry("profile-management")
            button(p,"compare-profiles-action").click();dialog_geometry("comparison-dialog")
            button(p,"run-comparison").click()
            expect(p.locator("#comparison-results")).to_be_visible(timeout=5000)
            dialog_geometry("comparison-dialog")
            button(p,"close-comparison").click()
            p.locator("#proxy-host").fill("draft.example.test")
            open_management(p)
            button(p,"export-profiles-action").click()
            expect(p.locator("#confirmation")).to_be_visible();dialog_geometry("confirmation")
            dismiss_confirmation(p)
            ctx.close()

        # Reading the report never authorizes modifying legacy rules or closing any apps.
        ctx,p=context_page(560,720)
        p.evaluate("window.__fixture.setStatus({helpTopic:'legacy_proxygateway',hasError:true,message:'Найден прежний ProxyGateway',firewall:'Прежний ProxyGateway',legacyMigration:{present:true,eligible:false,checked:false,reason:'',blockers:[]}})")
        expect(p.locator("#legacy-panel")).to_be_visible(timeout=5000)
        expect(button(p,"check-legacy-migration")).to_have_text("Проверить совместимость")
        button(p,"check-legacy-migration").click();expect(p.locator("#legacy-reason")).to_contain_text("Прежние правила")
        p.evaluate("window.__fixture.setStatus({blocker:{name:'Legacy Proxy.exe',pid:731,unverified:false},hasError:true,errorCode:'app_running'})")
        expect(p.locator("#notice")).to_contain_text("Мешает процесс Legacy Proxy.exe (PID 731)",timeout=5000)
        p.evaluate("window.__fixture.setStatus({blocker:null,hasError:false,errorCode:null})")
        p.locator("#legacy-details summary").click();expect(p.locator("#legacy-blockers")).to_contain_text("Не подтверждён владелец")
        assert call_count(p,"check_legacy_migration")==1 and call_count(p,"setup_protection")==0
        assert not p.get_by_role("button",name="Перенести защиту",exact=True).count()
        p.locator("#legacy-panel [data-help='legacy_proxygateway']").click();expect(p.locator("#help-dialog")).to_be_visible()
        expect(p.locator("#help-article-title")).to_have_text("Прежний ProxyGateway (fixture)")
        expect(p.locator("#help-topic-field")).to_be_hidden()
        p.screenshot(path=str(OUT/"17-legacy-help.png"),full_page=True,animations="disabled")
        p.keyboard.press("Escape")
        expect(button(p,"connection-action")).to_be_disabled()
        button(p,"adopt-protection").click()
        expect(p.locator("#confirmation-text")).to_contain_text("ChatGPT")
        dismiss_confirmation(p)
        assert call_count(p,"adopt_protection")==0
        button(p,"adopt-protection").click()
        p.locator("#confirmation-confirm").click()
        expect(p.locator("#legacy-panel")).to_be_hidden()
        expect(button(p,"connection-action")).to_be_enabled()
        expect(p.locator("#state-code")).to_have_text("OFF")
        assert call_count(p,"adopt_protection")==1 and call_count(p,"connect")==0
        ctx.close()

        # Exercise both sides of responsive breakpoints with real control bounds.
        ctx,p=context_page(699,570)
        for width,height in [(699,570),(700,570),(700,571),(899,570),(900,570),
                             (425,510),(426,510),(355,400),(356,400),(320,568),(280,320)]:
            p.set_viewport_size({"width":width,"height":height})
            p.evaluate("window.scrollTo(0,0)")
            results[f"boundary-{width}x{height}-off"]=check_geometry(p,"breakpoint OFF")
        p.evaluate("window.__fixture.setStatus({connected:true,gateway:'Работает'})")
        expect(p.locator("#state-code")).to_have_text("ON",timeout=5000)
        for width,height in [(699,570),(700,570),(700,571),(899,570),(900,570),(425,510),(426,510),(355,400),(356,400)]:
            p.set_viewport_size({"width":width,"height":height})
            p.evaluate("window.scrollTo(0,0)")
            results[f"boundary-{width}x{height}-on"]=check_geometry(p,"breakpoint ON")
        ctx.close()

        # Text resizing and WCAG text spacing are separate from DPI and reflow.
        for mode in ("text-200", "text-spacing"):
            ctx,p=context_page(560,720)
            if mode=="text-200":
                sizes=p.evaluate("""() => {const root=document.documentElement;
                  const before=parseFloat(getComputedStyle(root).fontSize);root.style.fontSize='200%';
                  return [before,parseFloat(getComputedStyle(root).fontSize)];}""")
                assert sizes[1]>=sizes[0]*2-0.1,sizes
            else:
                p.evaluate("""() => {for(const e of document.querySelectorAll('body *')) {
                  e.style.lineHeight='1.5';e.style.letterSpacing='.12em';e.style.wordSpacing='.16em';
                  if(e.tagName==='P')e.style.marginBottom='2em';
                }}""")
            results[mode]=check_geometry(p,mode)
            for selector in ("#connection-action","#profile-selector","#proxy-host","#proxy-port",
                             "#test-proxy","#history-button","#apps-details-button","[data-shortcut='antigravity']"):
                q=p.locator(selector);expect(q).to_be_visible();q.scroll_into_view_if_needed()
                r=q.bounding_box()
                assert r and r["x"]>=-1 and r["x"]+r["width"]<=561 and r["y"]>=-1 and r["y"]+r["height"]<=721,(mode,selector,r)
            ctx.close()

        # Real responsive desktop widths: no clipped controls in standard wide-short states.
        for width,height in [(1024,510),(1024,700),(800,500),(720,480),(560,720),(440,510),(360,400)]:
            for dpr in [1,1.25,1.5]:
                for color in ["light","dark"]:
                    ctx,p=context_page(width,height,dpr,color)
                    key=f"layout-{width}x{height}-{dpr}-{color}"
                    def app_layout(state, require_all):
                        p.evaluate("window.scrollTo(0,0)")
                        g=p.evaluate("""() => {
                          const rect=s=>document.querySelector(s).getBoundingClientRect();const cv=document.documentElement.clientWidth;
                          const controls=[...document.querySelectorAll('#connection-action,#settings-button,#help-catalog,#verify-protection,#setup-protection,#profile-selector,#profile-disclosure,#proxy-scheme,#proxy-host,#proxy-port,#proxy-username,#proxy-password,#save-profile,#test-proxy,#profile-menu,#history-button,#check-connection-info,#apps-details-button,[data-launch],[data-shortcut]')].filter(e=>e.getClientRects().length && getComputedStyle(e).visibility!=='hidden').map(e=>({id:e.id||e.dataset.launch||e.dataset.shortcut,top:e.getBoundingClientRect().top,bottom:e.getBoundingClientRect().bottom,left:e.getBoundingClientRect().left,right:e.getBoundingClientRect().right}));
                          return {clientWidth:cv,scrollWidth:document.documentElement.scrollWidth,scrollHeight:document.documentElement.scrollHeight,viewport:innerHeight,connection:rect('.connection').toJSON(),proxy:rect('.proxy-section').toJSON(),apps:rect('.applications').toJSON(),controls};
                        }""")
                        assert g["scrollWidth"]<=g["clientWidth"]+1,(key,state,g)
                        if state.startswith("on"):
                            centers=[x["top"]+(x["bottom"]-x["top"])/2 for x in g["controls"] if x["id"] in ("profile-selector","connection-action")]
                            assert len(centers)==2 and abs(centers[0]-centers[1])<=1,(key,state,"misaligned profile",centers)
                        assert g["controls"] and all(x["bottom"]>x["top"] and x["right"]>x["left"] and x["left"]>=-1 and x["right"]<=g["clientWidth"]+1 for x in g["controls"]),(key,state,g)
                        if width>=700:
                            if state.startswith("on"):
                                assert g["apps"]["right"]<=g["connection"]["left"] and abs(g["apps"]["top"]-g["connection"]["top"])<3,(key,state,g)
                                assert abs(g["proxy"]["left"]-g["connection"]["left"])<3,(key,state,g)
                            else:
                                assert g["proxy"]["left"]>=g["connection"]["right"] and abs(g["proxy"]["top"]-g["connection"]["top"])<3,(key,state,g)
                                assert abs(g["apps"]["left"]-g["connection"]["left"])<3,(key,state,g)
                        if require_all:assert all(x["bottom"]<=height+1 for x in g["controls"]),(key,state,g)
                        results[f"{key}-{state}"]={"height":g["scrollHeight"],"lastControl":max(x["bottom"] for x in g["controls"]),"columns":2 if width>=700 else 1}
                    app_layout("off",width>=700)
                    if dpr==1 and color=="light":p.screenshot(path=str(OUT/f"responsive-{width}x{height}-off.png"),animations="disabled")
                    p.evaluate("""window.__fixture.setStatus({connected:true,canLaunch:true,canLaunchChrome:true,protectionConfigured:true,chatReady:true,antiReady:true,gateway:'Работает',firewall:'Подтверждена',message:'Подключено',connectionInfo:{ip:'203.0.113.42',country:'Test Country',provider:'Synthetic Network',asn:'AS64512',dataCenter:null,checkedAt:1},diagnostics:{latencyMs:175,authStatus:'Успешна',message:'Прокси доступен',speedMbps:12.3}})""")
                    expect(p.locator("#state-code")).to_have_text("ON",timeout=5000)
                    expect(p.locator("#profile-fields")).to_be_hidden()
                    app_layout("on",width>=700)
                    if dpr==1:p.screenshot(path=str(OUT/f"responsive-{width}x{height}-on-{color}.png"),animations="disabled")
                    open_connected_parameters(p)
                    app_layout("on-expanded",False)
                    close_connected_parameters(p)
                    p.evaluate("""window.__fixture.setStatus({connected:false,canLaunch:false,canLaunchChrome:false,hasError:true,helpTopic:'network',message:'C:\\Users\\SYNTHETIC_PERSON\\private 192.0.2.99 777 local rules',connectionInfo:null})""")
                    expect(p.locator("#state-text")).to_have_text("Отключено",timeout=5000)
                    expect(p.locator("#notice")).to_have_text("Прокси недоступен")
                    app_layout("error",width>=700)
                    p.evaluate("""window.__fixture.setStatus({helpTopic:'legacy_proxygateway',hasError:true,firewall:'ProxyGateway',legacyMigration:{present:true,eligible:false,checked:true,reason:'SYNTHETIC_PERSON 192.0.2.99 777',blockers:['Работает процесс SYNTHETIC_PERSON 192.0.2.99','Не подтверждён владелец 777 C:\\Users\\SYNTHETIC_PERSON']}})""")
                    expect(p.locator("#legacy-panel")).to_be_visible(timeout=5000)
                    p.locator("#legacy-details summary").click()
                    expect(p.locator("#legacy-blockers")).to_contain_text("Не подтверждён владелец")
                    body=p.locator("body").inner_text()
                    assert all(x not in body for x in ["SYNTHETIC_PERSON","192.0.2.99","777"]),body
                    app_layout("legacy-expanded",False)
                    # Even with expanded blockers and a very short window, bottom controls remain reachable.
                    last=p.locator("[data-shortcut='antigravity']");last.focus()
                    assert p.evaluate("document.querySelector('[data-shortcut=antigravity]').getBoundingClientRect().bottom<=innerHeight+1")
                    if dpr==1 and color=="light":p.screenshot(path=str(OUT/f"responsive-{width}x{height}-legacy.png"),animations="disabled")
                    ctx.close()

        # Direct browser access without Tauri must never behave like a live app.
        ctx,p=context_page(fixture=False)
        expect(p.locator("#state-text")).to_contain_text("Нет связи")
        assert p.locator("[data-launch]:disabled").count()==3
        assert p.locator("#connection-action").is_disabled()
        assert p.locator("#proxy-host").is_disabled()
        ctx.close()

        browser.close()
        assert not errors, errors
    (OUT/"results.json").write_text(json.dumps({"result":"PASS","geometry":results,"page_errors":errors},ensure_ascii=False,indent=2),encoding="utf-8")
    print("PASS: all v1.0.3 UI fixtures: auth/paste/validation, connection and launch/shortcut x3, protection, legacy/transition/cancel/help, per-app status/logos, profiles/compare-sort/cancel/import/export, IP/speed, history/clear, gear, theme persistence/system follow, autostart modes, close-X ask/cancel/tray/quit, 100/125/150% DPR, 200% reflow, modal keyboard, actual CSS motion/reduced motion/forced colors, no-bridge fail-closed.")
    print(json.dumps(results,ensure_ascii=False,indent=2))
finally:
    server.shutdown()
    server.server_close()
