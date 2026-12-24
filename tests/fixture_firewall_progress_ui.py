"""Exercise the real Verify button with a gated synthetic Tauri bridge. No native IPC."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from playwright.sync_api import sync_playwright, expect
import argparse

ROOT = Path(__file__).resolve().parents[1]
CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
MOCK = r"""
(() => {
  const s = {status:{message:"",busy:false,connected:false,canLaunch:false,hasError:false,
    protectionConfigured:false,protectionSessionReady:false,protectionCheckedAt:null,protectionCheckInterval:"weekly",protectionNextCheckAt:null,protectionCacheSaved:false,fixture:true,closeBehavior:"unset",autostartMode:"tray",
    chromeAvailability:"fixture",appAvailability:{chatgpt:true,antigravity:true,chrome:true},
    diagnostics:{},appProtection:{},history:[],legacyMigration:{present:false}},
    profile:{scheme:"http",host:"",port:8080,username:"",password:"",hasPassword:false},
    profiles:[{id:"default",name:"Основной",selected:true}],selectedProfileId:"default"};
  let done, late, holdNext=false, unavailable=false, reads=0, verifications=0, launches=0;
  window.testProgress={
    stage(p){s.status.protectionProgress=p;},
    patch(p){Object.assign(s.status,p);if(!("protectionSessionReady" in p) && (p.protectionVerdictStale===true || p.legacyMigration?.present))s.status.protectionSessionReady=false;},
    startupProgress(p){s.status.protectionProgress=p; s.status.busy=!!p;},
    hold(){holdNext=true;},
    held(){return !!late;},
    release(){late();late=null;},
    finish(ok){done(ok);},
    lost(v){unavailable=v;},
    reads(){return reads;},
    calls(){return [verifications,launches];}
  };
  window.__TAURI__={core:{async invoke(name){
    if(name==="get_window_size")return "normal";
    if(name==="get_help")return [];
    if(name==="set_protection_check_interval"){s.status.protectionCheckInterval=arguments[1]?.interval??"weekly";s.status.protectionNextCheckAt=s.status.protectionCheckInterval==="startup"?null:s.status.protectionCheckedAt+(s.status.protectionCheckInterval==="daily"?86400:604800);return structuredClone(s);}
    if(name==="get_state"){
      ++reads;if(unavailable)throw Error("fixture IPC unavailable");
      const copy=structuredClone(s);
      if(holdNext){holdNext=false;await new Promise(r=>late=r);}
      return copy;
    }
    if(name==="verify_protection")++verifications;
    else if(name==="launch_app")++launches;
    else throw Error("unexpected command "+name);
    Object.assign(s.status,{busy:true,hasError:false,message:"",protectionProgress:{phase:"collect",checked:0,total:0},protectionIssue:null,protectionDiagnostic:null,errorCode:null,helpTopic:null});
    const ok=await new Promise(r=>done=r);
    Object.assign(s.status,{busy:false,protectionConfigured:ok,hasError:!ok,protectionProgress:null,
      message:ok?"Проверка завершена.":"Проверка не завершена.",protectionIssue:ok?null:"timeout",
      protectionDiagnostic:ok?null:{phase:"inspect",store:null,reason:"timeout"},protectionVerdictStale:!ok,protectionSessionReady:ok&&!s.status.legacyMigration?.present,protectionCheckedAt:1770000000,protectionCheckInterval:s.status.protectionCheckInterval,protectionNextCheckAt:ok?1770604800:null,protectionCacheSaved:ok,
      errorCode:ok?null:"firewall_unverified",helpTopic:ok?null:"protection"});
    if(!ok)throw Error("fixture timeout"); return structuredClone(s);
  }}};
})();
"""

class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *_): pass

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--evidence-dir",type=Path)
    opt=parser.parse_args()
    if opt.evidence_dir:opt.evidence_dir.mkdir(exist_ok=True,parents=True)
    server=ThreadingHTTPServer(("127.0.0.1",0),partial(Quiet,directory=str(ROOT/"frontend")))
    base="http://127.0.0.1:%s/"%server.server_port
    Thread(target=server.serve_forever,daemon=True).start()
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=str(CHROME),headless=True,args=["--no-first-run","--disable-default-apps","--disable-background-networking","--disable-extensions"])
            for width,height,theme in [(440,600,"light"),(900,540,"dark")]:
                ctx=browser.new_context(viewport={"width":width,"height":height},color_scheme=theme,permissions=[])
                ctx.route("**/*",lambda r:r.continue_() if r.request.url.startswith(base) else r.abort())
                ctx.add_init_script(MOCK); page=ctx.new_page(); errors=[]
                page.on("pageerror",lambda e:errors.append(str(e)))
                page.goto(base);verify=page.locator("#verify-protection")
                label=page.locator("#operation-status");meter=page.locator("#protection-progress")
                expect(verify).to_be_enabled()
                expect(page.locator("#connection-action")).to_be_disabled()
                expect(page.locator("#firewall")).to_have_text("Не проверена в этом сеансе")
                expect(page.locator("#protection-policy-note")).to_contain_text("Во время работы правила не проверяются автоматически.")
                early=verify.evaluate("b=>{b.click();return document.getElementById('firewall').textContent;}")
                assert early=="Проверяется…",early
                expect(label).to_have_text("Получаем правила брандмауэра…");expect(meter).to_be_hidden()
                page.evaluate("testProgress.stage({phase:'setup',checked:0,total:0})")
                expect(label).to_contain_text("настройки Windows");expect(meter).to_be_hidden()
                page.evaluate("testProgress.stage({phase:'verify',checked:7,total:28})")
                expect(label).to_have_text("Сверено правил: 7 из 28");expect(meter).to_have_js_property("value",7)
                expect(meter).to_have_js_property("max",28)
                assert not label.evaluate("e=>!!e.closest('[aria-busy=true]')")
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
                n=page.evaluate("testProgress.reads()")
                page.wait_for_function("n=>testProgress.reads()>=n+2",arg=n)
                expect(label).to_have_text("Сверено правил: 7 из 28")
                if opt.evidence_dir:page.screenshot(path=str(opt.evidence_dir/f"progress-{width}-{theme}.png"),animations="disabled")
                page.evaluate("testProgress.lost(true)")
                expect(label).to_contain_text("Нет связи");expect(meter).to_be_hidden()
                page.evaluate("testProgress.lost(false)")
                expect(label).to_have_text("Сверено правил: 7 из 28")
                page.evaluate("testProgress.finish(false)")
                expect(label).to_be_hidden();expect(meter).to_be_hidden()
                expect(page.locator("#notice")).to_contain_text("время ожидания")
                expect(verify).to_be_enabled()
                verify.click();expect(label).to_contain_text("Получаем правила")
                page.evaluate("testProgress.stage({phase:'verify',checked:19,total:28});testProgress.hold()")
                page.wait_for_function("testProgress.held()")
                page.evaluate("testProgress.finish(true)")
                expect(verify).to_be_enabled()
                verify.click();page.evaluate("testProgress.release()")
                expect(label).to_contain_text("Получаем правила")
                expect(meter).to_be_hidden()
                page.evaluate("testProgress.stage({phase:'verify',checked:29,total:28})")
                expect(label).to_have_text("Сверяем правила брандмауэра…");expect(meter).to_be_hidden()
                page.evaluate("testProgress.stage({phase:'verify',checked:28,total:28})")
                expect(label).to_have_text("Сверено правил: 28 из 28")
                expect(page.locator("#firewall")).to_have_text("Проверяется…")
                expect(verify).to_be_disabled()
                page.evaluate("testProgress.finish(true)")
                expect(verify).to_be_enabled();expect(label).to_be_hidden();expect(meter).to_be_hidden()
                expect(page.locator("#firewall")).to_have_text("Сверена")
                # Startup progress is still reported from cached IPC without a foreground UI operation.
                # An expired persisted receipt affects the NEXT startup only; idle polling
                # must not trigger a verification or turn a healthy session into an error.
                before=page.evaluate("testProgress.calls()")
                page.evaluate("testProgress.patch({protectionNextCheckAt:1,protectionSessionReady:true,protectionSignalAvailable:true,protectionSignalCheckedAt:1})")
                expect(page.locator("#protection-policy-note")).to_contain_text("При следующем запуске потребуется полная сверка")
                expect(page.locator("#protection-policy-note")).not_to_contain_text("Признаки:")
                expect(page.locator("#connection-action")).to_be_enabled()
                expect(page.locator("#notice")).to_be_hidden()
                n=page.evaluate("testProgress.reads()")
                page.wait_for_function("n=>testProgress.reads()>=n+2",arg=n)
                assert page.evaluate("testProgress.calls()")==before
                page.evaluate("testProgress.patch({protectionNextCheckAt:Math.floor(Date.now()/1000)+3600,protectionCacheSaved:false})")
                expect(page.locator("#protection-policy-note")).to_contain_text("При следующем запуске потребуется полная сверка")
                page.evaluate("testProgress.patch({protectionCacheSaved:true})")
                expect(page.locator("#protection-policy-note")).to_contain_text("Полная сверка при следующем запуске после")
                page.evaluate("testProgress.startupProgress({phase:'verify',checked:3,total:28})")
                expect(label).to_have_text("Сверено правил: 3 из 28");expect(verify).to_be_disabled()
                page.evaluate("testProgress.startupProgress(null)")
                expect(label).to_be_hidden();expect(meter).to_be_hidden();expect(verify).to_be_enabled()
                # Legacy migration failure: do not infer a stopped/broken old gateway or reaffirm new protection.
                page.evaluate("""testProgress.patch({legacyMigration:{present:true,checked:true,eligible:false,blockers:[]},
                  protectionConfigured:true,hasError:true,protectionIssue:'persistent',errorCode:'firewall_unverified',helpTopic:'protection',
                  protectionDiagnostic:{phase:'post_verify',store:'persistent',reason:'missing'},rulesMayRemain:true,
                  message:'Обобщённая ошибка теста'})""")
                note=page.locator("#notice")
                expect(page.locator("#gateway")).to_have_text("Выключен")
                expect(page.locator("#firewall")).to_have_text("Прежняя; новая не подтверждена")
                expect(note).to_contain_text("Проверка после настройки: PersistentStore")
                expect(note).to_contain_text("Отсутствует ожидаемое правило.")
                expect(note).to_contain_text("Часть новых правил могла сохраниться")
                if opt.evidence_dir:page.screenshot(path=str(opt.evidence_dir/f"diagnostic-{width}-{theme}.png"),animations="disabled")
                page.evaluate("""testProgress.patch({protectionDiagnostic:{phase:'inspect',store:'active',reason:'query_failed'},
                  protectionIssue:'windows',rulesMayRemain:false})""")
                expect(note).to_contain_text("Проверка правил: ActiveStore")
                expect(note).to_contain_text("Не удалось получить сведения от брандмауэра Windows.")
                expect(note).to_contain_text("Повторите проверку без изменения правил.")
                expect(note).not_to_contain_text("Отсутствует ожидаемое правило.")
                page.evaluate("""testProgress.patch({protectionDiagnostic:{phase:'setup',store:null,reason:'runtime'}})""")
                expect(note).to_contain_text("Настройка Windows: Внутренняя ошибка проверки Windows.")
                expect(note).not_to_contain_text("ActiveStore")
                page.evaluate("""testProgress.patch({protectionDiagnostic:{phase:'setup',store:'PRIVATE_FILE',reason:'constructor'}})""")
                expect(note).not_to_contain_text("Внутренняя ошибка проверки Windows.")
                expect(note).not_to_contain_text("PRIVATE_FILE")
                expect(note).not_to_contain_text("constructor")
                page.evaluate("""testProgress.patch({protectionDiagnostic:{phase:'setup',store:'persistent',reason:'mismatch'},protectionIssue:'persistent'})""")
                expect(note).to_contain_text("Параметры правила не совпадают с ожидаемыми.")
                verify.click()
                expect(label).to_contain_text("Получаем правила")
                expect(note).to_be_hidden()
                page.evaluate("testProgress.finish(false)")
                expect(note).to_contain_text("время ожидания")
                expect(note).to_contain_text("Windows не ответила за отведённое время.")
                expect(note).not_to_contain_text("Параметры правила не совпадают")
                # An unrelated successful action cannot make a stale protection verdict become valid.
                page.evaluate("""testProgress.patch({legacyMigration:{present:false},hasError:false,errorCode:null,helpTopic:null,
                  protectionIssue:null,protectionDiagnostic:null,protectionVerdictStale:true,protectionConfigured:true,message:'Профиль сохранён'})""")
                expect(page.locator("#firewall")).to_have_text("Не подтверждена")
                expect(note).not_to_contain_text("время ожидания")
                verify.click();expect(label).to_contain_text("Получаем правила")
                page.evaluate("testProgress.patch({legacyMigration:{present:false}});testProgress.finish(true)")
                expect(page.locator("#firewall")).to_have_text("Сверена")
                expect(note).to_be_hidden()
                expect(page.locator("#connection-action")).to_be_enabled()
                expect(page.locator("#protection-policy-note")).to_contain_text("Полная сверка:")
                expect(page.locator("#protection-policy-note")).to_contain_text("при следующем запуске",ignore_case=True)
                expect(page.locator("#protection-policy-note")).to_contain_text("Во время работы правила не проверяются автоматически.")
                expect(page.locator("#protection-policy-note")).not_to_contain_text("Признаки:")
                page.locator("#settings-button").click()
                interval=page.locator("#protection-check-interval")
                expect(interval).to_have_value("weekly")
                assert interval.locator("option").all_text_contents()==["При каждом запуске","После 24 часов","После 7 дней"]
                interval.select_option("daily");expect(interval).to_have_value("daily");expect(interval).to_be_enabled()
                interval.select_option("startup");expect(interval).to_have_value("startup");expect(interval).to_be_enabled()
                interval.select_option("weekly");expect(interval).to_have_value("weekly");expect(interval).to_be_enabled()
                page.keyboard.press("Escape")
                # Protection timings use explicit duration wording, not network-latency wording.
                page.evaluate("""testProgress.patch({history:[{kind:'protection',checkedAt:1770000000,ok:true,latencyMs:1234,speedMbps:null,code:null}]})""")
                page.wait_for_function("() => document.querySelectorAll('.history-item').length===1")
                page.locator("#history-button").click()
                expect(page.locator(".history-meta")).to_contain_text("Сверка: 1,23 с")
                page.keyboard.press("Escape")
                # Frontend polls only cached IPC state while the combined final launch is running.
                page.evaluate("""testProgress.patch({connected:true,canLaunch:true,chatReady:true,antiReady:true})""")
                launch=page.locator('[data-launch="chatgpt"]')
                expect(launch).to_be_enabled()
                before=page.evaluate("testProgress.calls()")
                launch.click();expect(label).to_have_text("Получаем правила брандмауэра…")
                page.evaluate("testProgress.stage({phase:'verify',checked:1,total:28})")
                expect(label).to_have_text("Сверено правил: 1 из 28")
                n=page.evaluate("testProgress.reads()")
                page.wait_for_function("n=>testProgress.reads()>=n+2",arg=n)
                assert page.evaluate("testProgress.calls()")==[before[0],before[1]+1]
                page.evaluate("testProgress.finish(true)")
                expect(label).to_be_hidden();expect(launch).to_be_enabled()
                page.evaluate("""testProgress.patch({connected:false,canLaunch:false,hasError:true,protectionConfigured:false,
                  protectionVerdictStale:true,protectionIssue:'protection_lost',errorCode:'firewall_unverified',helpTopic:'protection'})""")
                expect(note).to_contain_text("Защита ранее проверенных приложений не подтверждена.")
                expect(note).to_contain_text("Запуск отменён; собственный шлюз выключен.")
                expect(page.locator("#gateway")).to_have_text("Выключен")
                expect(launch).to_be_disabled()
                assert not errors,errors
                print(f"PASS {width}x{height} {theme}: phases, counts, stalled polls, IPC, timeout, stale generation, invalid counts, finalization")
                ctx.close()
            browser.close()
    finally:server.shutdown();server.server_close()

if __name__=="__main__":main()
