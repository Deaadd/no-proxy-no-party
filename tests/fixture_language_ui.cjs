const fs=require("node:fs"),path=require("node:path"),assert=require("node:assert/strict");
const { chromium }=require(process.argv[2]||"playwright");
const root=path.resolve(__dirname,".."),frontend=path.join(root,"frontend");
const text=fs.readFileSync(path.join(__dirname,"ui_smoke.py"),"utf8");
const mock=/^MOCK = r"""\r?\n([\s\S]*?)\r?\n"""$/m.exec(text)?.[1];assert.ok(mock);
const allowed=new Set(["index.html","favicon.png","theme.js","app.js","session.js","app.css","dialogs.css","i18n.js","i18n-static.js","i18n-help.js","icons/chrome.png","icons/antigravity.png","icons/chatgpt.png","icons/app-generic.svg"]);
const custom="custom-"+"a".repeat(32);
function synthetic(id,seedLanguage){
 let language=seedLanguage,autoConnect=false,cancelShortcut=true,showCustom=false;
 const original=window.__TAURI__.core.invoke;
 const state=()=>({appRegistryValid:true,appMenu:["chrome","chatgpt","antigravity",id].map((app,position)=>({id:app,visible:app!==id||showCustom,position,runningState:app==="chatgpt"||app===id?"running":"stopped"})),
 customApps:[{id,name:"Приложение",exeName:"demo.exe",mode:"proxy",strategy:"environment",installed:true,protectionState:"unprotected",iconData:null,visible:showCustom,canLaunch:true}]});
 const next=(snapshot=window.__fixture.state())=>({...snapshot,status:{...snapshot.status,language,autoConnect},...state()});
 window.__TAURI__.core.invoke=async(command,args={})=>{
   if(command==="get_help")throw "No fixture backend catalog; exercise local fallback.";
   if(["set_language","set_auto_connect","set_app_visibility","create_custom_app_shortcut"].includes(command)){
     window.__fixture.calls.push({command,args:JSON.parse(JSON.stringify(args))});
     if(command==="set_language")language=args.language;
     else if(command==="set_auto_connect")autoConnect=args.enabled;
     else if(command==="set_app_visibility")showCustom=args.visible;
     else if(command==="create_custom_app_shortcut")window.__fixture.setStatus({hasError:false,message:cancelShortcut?(language==="en"?"Shortcut creation canceled.":"Создание ярлыка отменено."):language==="en"?"Shortcut created with the manager icon: the original icon is unavailable.":"Ярлык создан с иконкой менеджера: исходная иконка недоступна."});
     return next();
   }
   const result=await original(command,args);
   return result&&typeof result==="object"&&result.status?next(result):result;
 };
 window.__languageFixture={setShortcutCancel(value){cancelShortcut=value;},language:()=>language};
}
(async()=>{
const browser=await chromium.launch({executablePath:"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",headless:true,chromiumSandbox:true,args:["--disable-background-networking","--disable-component-update"]});
try{for(const [width,height,colorScheme] of [[420,540,"light"],[900,540,"dark"]]){
 const c=await browser.newContext({viewport:{width,height},colorScheme,serviceWorkers:"block"}),p=await c.newPage(),errs=[],foreign=[];
 await p.route("**/*",route=>{const url=new URL(route.request().url()),file=url.pathname.slice(1)||"index.html";if(url.origin!=="http://127.0.0.1:39125"||!allowed.has(file)){foreign.push(url.origin+url.pathname);return route.abort();}return route.fulfill({path:path.join(frontend,file)});});
 p.on("pageerror",err=>errs.push(String(err)));
 await p.addInitScript({content:mock+";("+synthetic.toString()+")("+JSON.stringify(custom)+',"ru");'});
 await p.goto("http://127.0.0.1:39125/index.html");
 await p.waitForFunction(()=>document.querySelector("#state-code").textContent==="OFF");
 const settings=p.locator("#settings-dialog"),language=p.locator("#language-select"),startup=p.locator("#autostart-toggle"),auto=p.locator("#autoconnect-toggle");
 await p.locator("#settings-button").click();await settings.waitFor({state:"visible"});
 assert.equal(await language.inputValue(),"ru");assert.equal(await auto.isChecked(),false);
 await language.selectOption("en");await p.waitForFunction(()=>document.documentElement.lang==="en"&&!document.querySelector("#language-select").disabled);
 assert.equal(await p.locator("#settings-title").textContent(),"Settings");
 assert.equal(await startup.isChecked(),false);assert.equal(await auto.isChecked(),false);
 await auto.check();await p.waitForFunction(()=>document.querySelector("#autoconnect-toggle").checked&&!document.querySelector("#autoconnect-toggle").disabled);
 assert.equal(await startup.isChecked(),false);
 await startup.check();await p.waitForFunction(()=>document.querySelector("#autostart-toggle").checked&&!document.querySelector("#autostart-toggle").disabled);
 assert.equal(await auto.isChecked(),true);
 assert.equal(await p.evaluate(()=>window.__fixture.calls.filter(x=>x.command==="connect").length),0);
 await settings.locator("button[value=close]").click();
 assert.equal(await p.locator('[data-launch="chatgpt"]').textContent(),"Running");
 assert.equal(await p.locator('[data-launch="chatgpt"]').isEnabled(),false);
 assert.equal(await p.locator('[data-launch="chrome"]').textContent(),"Launch");
 assert.equal(await p.locator("#state-text").textContent(),"Disconnected");
 const manager=p.locator("#apps-details-dialog");
 await p.locator("#apps-details-button").click();await manager.waitFor({state:"visible"});
 const customRow=manager.locator('[data-app-menu-id="'+custom+'"]');
 assert.equal(await customRow.locator(".app-menu-name strong").textContent(),"Приложение");
 assert.equal(await customRow.locator("[data-menu-launch]").textContent(),"Running");
 assert.equal(await customRow.locator("[data-menu-launch]").isEnabled(),false);
 assert.equal(await customRow.locator("[data-menu-shortcut]").textContent(),"Shortcut");
 await customRow.locator("[data-menu-shortcut]").click();
 await p.waitForFunction(()=>window.__fixture.calls.filter(x=>x.command==="create_custom_app_shortcut").length===1&&!document.querySelector('[data-menu-shortcut="'+window.__fixture.calls.find(x=>x.command==="create_custom_app_shortcut").args.id+'"]').disabled);
 assert.equal(await customRow.locator(".app-menu-feedback").isVisible(),false);
 await p.evaluate(()=>window.__languageFixture.setShortcutCancel(false));await customRow.locator("[data-menu-shortcut]").click();
 await p.waitForFunction(()=>[...document.querySelectorAll(".app-menu-feedback")].some(e=>e.textContent==="Shortcut with default icon"));
 await manager.locator("button[value=close]").click();
 await p.locator("#help-catalog").click();await p.locator("#help-dialog").waitFor({state:"visible"});
 assert.equal(await p.locator("#help-title").textContent(),"Error reference");
 const visibleRu=await p.locator("#help-article-title,#help-article-when,#help-steps,#help-warning").allTextContents();
 assert.ok(visibleRu.every(x=>!/[а-яё]/i.test(x)),visibleRu.join(" | "));
 await p.locator("#help-dialog button[value=close]").click();
 await p.locator("#settings-button").click();await settings.waitFor({state:"visible"});
 await language.selectOption("ru");await p.waitForFunction(()=>document.documentElement.lang==="ru"&&!document.querySelector("#language-select").disabled);
 assert.equal(await p.locator("#settings-title").textContent(),"Настройки");
 assert.equal(await startup.isChecked(),true);assert.equal(await auto.isChecked(),true);
 await settings.locator("button[value=close]").click();
 assert.equal(await p.locator('[data-launch="chatgpt"]').textContent(),"Запущено");
 assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth+1),true);
 assert.deepEqual(errs,[]);assert.deepEqual(foreign,[]);
 // A new document obtains the persisted locale from the mock backend instead of localStorage.
 const q=await c.newPage();await q.route("**/*",route=>{const url=new URL(route.request().url()),file=url.pathname.slice(1)||"index.html";return url.origin==="http://127.0.0.1:39125"&&allowed.has(file)?route.fulfill({path:path.join(frontend,file)}):route.abort();});
 await q.addInitScript({content:mock+";("+synthetic.toString()+")("+JSON.stringify(custom)+',"en");'});
 await q.goto("http://127.0.0.1:39125/index.html");await q.waitForFunction(()=>document.documentElement.lang==="en");
 assert.equal(await q.locator('[data-launch="chatgpt"]').textContent(),"Running");
 await c.close();console.log("PASS runtime RU/EN, independent startup, cancel shortcut "+width+"x"+height+" "+colorScheme);
}
}finally{await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
