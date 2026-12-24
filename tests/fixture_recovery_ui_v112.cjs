// Synthetic 1.0.12 recovery states rendered by real frontend.js and headless Chrome.
// Pass the locally installed Playwright module; no download or live account.
const fs=require("node:fs"),path=require("node:path"),assert=require("node:assert/strict");
const { chromium }=require(process.argv[2]||"playwright");
const root=path.resolve(__dirname,".."),frontend=path.join(root,"frontend");
const text=fs.readFileSync(path.join(__dirname,"ui_smoke.py"),"utf8");
const mock=/^MOCK = r"""\r?\n([\s\S]*?)\r?\n"""$/m.exec(text)?.[1];
assert.ok(mock,"Missing isolated UI fixture");
const allowed=new Set(["index.html","favicon.png","theme.js","i18n-static.js","i18n-help.js","i18n.js","app.js","session.js","app.css","dialogs.css","icons/chrome.png","icons/antigravity.png","icons/chatgpt.png"]);
(async()=>{
 const browser=await chromium.launch({executablePath:"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",headless:true,chromiumSandbox:true,args:["--disable-background-networking","--disable-component-update"]});
 try{for(const [width,height] of [[420,540],[800,500],[1024,720]]){
  const c=await browser.newContext({viewport:{width,height},serviceWorkers:"block"}),p=await c.newPage(),errs=[],foreign=[];
  await p.route("**/*",route=>{const url=new URL(route.request().url()),file=url.pathname.slice(1)||"index.html";
   if(url.origin!=="http://127.0.0.1:39121"||!allowed.has(file)){foreign.push(url.origin);return route.abort();}
   return route.fulfill({path:path.join(frontend,file)});});
  p.on("pageerror",err=>errs.push(String(err)));
  await p.addInitScript({content:mock+ `
   const invoke=window.__TAURI__.core.invoke;
   window.__TAURI__.core.invoke=async (name,...args)=>{if(name==="disconnect")window.__fixture.setStatus({recovering:false});return invoke(name,...args);};
  `});
  await p.goto("http://127.0.0.1:39121/index.html");
  const mode=s=>p.waitForFunction(s=>document.querySelector("#state-indicator")?.dataset.state===s,s,{timeout:10000});
  const patch=x=>p.evaluate(x=>window.__fixture.setStatus(x),x);
  await mode("off");const ready={connected:true,recovering:false,canLaunch:true,canLaunchChrome:true,protectionSessionReady:true,chatReady:true,antiReady:true};
  const lost={connected:false,recovering:true,canLaunch:false,canLaunchChrome:false,protectionSessionReady:false,chatReady:false,antiReady:false,gateway:"Восстанавливаем соединение с прокси."};
  await patch(ready);await mode("on");await patch(lost);await mode("recovering");
  const action=p.locator("#connection-action");
  assert.equal(await p.locator("#state-text").textContent(),"Восстановление связи");
  assert.notEqual(await p.locator("#state-code").textContent(),"ON");assert.equal(await action.textContent(),"Отключить");
  assert.equal(await action.isEnabled(),true);assert.equal(await p.locator("#profile-selector").isEnabled(),false);
  assert.equal(await p.locator("[data-launch]:enabled").count(),0);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth+1),true);
  await patch(ready);await mode("on");await patch(lost);await mode("recovering");await action.click();await mode("off");
  const calls=await p.evaluate(()=>window.__fixture.calls.map(x=>x.command));assert.equal(calls.filter(x=>x==="disconnect").length,1);assert.equal(calls.includes("launch_app"),false);
  assert.deepEqual(errs,[]);assert.deepEqual(foreign,[]);await c.close();console.log("PASS recovering -> online -> recovering -> stop; "+width+"x"+height+"; launch/profile blocked, stop works, no JS errors");
 }}finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1;});
