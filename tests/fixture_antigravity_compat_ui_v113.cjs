// Regression: Antigravity remains the ordinary protected launch target;
// the local compatibility/patch UI has been removed. No real IPC or network.
const fs=require("node:fs"),path=require("node:path"),assert=require("node:assert/strict");
const { chromium }=require(process.argv[2]||"playwright");
const root=path.resolve(__dirname,".."),frontend=path.join(root,"frontend");
const text=fs.readFileSync(path.join(__dirname,"ui_smoke.py"),"utf8");
const mock=/^MOCK = r"""\r?\n([\s\S]*?)\r?\n"""$/m.exec(text)?.[1];
assert.ok(mock,"Missing isolated UI fixture");
const allowed=new Set(["index.html","favicon.png","theme.js","i18n-static.js","i18n-help.js","i18n.js","app.js","session.js","app.css","dialogs.css","icons/chrome.png","icons/antigravity.png","icons/chatgpt.png"]);
const forbidden=/antigravity[-_](?:compat|patch)|Antigravity(?:Compatibility|Patch)|antigravity(?:Compatibility|Patch)|nativeMarkerPresent|nativeBadDigest|manualAntigravityChange/i;
for(const f of ["index.html","app.js","app.css","dialogs.css","session.js"]){
 assert.doesNotMatch(fs.readFileSync(path.join(frontend,f),"utf8"),forbidden,`obsolete compatibility UI in ${f}`);
}
(async()=>{
 const browser=await chromium.launch({executablePath:"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",headless:true,chromiumSandbox:true,args:["--disable-background-networking","--disable-component-update"]});
 try{for(const [width,height] of [[420,540],[800,570]]) for(const colorScheme of ["light","dark"]){
  const c=await browser.newContext({viewport:{width,height},colorScheme,serviceWorkers:"block"}),p=await c.newPage(),errs=[],foreign=[];
  await p.route("**/*",route=>{const url=new URL(route.request().url()),file=url.pathname.slice(1)||"index.html";
   if(url.origin!=="http://127.0.0.1:39122"||!allowed.has(file)){foreign.push(url.origin);return route.abort();}
   return route.fulfill({path:path.join(frontend,file)});});
  p.on("pageerror",err=>errs.push(String(err)));
  await p.addInitScript({content:mock});
  await p.goto("http://127.0.0.1:39122/index.html");
  const anti=p.locator('[data-app="antigravity"]'), launch=anti.locator('[data-launch="antigravity"]'),shortcut=anti.locator('[data-shortcut="antigravity"]');
  const appCalls=cmd=>p.evaluate(cmd=>window.__fixture.calls.filter(x=>x.command===cmd),cmd);
  const update=x=>p.evaluate(x=>window.__fixture.setStatus(x),x);
  await p.waitForFunction(()=>document.querySelector("#state-code")?.textContent==="OFF");
  assert.equal(await anti.isVisible(),true);assert.equal(await launch.isEnabled(),false);assert.equal(await shortcut.isEnabled(),true);
  assert.equal(await p.locator('[id^="antigravity-compat"],[id^="antigravity-patch"],.antigravity-compat').count(),0);
  assert.equal(await anti.getByText("Совместимость",{exact:true}).count(),0);
  assert.equal((await appCalls("launch_app")).length,0);
  const healthy={connected:true,recovering:false,canLaunch:true,canLaunchChrome:true,protectionSessionReady:true,protectionConfigured:true,chatReady:true,antiReady:true};
  await update(healthy);
  await p.waitForFunction(()=>document.querySelector('[data-launch="antigravity"]')?.disabled===false);
  assert.equal(await p.locator('[data-launch="chatgpt"]').isEnabled(),true);assert.equal(await p.locator('[data-launch="chrome"]').isEnabled(),true);
  await launch.click();
  await p.waitForFunction(()=>window.__fixture.calls.some(x=>x.command==="launch_app"&&x.args.target==="antigravity"));
  await p.waitForFunction(()=>document.querySelector('[data-launch="antigravity"]')?.disabled===false);
  assert.deepEqual((await appCalls("launch_app")).map(x=>x.args),[{target:"antigravity"}]);
  await shortcut.click();
  await p.waitForFunction(()=>window.__fixture.calls.some(x=>x.command==="create_shortcut"&&x.args.target==="antigravity"));
  assert.deepEqual((await appCalls("create_shortcut")).map(x=>x.args),[{target:"antigravity"}]);
  await update({antiReady:false});
  await p.waitForFunction(()=>document.querySelector('[data-launch="antigravity"]')?.disabled===true);
  assert.equal(await launch.isEnabled(),false);
  await update({antiReady:true,protectionSessionReady:false});
  await p.waitForFunction(()=>document.querySelector('[data-launch="chatgpt"]')?.disabled===true);
  assert.equal(await launch.isEnabled(),false);
  await update({connected:false,recovering:true,canLaunch:false,canLaunchChrome:false,protectionSessionReady:true});
  await p.waitForFunction(()=>document.querySelector("#state-indicator")?.dataset.state==="recovering");
  assert.equal(await launch.isEnabled(),false);
  await update({...healthy,appAvailability:{chatgpt:true,antigravity:false,chrome:true}});
  await p.waitForFunction(()=>document.querySelector("#state-code")?.textContent==="ON");
  assert.equal(await launch.isEnabled(),false);
  await update({appAvailability:{chatgpt:true,antigravity:true,chrome:true}});
  await p.waitForFunction(()=>document.querySelector('[data-launch="antigravity"]')?.disabled===false);
  await p.locator("#apps-details-button").click();
  assert.equal(await p.locator("#apps-details-dialog").isVisible(),true);
  assert.equal(await p.locator("#apps-details-list").getByText("Antigravity",{exact:true}).count(),1);
  await p.locator("#apps-details-dialog button[value=close]").click();
  const calls=await p.evaluate(()=>window.__fixture.calls.map(x=>x.command));
  assert.equal(calls.some(cmd=>/antigravity_(?:compatibility|patch)/.test(cmd)),false);
  assert.equal(calls.filter(cmd=>cmd==="launch_app").length,1);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth+1),true);
  assert.deepEqual(errs,[]);assert.deepEqual(foreign,[]);
  await c.close();console.log("PASS Antigravity proxy-only "+width+"x"+height+" "+colorScheme+"; module absent, protected launch and shortcut remain, stale/missing/recovery blocked");
 }}finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1;});
