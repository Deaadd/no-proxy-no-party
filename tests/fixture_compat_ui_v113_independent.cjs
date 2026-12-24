// Independent negative regression for removed local patch/compatibility UI.
// Stale IPC reports are artificial, the installed Antigravity is never read or touched.
const fs=require("node:fs"),path=require("node:path"),assert=require("node:assert/strict");
const { chromium }=require(process.argv[2]||"playwright");
const root=path.resolve(__dirname,".."),frontend=path.join(root,"frontend");
const text=fs.readFileSync(path.join(__dirname,"ui_smoke.py"),"utf8");
const mock=/^MOCK = r"""\r?\n([\s\S]*?)\r?\n"""$/m.exec(text)?.[1];assert.ok(mock);
const allowed=new Set(["index.html","favicon.png","theme.js","i18n-static.js","i18n-help.js","i18n.js","app.js","session.js","app.css","dialogs.css","icons/chrome.png","icons/antigravity.png","icons/chatgpt.png"]);
(async()=>{
 const browser=await chromium.launch({executablePath:"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",headless:true,chromiumSandbox:true,args:["--disable-background-networking","--disable-component-update"]});
 try{for(const [width,height] of [[420,540],[800,500],[1024,720]]){
  const c=await browser.newContext({viewport:{width,height},serviceWorkers:"block"}),p=await c.newPage(),errs=[],foreign=[];
  await p.route("**/*",route=>{const url=new URL(route.request().url()),file=url.pathname.slice(1)||"index.html";
   if(url.origin!=="http://127.0.0.1:39122"||!allowed.has(file)){foreign.push(url.origin);return route.abort();}
   return route.fulfill({path:path.join(frontend,file)});});
  p.on("pageerror",err=>errs.push(String(err)));
  await p.addInitScript({content:mock+ `
   const invoke=window.__TAURI__.core.invoke;
   window.__removedCalls=[];
   window.__TAURI__.core.invoke=async (name,...args)=>{
     if(["check_antigravity_compatibility","apply_antigravity_patch","restore_antigravity_patch"].includes(name)){
       window.__removedCalls.push(name);throw "Removed IPC";
     }
     return invoke(name,...args);
   };
   // Deliberately contradictory stale payload from an earlier UI.
   window.__fixture.setStatus({antigravityCompatibility:{status:"conflict",nativeMarkerPresent:true,nativeBadDigest:true,version:"IGNORE-OLD-REPORT"},antigravityPatch:{state:"ready",canApply:true,canRestore:true}});
  `});
  await p.goto("http://127.0.0.1:39122/index.html");
  await p.waitForFunction(()=>document.querySelector("#state-code")?.textContent==="OFF");
  const anti=p.locator('[data-app="antigravity"]'), launch=anti.locator('[data-launch="antigravity"]');
  const absent=async()=>{
    assert.equal(await p.locator('[id^="antigravity-compat"],[id^="antigravity-patch"],.antigravity-compat').count(),0);
    assert.equal(await p.getByText("IGNORE-OLD-REPORT",{exact:false}).count(),0);
    assert.deepEqual(await p.evaluate(()=>window.__removedCalls),[]);
  };
  await absent();assert.equal(await launch.isEnabled(),false);
  // A stale local-patch report must neither block a healthy ordinary launch nor
  // create a substitute path when the authoritative proxy/protection permit is denied.
  await p.evaluate(()=>window.__fixture.setStatus({connected:true,recovering:false,canLaunch:true,canLaunchChrome:true,protectionSessionReady:true,protectionConfigured:true,chatReady:true,antiReady:true}));
  await p.waitForFunction(()=>document.querySelector('[data-launch="antigravity"]')?.disabled===false);
  await absent();
  await p.evaluate(()=>window.__fixture.setStatus({protectionSessionReady:false,antigravityCompatibility:{status:"ready"},antigravityPatch:{state:"applied",canApply:true,canRestore:true}}));
  await p.waitForFunction(()=>document.querySelector('[data-launch="antigravity"]')?.disabled===true);
  await absent();assert.equal(await launch.isEnabled(),false);
  // Existing general migration UI and app details must survive the removal.
  await p.evaluate(()=>window.__fixture.setStatus({connected:false,canLaunch:false,canLaunchChrome:false,legacyMigration:{present:true,eligible:false,checked:false,reason:"",blockers:[]}}));
  await p.waitForFunction(()=>!document.querySelector("#legacy-panel")?.hidden);
  assert.equal(await p.getByText("Проверить совместимость",{exact:true}).isVisible(),true);
  await absent();
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth+1),true);
  assert.deepEqual(errs,[]);assert.deepEqual(foreign,[]);
  await c.close();console.log("PASS stale patch IPC ignored; ordinary protection/Migration UI independent; "+width+"x"+height+"; zero JS errors");
 }}finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1;});
