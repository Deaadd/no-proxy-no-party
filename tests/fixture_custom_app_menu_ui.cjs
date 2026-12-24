// App menu UI; all IPC and executable selections are synthetic.
const fs=require("node:fs"),path=require("node:path"),assert=require("node:assert/strict");
const { chromium }=require(process.argv[2]||"playwright");
const root=path.resolve(__dirname,".."),frontend=path.join(root,"frontend");
const text=fs.readFileSync(path.join(__dirname,"ui_smoke.py"),"utf8");
const mock=/^MOCK = r"""\r?\n([\s\S]*?)\r?\n"""$/m.exec(text)?.[1];assert.ok(mock);
const icon="data:image/png;base64,"+fs.readFileSync(path.join(frontend,"icons","chrome.png")).toString("base64");
const allowed=new Set(["index.html","favicon.png","theme.js","i18n-static.js","i18n-help.js","i18n.js","app.js","session.js","app.css","dialogs.css","icons/chrome.png","icons/antigravity.png","icons/chatgpt.png","icons/app-generic.svg"]);
function synthetic(icon){
 // A local illustrative icon for the synthetic editor, not a real installed application's asset.
 const bitmap=document.createElement("canvas");bitmap.width=32;bitmap.height=32;
 const draw=bitmap.getContext("2d");draw.fillStyle="#3478bd";draw.beginPath();draw.roundRect(1,1,30,30,7);draw.fill();
 draw.fillStyle="#eef5ff";draw.beginPath();draw.roundRect(8,5,16,22,2);draw.fill();
 draw.fillStyle="#3478bd";for(let y=10;y<24;y+=4)draw.fillRect(11,y,10,2);
 icon=bitmap.toDataURL("image/png");
 let menu=["chrome","chatgpt","antigravity"].map(id=>({id,visible:true,selectedForBatch:false}));
 let rows=[],serial=0,cancelNext=false,valid=true;
 const original=window.__TAURI__.core.invoke;
 const byId=id=>rows.find(r=>r.id===id);
 const copy=()=>JSON.parse(JSON.stringify({appRegistryValid:valid,appMenu:menu.map((r,position)=>({...r,position})),
   customApps:rows.map(r=>({...r,visible:menu.find(item=>item.id===r.id)?.visible===true,
   canLaunch:r.installed&&(r.mode==="proxy"||r.protectionState==="verified")}))}));
 const next=(snapshot=window.__fixture.state())=>({...snapshot,...copy()});
 window.__catalog={state:copy,running(id,value){menu.find(row=>row.id===id).runningState=value;},patch(id,changes){Object.assign(byId(id),changes);},cancelNext(){cancelNext=true;},valid(v){valid=v;}};
 window.__TAURI__.core.invoke=async(command,args={})=>{
   const commands=["register_custom_app","set_app_visibility","move_app","launch_custom_app","create_custom_app_shortcut","configure_custom_app","verify_custom_app","set_custom_app_mode","rebind_custom_app","remove_custom_app"];
   if(!commands.includes(command)){
     const result=await original(command,args);
     return result&&typeof result==="object"&&result.status?next(result):result;
   }
   window.__fixture.calls.push({command,args:JSON.parse(JSON.stringify(args))});
   await new Promise(resolve=>setTimeout(resolve,35));
   if(!["set_app_visibility","move_app"].includes(command))window.__fixture.setStatus({hasError:false,message:""});
   const item=menu.find(x=>x.id===args.id),app=byId(args.id);
   if(command==="register_custom_app"){
     if(cancelNext){cancelNext=false;return next();}
     const id="custom-"+(++serial).toString(16).padStart(32,"0");
     const name=serial===1?"Редактор длинного названия для локального документа":serial===2?"Скрытый редактор":serial===3?"Временная программа":"Защищённое приложение";
     const mode=args.mode;
     rows.push({id,name,exeName:"demo"+serial+".exe",mode,strategy:"environment",installed:true,protectionState:mode==="protected"?"not_configured":"unprotected",iconData:serial===2?"https://invalid.example/icon.png":icon});
     menu.push({id,visible:args.visible,selectedForBatch:false});
   }else if(command==="set_app_visibility"){item.visible=args.visible;}
   else if(command==="move_app"){const index=menu.indexOf(item),destination=index+(args.direction==="up"?-1:1);[menu[index],menu[destination]]=[menu[destination],menu[index]];}
   else if(command==="configure_custom_app"||command==="verify_custom_app"){app.protectionState="verified";}
   else if(command==="set_custom_app_mode"){app.mode=args.mode;app.protectionState=args.mode==="protected"?"not_configured":"unprotected";}
   else if(command==="rebind_custom_app"){if(args.confirmed!==true)throw "Операция отменена.";app.installed=true;}
   else if(command==="create_custom_app_shortcut"&&args.id.endsWith("2"))window.__fixture.setStatus({message:"Ярлык с иконкой менеджера: исходная иконка недоступна."});
   else if(command==="remove_custom_app"){menu=menu.filter(x=>x.id!==args.id);rows=rows.filter(x=>x.id!==args.id);}
   return next();
 };
}
(async()=>{
 const browser=await chromium.launch({executablePath:"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",headless:true,chromiumSandbox:true,args:["--disable-background-networking","--disable-component-update"]});
 try{for(const [width,height,colorScheme,dpr] of [[420,540,"light",1.25],[900,540,"dark",1]]){
  const c=await browser.newContext({viewport:{width,height},colorScheme,deviceScaleFactor:dpr,serviceWorkers:"block"}),p=await c.newPage(),errs=[],foreign=[];
  await p.route("**/*",route=>{const url=new URL(route.request().url()),file=url.pathname.slice(1)||"index.html";
   if(url.origin!=="http://127.0.0.1:39124"||!allowed.has(file)){foreign.push(url.origin+url.pathname);return route.abort();}
   return route.fulfill({path:path.join(frontend,file)});});
  p.on("pageerror",err=>errs.push(String(err)));
  await p.addInitScript({content:mock+";("+synthetic.toString()+")("+JSON.stringify(icon)+");"});
  await p.goto("http://127.0.0.1:39124/index.html");
  const manager=p.locator("#apps-details-dialog"),picker=p.locator("#custom-app-picker-dialog");
  const menu=id=>manager.locator('[data-app-menu-id="'+id+'"]'),main=id=>p.locator('#main-app-list [data-app="'+id+'"]');
  const show=id=>menu(id).locator("[data-menu-show]"),move=(id,d)=>menu(id).locator('[data-menu-move="'+d+'"]');
  const menuLaunch=id=>menu(id).locator("[data-menu-launch]"),menuShortcut=id=>menu(id).locator("[data-menu-shortcut]");
  const mode=id=>menu(id).locator("[data-menu-mode]"),configure=id=>menu(id).locator("[data-menu-configure]"),verify=id=>menu(id).locator("[data-menu-verify]"),remove=id=>menu(id).locator("[data-menu-remove]");
  const order=()=>p.evaluate(()=>[...document.querySelectorAll("#main-app-list [data-app]")].filter(e=>!e.hidden).map(e=>e.dataset.app));
  const managerOrder=()=>p.evaluate(()=>[...document.querySelectorAll("#apps-details-list [data-app-menu-id]")].map(e=>e.dataset.appMenuId));
  const calls=cmd=>p.evaluate(cmd=>window.__fixture.calls.filter(x=>x.command===cmd),cmd);
  const waitIdle=()=>p.waitForFunction(()=>!document.querySelector("#custom-app-open").disabled);
  const confirm=()=>p.locator("#confirmation-confirm").click();
  const cancel=()=>p.locator("#confirmation button[value=cancel]").click();
  const openPicker=async()=>{await p.locator("#custom-app-open").click();await picker.waitFor({state:"visible"});};
  const patch=x=>p.evaluate(x=>window.__fixture.setStatus(x),x);
  const customId=n=>"custom-"+n.toString(16).padStart(32,"0");
  const healthy={connected:true,recovering:false,canLaunch:true,canLaunchChrome:true,protectionSessionReady:true,protectionConfigured:true,chatReady:true,antiReady:true};
  await p.waitForFunction(()=>document.querySelector("#state-code")?.textContent==="OFF");
  assert.deepEqual(await order(),["chrome","chatgpt","antigravity"]);
  await p.locator("#apps-details-button").click();await manager.waitFor({state:"visible"});await waitIdle();
  assert.deepEqual(await managerOrder(),["chrome","chatgpt","antigravity"]);
  // An unrelated protection error must not turn a successful list edit into a false failure.
  await patch({hasError:true,protectionSessionReady:false,message:"Защита не подтверждена",errorCode:"firewall_unverified"});
  await show("chatgpt").click();await waitIdle();assert.deepEqual(await order(),["chrome","antigravity"]);assert.equal(await menu("chatgpt").isVisible(),true);assert.equal(await menuShortcut("chatgpt").isEnabled(),true);
  assert.equal(await p.locator("#apps-manage-error").isVisible(),false);
  await move("antigravity","up").click();await waitIdle();assert.deepEqual(await managerOrder(),["chrome","antigravity","chatgpt"]);
  await move("antigravity","up").click();await waitIdle();assert.deepEqual(await order(),["antigravity","chrome"]);
  assert.equal(await move("antigravity","up").isEnabled(),false);
  // Native selection cancellation is synthetic. No row or error on cancellation.
  await p.evaluate(()=>window.__catalog.cancelNext());await openPicker();await p.locator("#custom-app-add").click();
  await p.waitForFunction(()=>!document.querySelector("#custom-app-add").disabled);assert.equal(await picker.isVisible(),true);assert.equal(await manager.locator('[data-app-menu-id^="custom-"]').count(),0);
  assert.equal(await p.locator("#custom-picker-error").isVisible(),false);
  await p.locator("#custom-app-add").click();await picker.waitFor({state:"hidden"});await waitIdle();
  const one=customId(1);assert.equal(await menu(one).isVisible(),true);assert.ok((await order()).includes(one));const selectedIcon=await p.evaluate(id=>window.__catalog.state().customApps.find(x=>x.id===id).iconData,one);
  assert.match(selectedIcon,/^data:image\/png;base64,/);assert.equal(await main(one).locator("img").getAttribute("src"),selectedIcon);
  assert.equal(await main(one).locator("[data-launch]").isEnabled(),false);
  // Shortcut without display always creates a managed hidden row.
  await openPicker();await p.locator("#custom-app-shortcut-hidden").click();await picker.waitFor({state:"hidden"});await waitIdle();
  const two=customId(2);assert.equal(await menu(two).isVisible(),true);assert.equal(await main(two).isVisible(),false);
  assert.equal(await menu(two).locator("img").getAttribute("src"),"icons/app-generic.svg");
  assert.deepEqual((await calls("register_custom_app")).at(-1).args,{mode:"proxy",visible:false,action:"shortcut"});
  await patch({...healthy,hasError:false,errorCode:null});await p.waitForFunction(id=>document.querySelector('[data-menu-launch="'+id+'"]')?.disabled===false,one);
  await openPicker();assert.equal(await p.locator("#custom-app-launch-hidden").isEnabled(),true);
  await p.locator("#custom-app-launch-hidden").click();await picker.waitFor({state:"hidden"});await waitIdle();
  const three=customId(3);assert.equal(await main(three).isVisible(),false);assert.equal(await menuLaunch(three).isEnabled(),true);
  assert.deepEqual((await calls("register_custom_app")).at(-1).args,{mode:"proxy",visible:false,action:"launch"});
  // A process may already be open, including a hidden custom entry or a built-in.
  // Presence is not a gateway/verification verdict and never disables shortcuts.
  const mark=async(ids,state)=>p.evaluate(([ids,state])=>ids.forEach(id=>window.__catalog.running(id,state)),[ids,state]);
  const waitPresence=(id,running)=>p.waitForFunction(([id,running])=>{
    const a=document.querySelector('[data-launch="'+id+'"]'),b=document.querySelector('[data-menu-launch="'+id+'"]');
    return [a,b].every(e=>e&&e.textContent===(running?"Запущено":"Запустить")&&(!running||e.disabled===true));
  },[id,running]);
  const tracked=["chrome","chatgpt","antigravity",one,two];
  await mark(tracked,"running");for(const id of tracked)await waitPresence(id,true);
  assert.equal(await menuLaunch(one).getAttribute("aria-label"),(await menu(one).locator(".app-menu-name strong").innerText())+": уже запущено");
  const countBefore=[(await calls("launch_app")).length,(await calls("launch_custom_app")).length];
  await p.evaluate(ids=>ids.forEach(id=>{
    document.querySelector('[data-launch="'+id+'"]').click();document.querySelector('[data-menu-launch="'+id+'"]').click();
  }),tracked);
  assert.deepEqual([(await calls("launch_app")).length,(await calls("launch_custom_app")).length],countBefore);
  assert.equal(await main(two).isVisible(),false);assert.equal(await menuShortcut(two).isEnabled(),true);
  await patch({connected:false,canLaunch:false,canLaunchChrome:false});
  await p.waitForFunction(()=>document.querySelector("#state-code").textContent==="OFF");
  for(const id of tracked)await waitPresence(id,true);
  await mark(tracked,"stopped");for(const id of tracked)await waitPresence(id,false);
  assert.equal(await menuLaunch(one).isEnabled(),false); // closed but offline
  await patch(healthy);await p.waitForFunction(id=>!document.querySelector('[data-menu-launch="'+id+'"]').disabled,one);
  await mark([one],"unknown");
  await p.waitForFunction(id=>document.querySelector('[data-menu-launch="'+id+'"]').title.includes("Не удалось подтвердить"),one);
  assert.equal(await menuLaunch(one).isEnabled(),true); // uncertainty is not positive presence
  await mark([one],"running");await waitPresence(one,true);
  await p.evaluate(()=>window.__fixture.setUnavailable(true));
  await waitPresence(one,false);assert.equal(await menuLaunch(one).isEnabled(),false);
  await p.evaluate(()=>window.__fixture.setUnavailable(false));await waitPresence(one,true);
  await mark([one],"stopped");await waitPresence(one,false);assert.equal(await menuLaunch(one).isEnabled(),true);
  await menuLaunch(two).click();await waitIdle();assert.deepEqual((await calls("launch_custom_app")).at(-1).args,{id:two});
  await menuShortcut(two).click();await waitIdle();assert.deepEqual((await calls("create_custom_app_shortcut")).at(-1).args,{id:two});
  assert.equal(await menu(two).locator(".app-menu-feedback").textContent(),"Ярлык с иконкой по умолчанию");
  if(width===900){
    await menu(one).scrollIntoViewIfNeeded();
    await p.screenshot({path:path.join(root,"tests","ui-evidence","custom-app-management-fixture-dark.png"),animations:"disabled"});
    await manager.locator("button[value=close]").click();await manager.waitFor({state:"hidden"});
    await main(one).scrollIntoViewIfNeeded();
    await p.screenshot({path:path.join(root,"tests","ui-evidence","custom-app-menu-fixture-dark.png"),animations:"disabled"});
    await p.locator("#apps-details-button").click();await manager.waitFor({state:"visible"});
  }
  // Explicit protected mode: no one-shot launch before configuration.
  await openPicker();await p.locator("#custom-app-mode").selectOption("protected");
  assert.equal(await p.locator("#custom-app-launch-hidden").isEnabled(),false);
  await p.locator("#custom-app-visible").uncheck();
  await p.locator("#custom-app-add").click();await p.locator("#confirmation").waitFor({state:"visible"});await confirm();
  await picker.waitFor({state:"hidden"});await waitIdle();
  const four=customId(4);assert.equal(await main(four).isVisible(),false);assert.equal(await menuLaunch(four).isEnabled(),false);assert.equal(await configure(four).isEnabled(),false);
  await patch({connected:false,canLaunch:false,canLaunchChrome:false});
  await p.waitForFunction(id=>!document.querySelector('[data-menu-configure="'+id+'"]').disabled,four);
  await configure(four).click();await p.locator("#confirmation").waitFor({state:"visible"});await cancel();
  await p.waitForFunction(id=>document.activeElement===document.querySelector('[data-menu-configure="'+id+'"]'),four);
  assert.equal((await calls("configure_custom_app")).length,0);
  await configure(four).click();await p.locator("#confirmation").waitFor({state:"visible"});await confirm();
  await p.waitForFunction(id=>document.querySelector('[data-app-menu-id="'+id+'"] .comparison-state')?.textContent==="Блокировка EXE сверена",four);await waitIdle();
  assert.equal((await calls("configure_custom_app")).length,1);
  await verify(four).click();await waitIdle();assert.deepEqual((await calls("verify_custom_app")).at(-1).args,{id:four});
  await mode(four).click();await p.locator("#confirmation").waitFor({state:"visible"});await cancel();
  await p.waitForFunction(id=>document.activeElement===document.querySelector('[data-menu-mode="'+id+'"]'),four);
  assert.equal((await calls("set_custom_app_mode")).length,0);
  await mode(four).click();await p.locator("#confirmation").waitFor({state:"visible"});await confirm();
  await p.waitForFunction(id=>document.querySelector('[data-app-menu-id="'+id+'"] .comparison-state')?.textContent==="Менеджер не блокирует прямой выход",four);await waitIdle();
  assert.deepEqual((await calls("set_custom_app_mode")).at(-1).args,{id:four,mode:"proxy"});
  // Handle unavailable custom target safely, then explicit same-path rebind.
  await patch(healthy);await p.evaluate(id=>window.__catalog.patch(id,{installed:false,canLaunch:true}),one);
  await p.waitForFunction(id=>document.querySelector('[data-menu-shortcut="'+id+'"]')?.disabled===true,one);
  assert.equal(await menuLaunch(one).isEnabled(),false);
  await patch({connected:false,canLaunch:false,canLaunchChrome:false});
  const rebind=menu(one).locator("[data-menu-rebind]");
  await p.waitForFunction(id=>!document.querySelector('[data-menu-rebind="'+id+'"]').disabled,one);
  await rebind.click();await p.locator("#confirmation").waitFor({state:"visible"});await confirm();
  await p.waitForFunction(id=>!document.querySelector('[data-menu-shortcut="'+id+'"]')?.disabled,one);await waitIdle();
  assert.deepEqual((await calls("rebind_custom_app")).at(-1).args,{id:one,confirmed:true});
  await remove(four).click();await p.locator("#confirmation").waitFor({state:"visible"});await confirm();
  await p.waitForFunction(()=>window.__fixture.calls.some(x=>x.command==="remove_custom_app"));await menu(four).waitFor({state:"detached"});await waitIdle();assert.equal(await menu(four).count(),0);
  // All-hidden remains recoverable through management. Hidden flags do not delete targets.
  for(const id of await managerOrder()){if(await show(id).isChecked()){await show(id).click();await waitIdle();}}
  assert.deepEqual(await order(),[]);assert.equal(await p.locator("#apps-empty").isVisible(),true);
  assert.ok((await managerOrder()).includes(two));assert.equal(await menuShortcut(two).isEnabled(),true);
  // Polling must keep the actual row node, not rebuild or duplicate the handlers.
  await p.evaluate(id=>{window.__retained=document.querySelector('[data-app-menu-id="'+id+'"]');},two);
  const before=(await calls("get_state")).length;
  await p.waitForFunction(n=>window.__fixture.calls.filter(x=>x.command==="get_state").length>=n+2,before);
  assert.equal(await p.evaluate(id=>window.__retained===document.querySelector('[data-app-menu-id="'+id+'"]'),two),true);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth+1),true);
  assert.equal(await manager.evaluate(e=>e.scrollWidth<=e.clientWidth+1),true);
  // Corrupt registry keeps safe builtin defaults and cannot expose editable custom entries.
  await p.evaluate(()=>window.__catalog.valid(false));
  await p.waitForFunction(()=>document.querySelector("#custom-app-open").disabled);
  assert.deepEqual(await order(),["chrome","chatgpt","antigravity"]);
  assert.equal(await p.locator("#apps-manage-error").textContent(),"Список приложений недоступен. Изменения отключены.");
  assert.deepEqual(errs,[]);assert.deepEqual(foreign,[]);
  await c.close();console.log("PASS custom app catalog "+width+"x"+height+" "+colorScheme+"; order/visibility/hidden actions/protection confirmations/icons/idle focus/running-exit-unknown");
 }}finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1;});
