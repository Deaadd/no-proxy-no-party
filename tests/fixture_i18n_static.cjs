// Standalone real-browser test of the initial static template. No IPC, user data or network requests.
"use strict";
const { chromium } = require(process.argv[2] || "playwright");
const fs = require("node:fs"), path = require("node:path"), assert = require("node:assert/strict");
const dir = path.join(__dirname, "..", "frontend");
const read = f => fs.readFileSync(path.join(dir, f), "utf8");
const doc = read("index.html")
  .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
  .replace(/<link\b[^>]*>/gi, "")
  .replace(/(<img\b[^>]*?)\bsrc="[^"]*"/gi, '$1src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=="');
(async () => {
  const b = await chromium.launch({executablePath:"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",headless:true,chromiumSandbox:true,args:["--disable-background-networking","--disable-component-update"]});
  try {
    for (const [width, height] of [[420,540],[900,540]]) {
      const c=await b.newContext({viewport:{width,height}, serviceWorkers:"block"}),p=await c.newPage(), requests=[];
      await p.route(/^https?:\/\//,r=>{requests.push(r.request().url());return r.abort()});
      await p.setContent(doc);
      await p.addStyleTag({content:read("app.css")+"\n"+read("dialogs.css")});
      await p.addScriptTag({content:read("i18n-static.js")});
      const result=await p.evaluate(()=>{
        const hasRu = /[\u0400-\u04ff]/u;
        const attrs=["aria-label","title","placeholder","alt"];
        const collect=()=>{
          const out=[]; const w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);let n;
          while(n=w.nextNode())if(!n.parentElement.closest('script,style,textarea')&&n.nodeValue.trim())out.push(n.nodeValue.trim());
          for(const el of document.body.querySelectorAll('[aria-label],[title],[placeholder],[alt]'))for(const a of attrs)if(el.hasAttribute(a))out.push(el.getAttribute(a));
          return out;
        };
        const before=collect();window.pmStaticI18n.setLanguage('en'); const english=collect();
        const theme=document.querySelector('[for="theme-select"] span').textContent;
        const topic=document.querySelector('#help-topic-field span').textContent;
        const lang=document.documentElement.lang;
        window.pmStaticI18n.setLanguage('ru');const roundTrip=JSON.stringify(before)===JSON.stringify(collect());
        const custom=document.createElement('span');custom.textContent='Сохранить';document.querySelector('#main-app-list').append(custom);
        const button=document.querySelector('#save-profile');button.textContent='Пользовательская метка';button.setAttribute('title','Пароль');
        const el=document.querySelector('#toggle-password');el.setAttribute('aria-label','Временное значение');
        window.pmStaticI18n.setLanguage('en');
        const values=[custom.textContent,button.textContent,button.getAttribute('title'),el.getAttribute('aria-label')];
        return {roundTrip,lang,theme,topic,missing:english.filter(s=>hasRu.test(s)&&s!=='Русский'),values,
          count:Object.keys(window.PM_STATIC_EN).length,sourceCount:new Set(before.filter(s=>hasRu.test(s))).size};
      });
      const toggles=await p.evaluate(()=>{const a=document.querySelector('#autostart-toggle'), b=document.querySelector('#autoconnect-toggle'); return {autostart:a.labels[0].textContent.trim(),auto:b.labels[0].textContent.trim(),off:!b.checked,describedBy:b.getAttribute('aria-describedby'),target:document.querySelector('[data-shortcut="chrome"]').title}});
      assert.equal(toggles.autostart,"Start with Windows");assert.equal(toggles.auto,"Automatically connect the proxy at startup");assert.ok(toggles.off);assert.equal(toggles.describedBy,"autoconnect-hint");assert.equal(toggles.target,"Create shortcut…");
      assert.equal(result.lang,"en");assert.equal(result.theme,"Theme");assert.equal(result.topic,"Topic");
      assert.deepEqual(result.missing,[]);assert.ok(result.roundTrip);assert.deepEqual(result.values,["Сохранить","Пользовательская метка","Пароль","Временное значение"]);
      for(const id of ['settings-dialog','apps-details-dialog','custom-app-picker-dialog','diagnostics-dialog','help-dialog']){
        const box=await p.evaluate(id=>{const el=document.getElementById(id);el.showModal();const v={cw:el.clientWidth,sw:el.scrollWidth};el.close();return v},id);
        assert.ok(box.sw<=box.cw+1,`${width} ${id}: horizontal overflow ${JSON.stringify(box)}`);
      }
      assert.equal(requests.length,0);await c.close();console.log(`PASS ${width}x${height}: ${result.sourceCount} distinct template strings, RU/EN/RU, ARIA, runtime data, 5 dialogs`);
    }
  } finally {await b.close()}
})().catch(err=>{console.error(err);process.exitCode=1;});