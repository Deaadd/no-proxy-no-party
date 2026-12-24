use crate::{model::Target,SafeResult};
use base64::{Engine as _,engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::io::{BufRead,BufReader,Read,Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64,Ordering};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command,Stdio};
use std::time::{Duration,Instant};
use std::thread;
use windows_sys::Win32::{Foundation::CloseHandle,System::Threading::{WaitForSingleObject,GetExitCodeProcess},UI::Shell::{ShellExecuteExW,SHELLEXECUTEINFOW,SEE_MASK_NOCLOSEPROCESS}};
#[path="platform_custom.rs"] mod custom;
pub use custom::{CustomVerdict,verify_custom,configure_custom_protection,remove_custom_protection,cleanup_custom_registry,launch_custom};
const SCRIPT:&str=include_str!("platform.ps1");
const TARGETED:&str=include_str!("platform_targeted.ps1");
const NO_WINDOW:u32=0x08000000;
#[derive(Clone,Default,Deserialize)]
#[serde(rename_all="camelCase")]
pub struct Inspection{#[serde(default)]pub verification_code:i32,#[serde(default)]pub verification_store:Option<String>,#[serde(default)]pub verification_reason:Option<String>,pub configured:bool,pub chat_ready:bool,pub anti_ready:bool,pub chat_installed:bool,pub anti_installed:bool,pub chrome_installed:bool,pub legacy:bool,#[serde(default)]pub parallel:bool,#[serde(default)]pub chat_version:Option<String>,#[serde(default)]pub anti_version:Option<String>,#[serde(default)]pub chrome_version:Option<String>,#[serde(default)]pub(crate) chat_identity:Option<String>,#[serde(default)]pub(crate) anti_identity:Option<String>,#[serde(default)]pub(crate) chrome_identity:Option<String>,#[serde(default)]pub(crate) policy_signal:Option<String>,#[serde(default)]pub(crate) policy_stamp:Option<String>,#[serde(default)]pub(crate) targeted_key:Option<String>}
impl Inspection{
    pub fn verification_error(&self)->String{
        map_error(match self.verification_code{12|14|24|25|26|28|29=>self.verification_code,_=>15})
    }
    pub fn verification_diagnostic(&self)->Option<FirewallDiagnostic>{
        if self.configured&&(!self.chat_installed||self.chat_ready)&&(!self.anti_installed||self.anti_ready){return None;}
        if self.verification_code==0{return None;}
        let mut d=diagnostic_for_code(self.verification_code,"inspect");
        let store=match self.verification_store.as_deref(){Some("PersistentStore")=>Some("persistent"),Some("ActiveStore")=>Some("active"),_=>None};
        let reason=match (self.verification_code,self.verification_reason.as_deref()){
            (24|25,Some("missing"))=>"missing",(24|25,Some("duplicate"))=>"duplicate",
            (24|25,Some("filter_count"))=>"filter_count",(24|25,Some("mismatch"))=>"mismatch",
            (29,Some("query_failed"))=>"query_failed",(_,_)=>d.reason,
        };
        if d.store.is_none()&&matches!(self.verification_code,26|29){d.store=store;}
        d.reason=reason;
        Some(d)
    }
    pub fn verification_error_detailed(&self)->String{self.detailed("inspect")}
    fn detailed(&self,phase:&'static str)->String{
        let mut d=self.verification_diagnostic().unwrap_or_else(||diagnostic_for_code(self.verification_code,phase));d.phase=phase;
        diagnostic_message(self.verification_error(),d)
    }
    pub fn ready(&self,t:Target)->bool{match t{Target::Chatgpt=>self.chat_ready,Target::Antigravity=>self.anti_ready,Target::Chrome=>self.chrome_installed}}}

// Allowlisted metadata only: no paths, rule IDs, raw exceptions, or credentials.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize)]
pub struct FirewallDiagnostic{pub phase:&'static str,pub store:Option<&'static str>,pub reason:&'static str}
fn diagnostic_for_code(code:i32,phase:&'static str)->FirewallDiagnostic{
    let (store,reason)=match code{
        24=>(Some("persistent"),"unverified"),25=>(Some("active"),"unverified"),
        26=>(None,"access"),28=>(None,"timeout"),29=>(None,"runtime"),
        _=>(None,"unverified"),
    };
    FirewallDiagnostic{phase,store,reason}
}
fn diagnostic_message(message:String,d:FirewallDiagnostic)->String{
    format!("{message}\nPMVERIFY {}:{}:{}",d.phase,d.store.unwrap_or("-"),d.reason)
}
fn split_diagnostic(message:&str)->(&str,Option<FirewallDiagnostic>){
    let Some((base,data))=message.rsplit_once("\nPMVERIFY ")else{return (message,None)};
    if base.contains('\n'){return (message,None);}
    let Some((phase,rest))=data.split_once(':')else{return (message,None)};
    let Some((store,reason))=rest.split_once(':')else{return (message,None)};
    let phase=match phase{"inspect"=>"inspect","setup"=>"setup","post_verify"=>"post_verify",_=>return (message,None)};
    let store=match store{"-"=>None,"persistent"=>Some("persistent"),"active"=>Some("active"),_=>return (message,None)};
    let reason=match reason{
        "missing"=>"missing","duplicate"=>"duplicate","query_failed"=>"query_failed",
        "filter_count"=>"filter_count","mismatch"=>"mismatch","timeout"=>"timeout","runtime"=>"runtime",
        "unverified"=>"unverified","access"=>"access",_=>return (message,None),
    };
    (base,Some(FirewallDiagnostic{phase,store,reason}))
}
pub fn operation_diagnostic(message:&str)->Option<FirewallDiagnostic>{split_diagnostic(message).1}
fn phase_error(message:String,phase:&'static str,include_unknown:bool)->String{
    let (base,old)=split_diagnostic(&message);
    if base.contains('\n'){return message;}
    let mut d=if let Some(d)=old{d}else if let Some((code,_,_))=ISSUES.iter().find(|(_,key,_)|Some(*key)==issue_for(base)){
        diagnostic_for_code(*code,phase)
    }else if include_unknown{diagnostic_for_code(29,phase)}else{return message};
    d.phase=phase;diagnostic_message(base.to_owned(),d)
}
fn system_exe(name:&str)->SafeResult<PathBuf>{
    let mut buf=vec![0u16;32768];
    let len=unsafe{windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(),buf.len() as u32)} as usize;
    if len==0 || len>=buf.len(){return Err("Системный каталог Windows недоступен.".into());}
    use std::os::windows::ffi::OsStringExt;
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])).join(name))
}
fn source(mode:&str,t:Option<Target>,sid:Option<&str>)->String{
    let force=match mode{"force_chat"=>"chat","force_anti"=>"anti","force_both"=>"both",_=>""};
    let mode=if force.is_empty(){mode}else{"prepare_transition"};
    let (mode,parallel)=match mode{
        "inspect_parallel"=>("inspect","$true"),
        "launch_parallel"=>("launch","$true"),
        "inventory_parallel"=>("inventory","$true"),
        "setup_parallel"=>("setup","$true"),
        _=>(mode,"$false")
    };
    let t=t.map(Target::key).unwrap_or("");
    let sid=sid.unwrap_or("");
    let mut omit=false;
    let mut narrow=false;
    let mut target_part=true;
    let common=SCRIPT.lines().take_while(|l|l.trim()!="# PM_COMMON_END").filter(|line|{
        if mode=="targeted" {
            if let Some(name)=line.strip_prefix("function ").and_then(|s|s.split(['(',' ','{']).next()) {
                target_part=matches!(name,"Write-Result"|"List-Exe"|"Package-Sid"|"Version-Text"|"Discover"|"Discovery-Key"|"Old-Gateway-Running"|"Legacy-Markers"|"Policy-RegistryStamp"|"Policy-Status"|"Policy-Legacy"|"Policy-Digest"|"Policy-Stamp"|"Policy-Signal"|"Rule-Name");
            }
            return target_part;
        }
        if mode!="shortcut"{if line.starts_with("function Trusted-Icon("){omit=true;}if line.starts_with("function Rule-Name("){omit=false;}}
        if !matches!(mode,"inspect"|"policy_signal"|"policy_stamp"){
            if line.starts_with("function Policy-RegistryStamp") {omit=true;}
            if line.starts_with("function Legacy {") {omit=false;}
        }
        if matches!(mode,"launch"|"inventory"|"policy_signal"|"policy_stamp"){
            // Cached operations must not even include the deep Firewall checker.
            if line.starts_with("function Legacy {")||line.starts_with("function Rule-Name("){omit=true;}
            if line.starts_with("function Any-Running("){omit=false;}
        }else if matches!(mode,"prepare_transition"|"blocker"|"migration_inspect"|"port_owner"){
            if line.starts_with("function Rule-OK("){omit=true;}
            if line.starts_with("function Any-Running("){omit=false;}
        }
        if mode=="inspect"{
            if line.starts_with("function Discovery-Check(")||line.starts_with("function Rule-OK(")||line.starts_with("function Any-Running("){narrow=true;}
            if line.starts_with("function Policy-RegistryStamp")||line.starts_with("function Test-Rule "){narrow=false;}
        }
        !omit&&!narrow
    }).collect::<Vec<_>>().join("\n");
    let begin=format!("# PM_BEGIN_{mode}");
    let end=format!("# PM_END_{mode}");
    let mut lines=SCRIPT.lines().skip_while(|l|l.trim()!=begin);
    assert!(lines.next().is_some(),"compiled helper mode");
    let mut mode_body=lines.by_ref().take_while(|l|l.trim()!=end).collect::<Vec<_>>().join("\n");
    // Capture the exact blocking instance before it can exit. Elevated setup has no stdout pipe.
    if matches!(mode,"preflight"|"launch"){
        mode_body=mode_body.replace("exit 10}", "$script:blocker|ConvertTo-Json -Compress;exit 10}");
    }
    assert!(!mode_body.is_empty(),"compiled helper body");
    let discover=if matches!(mode,"targeted"|"inspect"|"preflight"|"setup"|"launch"|"inventory"|"policy_signal"|"migration_inspect"|"prepare_transition"|"blocker"){"$d=Discover"}else{""};
    let support=match mode{"inspect"=>TARGETED.split_once("# PM_CAPTURE_END").expect("compiled support").0,"targeted"=>TARGETED,_=>""};
    let assembled=format!("{common}\n{support}\ntry{{\n{discover}\n{mode_body}\nexit 2\n}}catch{{exit 20}}");
    let body=assembled.lines().map(str::trim).filter(|l|!l.is_empty()&&!l.starts_with('#')).collect::<Vec<_>>().join("\n");
    let code=format!("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);$Mode='{mode}';$Target='{t}';$ExpectedSid='{sid}';$Parallel={parallel};$ForceApps='{force}';\n{body}");
    code
}
// Small/elevated modes use a single base64-encoded compiled command. For large
// non-elevated read-only modes the fixed command reads only our private pipe.
// Neither transport accepts user code or loads script content from a file.
fn ps_argument(mode:&str,t:Option<Target>,sid:Option<&str>)->String{
    if streamed(mode){return "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);&([ScriptBlock]::Create([Console]::In.ReadToEnd()))".into();}
    let payload=STANDARD.encode(source(mode,t,sid).as_bytes());
    format!("&([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload}'))))")
}
// For these non-elevated read-only modes the exclusively parent-owned anonymous pipe carries
// our compiled source, never user input, credentials, or filesystem script contents.
fn streamed(mode:&str)->bool{matches!(mode,"inspect"|"inspect_parallel"|"targeted"|"shortcut")}
#[derive(Clone,Debug,serde::Serialize)]
pub struct FirewallProgress{pub phase:&'static str,pub checked:u32,pub total:u32}
static PROGRESS:Mutex<Option<(u64,FirewallProgress)>>=Mutex::new(None);
static NEXT_JOB:AtomicU64=AtomicU64::new(1);
pub fn firewall_progress()->Option<FirewallProgress>{PROGRESS.lock().ok()?.as_ref().map(|(_,p)|p.clone())}
struct Watch(u64);
impl Watch{
    fn begin(phase:&'static str)->Self{
        let id=NEXT_JOB.fetch_add(1,Ordering::Relaxed);
        if let Ok(mut p)=PROGRESS.lock(){*p=Some((id,FirewallProgress{phase,checked:0,total:0}));}
        Self(id)
    }
}
impl Drop for Watch{fn drop(&mut self){if let Ok(mut p)=PROGRESS.lock(){if p.as_ref().is_some_and(|(id,_)|*id==self.0){*p=None;}}}}
fn record(id:u64,line:&str){
    let Some((a,b))=line.trim_end().strip_prefix("PMRULE ").and_then(|v|v.split_once('/'))else{return};
    let (Ok(checked),Ok(total))=(a.parse::<u32>(),b.parse::<u32>())else{return};
    if total==0||total>2049||checked>total{return;}
    if let Ok(mut slot)=PROGRESS.lock(){
        if let Some((current,p))=slot.as_mut(){if *current==id&&(p.total==0||p.total==total)&&checked>=p.checked{
            *p=FirewallProgress{phase:"verify",checked,total};
        }}
    }
}
fn timeout(mode:&str)->Duration{
    Duration::from_secs(match mode{"inspect"|"inspect_parallel"=>210,"migration_inspect"=>180,"policy_stamp"=>15,"policy_signal"=>30,"targeted"=>30,_=>45})
}
fn ps()->SafeResult<PathBuf>{system_exe("WindowsPowerShell\\v1.0\\powershell.exe")}
#[derive(Clone,Debug,Deserialize,serde::Serialize)]
pub struct Blocker{pub name:String,pub pid:u32,pub unverified:bool}
impl Blocker{
    pub fn valid(&self)->bool{
        self.pid>0 && (5..=96).contains(&self.name.len()) && self.name.ends_with(".exe") &&
        self.name.bytes().all(|b|b.is_ascii_alphanumeric()||b"._ +()-".contains(&b))
    }
    pub fn label(&self)->String{
        let prefix=if self.unverified{"Не удалось проверить процесс"}else{"Запущен процесс"};
        format!("{prefix} {} (PID {}).",self.name,self.pid)
    }
}
pub const REMAINING:&str=" Часть новых правил могла сохраниться.";
const PORT_BUSY:&str="Локальный порт занят. Чужой процесс не будет остановлен.";
fn blocked(message:String,who:Option<Blocker>)->String{
    match who.filter(Blocker::valid).and_then(|b|serde_json::to_string(&b).ok()){
        Some(json)=>format!("{message}\n{json}"),None=>message
    }
}
pub fn error_details(message:&str)->(&str,Option<Blocker>,Option<&'static str>){
    let (message,_)=split_diagnostic(message);
    if let Some((base,json))=message.split_once('\n'){
        if (base==map_error(10)||base==PORT_BUSY) && json.len()<=256{
            return (base,serde_json::from_str::<Blocker>(json).ok().filter(Blocker::valid),None);
        }
    }
    (message,None,issue_for(message))
}
pub fn issue_for(message:&str)->Option<&'static str>{
    let (message,_)=split_diagnostic(message);
    let message=message.strip_suffix(REMAINING).unwrap_or(message);
    ISSUES.iter().find(|(_,_,text)|*text==message).map(|(_,key,_)|*key)
}
fn lookup(mode:&str,t:Option<Target>)->Option<Blocker>{
    serde_json::from_slice::<Blocker>(&run(mode,t).ok()?).ok().filter(Blocker::valid)
}
pub fn port_error()->String{blocked(PORT_BUSY.into(),lookup("port_owner",None))}
fn command_error(code:i32,mode:&str,t:Option<Target>)->String{
    if matches!(mode,"setup"|"setup_parallel") && (114..=129).contains(&code){
        return format!("{}{}",map_error(code-100),REMAINING);
    }
    if code==10 && matches!(mode,"setup"|"setup_parallel"){
        return blocked(map_error(10),lookup("blocker",t));
    }
    map_error(if code==20&&matches!(mode,"inspect"|"inspect_parallel"){29}else{code})
}
const ISSUES:&[(i32,&str,&str)]=&[
    (14,"profiles","Windows Firewall или локальная политика не позволяют подтвердить защиту."),
    (15,"verify","Не удалось подтвердить установленные правила в активной политике Windows."),
    (16,"verify","Правила для выбранного приложения не подтверждены. Запуск запрещён."),
    (21,"conflict","Конфликт существующего правила защиты Windows."),
    (22,"create","Windows не создала правила защиты приложений."),
    (23,"package","Не удалось создать правила защиты пакета ChatGPT."),
    (24,"persistent","Сохранённые правила защиты не прошли проверку."),
    (25,"active","Правила защиты не подтверждены в активной политике."),
    (26,"access","Нет доступа к настройке Firewall."),
    (27,"address","Windows отклонила адреса правила защиты."),
    (28,"timeout","Время проверки Firewall истекло."),
    (29,"windows","Не удалось проверить правила Windows."),
    (30,"protection_lost","Изменился состав приложений или не найдена проверка текущего сеанса. Повторите проверку правил."),
];
fn map_error(code:i32)->String{
    if let Some((_,_,text))=ISSUES.iter().find(|(id,_,_)|*id==code){return (*text).into();}
    match code {
        31=>"Не удалось запустить приложение.",
        9=>"Для настройки требуется повышение прав той же учётной записи Windows.",
        10=>"Закройте ChatGPT/Antigravity, включая фоновые процессы, затем повторите.",
        11=>"Проверьте совместимость с ProxyGateway повторно.",
        12=>"Поддерживаемое доверенное приложение не найдено.",
        13=>"Обнаружен конфликт ярлыка или каталога; ничего не перезаписано.",
        _=>"Не удалось проверить или выполнить операцию Windows. Настройки других приложений не изменяются.",
    }.into()
}
fn run(mode:&str,t:Option<Target>)->SafeResult<Vec<u8>>{
    run_before(mode,t,0)
}
fn run_before(mode:&str,t:Option<Target>,cutoff:u64)->SafeResult<Vec<u8>>{run_with_permit(mode,t,cutoff,None)}
fn run_with_permit(mode:&str,t:Option<Target>,cutoff:u64,permit:Option<(&str,&str,&str)>)->SafeResult<Vec<u8>>{
    run_with_destination(mode,t,cutoff,permit,None)
}
fn run_with_destination(mode:&str,t:Option<Target>,cutoff:u64,permit:Option<(&str,&str,&str)>,destination:Option<&std::path::Path>)->SafeResult<Vec<u8>>{
    let mut cmd=Command::new(ps()?);
    let (chat,anti,chrome)=permit.unwrap_or(("","",""));
    // Always replace inherited environment values; the only nonempty keys come
    // from this manager instance's private successful inspection.
    cmd.env("PM_BEFORE_MS",cutoff.to_string()).env("PM_VERIFIED_CHAT",chat).env("PM_VERIFIED_ANTI",anti).env("PM_VERIFIED_CHROME",chrome);
    cmd.args(["-NoLogo","-NoProfile","-NonInteractive","-Command",&ps_argument(mode,t,None)])
        .stdin(if streamed(mode){Stdio::piped()}else{Stdio::null()}).stdout(Stdio::piped()).stderr(Stdio::null()).creation_flags(NO_WINDOW);
    cmd.env_remove("PM_LINK_DESTINATION");
    if mode=="shortcut"{
        let path=destination.filter(|p|valid_shortcut_destination(p)).ok_or("Выберите допустимый файл ярлыка с расширением .lnk.")?;
        cmd.env("PM_MANAGER_EXE",std::env::current_exe().map_err(|_|"Путь программы не определён.")?).env("PM_LINK_DESTINATION",path);
    }
    let watch=matches!(mode,"inspect"|"inspect_parallel").then(||Watch::begin("collect"));
    if watch.is_some(){cmd.stderr(Stdio::piped());}
    let mut child=cmd.spawn().map_err(|_|"Не удалось запустить локальную проверку Windows.")?;
    let feed=child.stdin.take().map(|mut input|{
        let script=source(mode,t,None);
        thread::spawn(move||input.write_all(script.as_bytes()))
    });
    if let (Some(w),Some(err))=(watch.as_ref(),child.stderr.take()){
        let id=w.0;
        // A bounded, independent stream; no Controller lock and no second Windows query.
        thread::spawn(move||{for line in BufReader::new(err.take(256*1024)).lines().map_while(Result::ok){record(id,&line);}});
    }
    let deadline=Instant::now()+timeout(mode);
    loop{
        match child.try_wait(){
            Ok(Some(s))=>{
                if let Some(f)=feed{if !matches!(f.join(),Ok(Ok(()))){return Err(map_error(29));}}
                let mut out=Vec::new();
                if let Some(stdout)=child.stdout.take(){stdout.take(65536).read_to_end(&mut out).map_err(|_|"Проверка Windows не вернула результат.")?;}
                if !s.success(){
                    let code=s.code().unwrap_or(-1);
                    if code==10 && matches!(mode,"launch"|"launch_parallel"|"preflight"){
                        return Err(blocked(map_error(10),serde_json::from_slice(&out).ok()));
                    }
                    return Err(command_error(code,mode,t));
                }
                return Ok(out);
            },
            Ok(None) if Instant::now()<deadline=>thread::sleep(Duration::from_millis(100)),
            _=>{let _=child.kill();let _=child.wait();return Err(if matches!(mode,"shortcut"|"port_owner"|"blocker"){"Проверка Windows не завершилась вовремя.".into()}else{map_error(28)});}
        }
    }
}
pub fn inspect(parallel:bool)->SafeResult<Inspection>{
    let s=run(if parallel{"inspect_parallel"}else{"inspect"},None).map_err(|e|phase_error(e,"inspect",true))?;
    serde_json::from_slice(&s).map_err(|_|phase_error("Не удалось получить подтверждение правил Windows.".into(),"inspect",true))
}
// These are hints, not a new verification or proof of unchanged effective policy.
fn policy_hint(mode:&str)->SafeResult<Option<String>>{
    #[derive(Deserialize)] struct Reply{signal:Option<String>}
    let out=run(mode,None)?;
    let v:Reply=serde_json::from_slice(&out).map_err(|_|map_error(29))?;
    Ok(v.signal.filter(|s|valid_identity(s)))
}
pub fn quick_signal()->SafeResult<Option<String>>{policy_hint("policy_signal")}
pub fn quick_policy_stamp()->SafeResult<Option<String>>{policy_hint("policy_stamp")}
#[derive(Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
struct TargetObservation{policy_stamp:String,policy_signal:String,targeted_key:String,legacy:bool,chat_identity:String,anti_identity:String,chrome_identity:String}
fn match_observation(old:&Inspection,r:TargetObservation)->Option<Inspection>{
    if !old.configured||old.legacy||old.parallel!=r.legacy||(!old.chat_installed&&!old.anti_installed)
        ||old.chat_ready!=old.chat_installed||old.anti_ready!=old.anti_installed||!matches!(old.verification_code,0|12)
        ||![&r.policy_stamp,&r.policy_signal,&r.targeted_key,&r.chat_identity,&r.anti_identity,&r.chrome_identity].iter().all(|v|valid_identity(v))
        ||old.targeted_key.as_ref()!=Some(&r.targeted_key)||old.chat_identity.as_ref()!=Some(&r.chat_identity)
        ||old.anti_identity.as_ref()!=Some(&r.anti_identity)||old.chrome_identity.as_ref()!=Some(&r.chrome_identity){return None}
    let mut current=old.clone();current.policy_stamp=Some(r.policy_stamp);current.policy_signal=Some(r.policy_signal);Some(current)
}
pub fn targeted_match(previous:&Inspection)->Option<Inspection>{
    if !previous.targeted_key.as_deref().is_some_and(valid_identity){return None;}
    #[derive(Deserialize)]struct Reply{observation:Option<TargetObservation>}
    let out=run("targeted",None).ok()?;let r:Reply=serde_json::from_slice(&out).ok()?;
    match_observation(previous,r.observation?)
}
fn current_sid()->SafeResult<String>{
    let o=Command::new(system_exe("whoami.exe")?).args(["/user","/fo","csv","/nh"]).creation_flags(NO_WINDOW)
        .stdin(Stdio::null()).stderr(Stdio::null()).output().map_err(|_|"Не удалось определить учётную запись Windows.")?;
    if !o.status.success(){return Err("Не удалось определить учётную запись Windows.".into());}
    let s=String::from_utf8_lossy(&o.stdout);
    let value=s.split(|c:char|c=='"'||c==','||c.is_whitespace()).find(|x|x.starts_with("S-1-")&&x.len()<180&&x.bytes().all(|b|b.is_ascii_digit()||b==b'-'||b==b'S')).ok_or("Не удалось определить SID текущего пользователя.")?;
    Ok(value.into())
}
fn wide(s:&std::ffi::OsStr)->Vec<u16>{
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(Some(0)).collect()
}
fn elevation(mode:&str)->SafeResult<()>{
    let _watch=matches!(mode,"setup"|"setup_parallel").then(||Watch::begin("setup"));
    let sid=current_sid()?;
    let path=wide(ps()?.as_os_str());
    let args=wide(std::ffi::OsStr::new(&format!("-NoLogo -NoProfile -NonInteractive -Command \"{}\"",ps_argument(mode,None,Some(&sid)))));
    if args.len()>31000 {return Err("Слишком длинная команда настройки.".into());}
    let verb=wide(std::ffi::OsStr::new("runas"));
    let mut info:SHELLEXECUTEINFOW=unsafe{std::mem::zeroed()};
    info.cbSize=std::mem::size_of_val(&info) as u32; info.fMask=SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb=verb.as_ptr();info.lpFile=path.as_ptr();info.lpParameters=args.as_ptr();info.nShow=0;
    if unsafe{ShellExecuteExW(&mut info)}==0 || info.hProcess.is_null(){return Err("Настройка отменена или повышение прав недоступно.".into());}
    let wait=unsafe{WaitForSingleObject(info.hProcess,u32::MAX)};
    let mut code=0;
    let ok=if wait==0{unsafe{GetExitCodeProcess(info.hProcess,&mut code)}}else{0};
    unsafe{CloseHandle(info.hProcess);}
    if ok==0{return Err("Настройка не подтверждена. Проверьте состояние защиты ещё раз.".into());}
    if code!=0{return Err(command_error(if code==20&&mode!="cleanup"{29}else{code as i32},mode,None));}
    Ok(())
}
pub fn setup()->SafeResult<Inspection>{run("preflight",None)?;elevation("setup").map_err(|e|phase_error(e,"setup",false))?;let state=inspect(false).map_err(|e|phase_error(e,"post_verify",true))?;if !state.configured||state.legacy||(state.chat_installed&&!state.chat_ready)||(state.anti_installed&&!state.anti_ready){return Err(state.detailed("post_verify"));}Ok(state)}
pub fn cleanup()->SafeResult<()>{
    crate::startup::enabled()?; // validate ownership before any firewall cleanup
    #[derive(Deserialize)] struct OwnRules{owned:bool}
    let answer:OwnRules=serde_json::from_slice(&run("cleanup_check",None)?).map_err(|_|"Не удалось проверить наличие собственных правил.")?;
    if answer.owned{elevation("cleanup")?;let check:OwnRules=serde_json::from_slice(&run("cleanup_check",None)?).map_err(|_|"Не удалось проверить удаление собственных правил.")?;if check.owned{return Err("Не все собственные правила удалены.".into());}}
    crate::startup::set(false)?;
    Ok(())
}
#[derive(Deserialize)]
struct PendingApps { chat:bool, anti:bool, blocker:Option<Blocker> }
fn transition_mode(pending:PendingApps,confirm:impl FnOnce(&str)->bool)->SafeResult<&'static str>{
    let (apps,mode)=match (pending.chat,pending.anti){
        (false,false)=>return Ok("setup_parallel"),
        (true,true)=>("ChatGPT и Antigravity","force_both"),
        (true,false)=>("ChatGPT","force_chat"),
        (false,true)=>("Antigravity","force_anti"),
    };
    if confirm(apps){Ok(mode)}else{Err("Операция отменена.".into())}
}
pub fn adopt(parent:isize)->SafeResult<Inspection>{
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW,MB_YESNO,MB_ICONWARNING,MB_DEFBUTTON2,IDYES};
    let pending:PendingApps=serde_json::from_slice(&run("prepare_transition",None)?).map_err(|_|map_error(20))?;
    let cutoff=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|map_error(20))?.as_millis() as u64;
    let process=pending.blocker.as_ref().filter(|b|b.valid()).map(|b|format!(" {}",b.label())).unwrap_or_default();
    let mode=transition_mode(pending,|apps|{
        if parent==0{return false;}
        let text=wide(std::ffi::OsStr::new(&format!(
            "Не удалось дождаться закрытия приложений ({apps}).{process}\n\nПринудительно завершить проверенные процессы самих приложений и продолжить переход? Несохранённые данные могут быть потеряны. Закрытые приложения не откроются автоматически.\n\n«Нет» — отменить переход."
        )));
        let title=wide(std::ffi::OsStr::new("No Proxy, No Party — переход на новую защиту"));
        unsafe{MessageBoxW(parent as _,text.as_ptr(),title.as_ptr(),MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)==IDYES}
    })?;
    if mode!="setup_parallel"{
        let remaining:PendingApps=serde_json::from_slice(&run_before(mode,None,cutoff)?).map_err(|_|map_error(20))?;
        if remaining.chat || remaining.anti{return Err(blocked(map_error(10),remaining.blocker));}
    }
    elevation("setup_parallel").map_err(|e|phase_error(e,"setup",false))?;
    let state=inspect(true).map_err(|e|phase_error(e,"post_verify",true))?;
    if !state.parallel||!state.configured||state.legacy||(state.chat_installed&&!state.chat_ready)||(state.anti_installed&&!state.anti_ready){return Err(state.detailed("post_verify"));}
    Ok(state)
}
fn valid_identity(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn launch_permit(verified:&Inspection,target:Option<Target>)->SafeResult<(&str,&str,&str)>{
    if verified.legacy{return Err(map_error(11));}
    if matches!(verified.verification_code,26|28|29|30){return Err(verified.verification_error_detailed());}
    if target.is_some_and(|t|!verified.ready(t)){return Err(map_error(16));}
    let checked=|key:&Option<String>|key.as_deref().is_some_and(valid_identity);
    if !checked(&verified.chat_identity)||!checked(&verified.anti_identity){return Err(map_error(30));}
    let chrome=if matches!(target,Some(Target::Chrome)){
        if !checked(&verified.chrome_identity){return Err(map_error(30));}
        verified.chrome_identity.as_deref().unwrap()
    }else{""};
    Ok((verified.chat_identity.as_deref().unwrap(),verified.anti_identity.as_deref().unwrap(),chrome))
}
/// Deployment no longer checks Firewall here. App identity is freshly discovered,
/// then compared only against this instance's previously checked inventory.
pub fn launch(t:Target,verified:&Inspection)->SafeResult<()>{
    let permit=launch_permit(verified,Some(t))?;
    run_with_permit(if verified.parallel{"launch_parallel"}else{"launch"},Some(t),0,Some(permit)).map(|_|())
}
pub fn validate_inventory(verified:&Inspection)->SafeResult<()>{
    let permit=launch_permit(verified,None)?;
    run_with_permit(if verified.parallel{"inventory_parallel"}else{"inventory"},None,0,Some(permit)).map(|_|())
}
// Only explicit ordinary launch errors leave an already-owned gateway running.
// Unknown errors and changed inventory invalidate the previous verdict.
pub fn launch_protection_lost(message:&str)->bool{
    let (base,_,_)=error_details(message);
    ![10,12,13,16,31].into_iter().any(|code|base==map_error(code))
}
#[derive(Deserialize)]#[serde(rename_all="camelCase")]
pub struct ShortcutResult{pub original_icon:bool,pub refreshed:bool}
pub(crate) fn valid_shortcut_destination(path:&std::path::Path)->bool{
    use std::path::{Component,Prefix};
    if !path.is_absolute()||path.extension().and_then(|e|e.to_str()).is_none_or(|e|!e.eq_ignore_ascii_case("lnk")){return false;}
    if !matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)|Prefix::UNC(_, _))){return false;}
    path.components().all(|c|match c{
        Component::Prefix(_)|Component::RootDir=>true,
        Component::Normal(s)=>s.to_str().is_some_and(|s|{
            let stem=s.split('.').next().unwrap_or("").to_ascii_uppercase();
            let reserved=matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$")
                ||stem.len()==4&&(stem.starts_with("COM")||stem.starts_with("LPT"))&&matches!(stem.as_bytes()[3],b'1'..=b'9');
            !s.is_empty()&&!reserved&&!s.ends_with([' ','.'])&&!s.chars().any(|c|c.is_control()||matches!(c,'<'|'>'|':'|'"'|'|'|'?'|'*'))
        }),
        _=>false,
    })
}
pub fn shortcut(t:Target,path:&std::path::Path)->SafeResult<ShortcutResult>{
    if !valid_shortcut_destination(path){return Err("Выберите допустимый файл ярлыка с расширением .lnk.".into());}
    serde_json::from_slice(&run_with_destination("shortcut",Some(t),0,None,Some(path))?).map_err(|_|"Не удалось подтвердить создание ярлыка.".into())
}
#[derive(Deserialize)]#[serde(rename_all="camelCase")]
pub struct LegacyInspection{pub blocker:Option<Blocker>,pub present:bool,pub rule_count:u32,pub active_rule_count:u32,pub uncovered:u32,pub unknown:u32,pub task_present:bool,pub task_running:bool,pub task_enabled:bool,pub gateway_running:bool,pub apps_running:bool,pub flag_present:bool,pub startup_present:bool}
pub fn migration_inspect()->SafeResult<LegacyInspection>{serde_json::from_slice(&run("migration_inspect",None)?).map_err(|_|"Не удалось подтвердить состояние прежнего ProxyGateway. Ничего не изменено.".into())}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn selected_shortcut_filename_is_absolute_lnk_only(){
        use std::path::Path;
        for path in [r"C:\Saved\Custom name proxy.lnk",r"D:\Ярлыки\Программа.LNK",r"\\example\share\Selected link.lnk"]{
            assert!(valid_shortcut_destination(Path::new(path)),"{path}");
        }
        for path in [r"relative.lnk",r"C:relative.lnk",r"C:\Saved\..\x.lnk",r"C:\Saved\x.txt",r"C:\Saved\x.txt:stream.lnk",r"\\.\C:\x.lnk",r"\\?\C:\x.lnk",r"C:\Saved\NUL.lnk",r"C:\Saved\x.lnk."]{
            assert!(!valid_shortcut_destination(Path::new(path)),"{path}");
        }
    }
    #[test]fn bounded_progress_and_transport(){
        let w=Watch::begin("collect");record(w.0,"PMRULE 0/28");record(w.0,"PMRULE 7/28");record(w.0,"PMRULE 1/28");record(w.0,"PMRULE 29/28");record(w.0,"PMRULE 28/9999");record(w.0,"junk");assert_eq!(firewall_progress().unwrap().checked,7);
        let next=Watch::begin("setup");drop(w);record(next.0.wrapping_sub(1),"PMRULE 28/28");assert_eq!(firewall_progress().unwrap().phase,"setup");drop(next);assert!(firewall_progress().is_none());
        assert_eq!(timeout("inspect_parallel").as_secs(),210);assert_eq!(timeout("port_owner").as_secs(),45);
        let src=source("setup",None,None);let arg=ps_argument("setup",None,None);
        assert!(ps_argument("inspect",None,None).contains("[Console]::In.ReadToEnd()"));
        assert_eq!(STANDARD.decode(arg.split('\'').nth(1).unwrap()).unwrap(),src.as_bytes());
    }
    #[test]fn verifier_rollback_diagnostics(){for code in [28,29]{assert_eq!(Inspection{verification_code:code,..Inspection::default()}.verification_error(),map_error(code));for mode in ["setup","setup_parallel"]{let msg=command_error(code+100,mode,None);assert_eq!(msg,format!("{}{}",map_error(code),REMAINING));assert_eq!(issue_for(&msg),issue_for(&map_error(code)));}}}
    #[test]fn structured_verifier_diagnostics(){
        for (code,store,input,reason) in [
            (24,Some("persistent"),"missing","missing"),(25,Some("active"),"filter_count","filter_count"),
            (26,None,"access","access"),(29,None,"query_failed","query_failed"),(28,None,"timeout","timeout"),
            (29,None,"secret/raw","runtime")
        ]{
            let ins=Inspection{verification_code:code,verification_reason:Some(input.into()),..Inspection::default()};
            let expected=FirewallDiagnostic{phase:"inspect",store,reason};
            assert_eq!(ins.verification_diagnostic(),Some(expected.clone()));
            let msg=ins.verification_error_detailed();
            assert_eq!(operation_diagnostic(&msg),Some(expected));
            assert_eq!(error_details(&msg).0,ins.verification_error());
            assert_eq!(issue_for(&msg),issue_for(&ins.verification_error()));
            assert!(!msg.contains("secret/raw"));
            let post=phase_error(msg,"post_verify",true);
            assert_eq!(operation_diagnostic(&post).unwrap().phase,"post_verify");
        }
        let setup=phase_error(command_error(129,"setup_parallel",None),"setup",false);
        assert_eq!(operation_diagnostic(&setup),Some(FirewallDiagnostic{phase:"setup",store:None,reason:"runtime"}));
        assert!(error_details(&setup).0.ends_with(REMAINING));
        assert_eq!(issue_for(&setup),Some("windows"));
        assert!(operation_diagnostic("x\nPMVERIFY inspect:invalid:secret").is_none());
    }
    #[test]fn launch_gate_classification(){
        for code in [11,14,24,25,26,28,29,30,20]{assert!(launch_protection_lost(&map_error(code)));}
        for code in [10,12,13,16,31]{assert!(!launch_protection_lost(&map_error(code)));}
        assert!(launch_protection_lost("unknown failure"));
    }
    #[test]fn cached_launch_requires_verified_current_session_inventory(){
        let mut v=Inspection{chat_ready:true,chrome_installed:true,..Inspection::default()};
        assert!(launch_permit(&v,Some(Target::Chatgpt)).is_err()); // no process-local identity
        v.chat_identity=Some("a".repeat(64));v.anti_identity=Some("b".repeat(64));
        assert!(launch_permit(&v,Some(Target::Chatgpt)).is_ok());
        assert!(launch_permit(&v,None).is_ok());
        assert!(launch_permit(&v,Some(Target::Antigravity)).is_err()); // no confirmed rules
        assert!(launch_permit(&v,Some(Target::Chrome)).is_err());
        v.chrome_identity=Some("c".repeat(64));assert!(launch_permit(&v,Some(Target::Chrome)).is_ok());
        v.legacy=true;assert!(launch_permit(&v,Some(Target::Chatgpt)).is_err());v.legacy=false;
        for code in [26,28,29,30]{v.verification_code=code;assert!(launch_permit(&v,Some(Target::Chatgpt)).is_err());assert!(launch_permit(&v,Some(Target::Chrome)).is_err());assert!(launch_permit(&v,None).is_err());}v.verification_code=0;
        v.anti_identity=Some("INVALID".into());assert!(launch_permit(&v,Some(Target::Chatgpt)).is_err());
        for mode in ["launch","launch_parallel","inventory","inventory_parallel"]{
            let code=source(mode,Some(Target::Chatgpt),None);
            assert!(code.contains("Discovery-Check"));
            for forbidden in ["Get-NetFirewall","New-NetFirewall","Remove-NetFirewall","Profiles-OK","Test-Pairs","Inspect-Protection","function Legacy {"]{
                assert!(!code.contains(forbidden),"{mode} includes {forbidden}");
            }
            assert_eq!(timeout(mode).as_secs(),45);
        }
        let code=source("inspect",None,None);assert!(code.contains("Inspect-Protection")&&code.contains("Get-NetFirewallApplicationFilter"));
    }
    #[test] fn long_static_script_transport_works_in_windows_powershell(){
        let mut child=Command::new(ps().unwrap()).args(["-NoLogo","-NoProfile","-NonInteractive","-Command",&ps_argument("targeted",None,None)])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).creation_flags(NO_WINDOW).spawn().unwrap();
        let data=format!("# {}\n[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);[Console]::Write('fixture-ok');exit 0","x".repeat(40000));
        child.stdin.take().unwrap().write_all(data.as_bytes()).unwrap();
        let out=child.wait_with_output().unwrap();assert!(out.status.success());assert_eq!(out.stdout,b"fixture-ok");
    }
    #[test]fn targeted_observation_only_rebases_complete_matching_proof(){
        let old=Inspection{verification_code:12,configured:true,chat_ready:true,chat_installed:true,
            chat_identity:Some("a".repeat(64)),anti_identity:Some("b".repeat(64)),chrome_identity:Some("c".repeat(64)),
            policy_signal:Some("d".repeat(64)),policy_stamp:Some("e".repeat(64)),targeted_key:Some("f".repeat(64)),..Inspection::default()};
        let r=||TargetObservation{policy_signal:"1".repeat(64),policy_stamp:"2".repeat(64),targeted_key:"f".repeat(64),legacy:false,
            chat_identity:"a".repeat(64),anti_identity:"b".repeat(64),chrome_identity:"c".repeat(64)};
        let current=match_observation(&old,r()).unwrap();
        assert_eq!(current.policy_stamp.as_deref(),Some("2".repeat(64).as_str()));assert_eq!(current.targeted_key,old.targeted_key);
        for case in 0..10 {let mut observation=r();let mut prior=old.clone();match case{
            0=>observation.targeted_key="0".repeat(64),1=>observation.chat_identity="0".repeat(64),
            2=>observation.legacy=true,3=>observation.policy_signal="_".repeat(64),4=>observation.anti_identity="0".repeat(64),
            5=>prior.targeted_key=None,6=>prior.legacy=true,7=>prior.verification_code=29,8=>prior.chat_ready=false,_=>observation.chrome_identity="0".repeat(64),
        };assert!(match_observation(&prior,observation).is_none(),"case {case}");}
        let mut parallel=old.clone();parallel.parallel=true;let mut obs=r();obs.legacy=true;assert!(match_observation(&parallel,obs).is_some());
        assert!(streamed("inspect")&&streamed("inspect_parallel")&&streamed("targeted")&&!streamed("setup"));
        let src=source("targeted",None,None);assert!(src.contains("EnumerateAssociatedInstances")&&src.contains("SetCustomOption('PolicyStore'")&&src.contains("Read-TargetSnapshot $d"));
        for forbidden in ["Remove-NetFirewallRule","New-NetFirewallRule","function Test-Pairs","function Inspect-Protection","Admin-Only","Get-NetFirewallApplicationFilter"]{assert!(!src.contains(forbidden));}
    }
    #[test]fn smart_hint_helpers_do_not_include_deep_verifier(){
        for mode in ["policy_signal","policy_stamp"]{
            let code=source(mode,None,None);
            assert!(code.contains("Policy-Stamp")&&code.contains("RegQueryInfoKeyW"));
            for forbidden in ["Get-NetFirewall","New-NetFirewall","Remove-NetFirewall","Test-Pairs","Inspect-Protection","function Legacy {","Set-ItemProperty","Remove-ItemProperty"]{
                assert!(!code.contains(forbidden),"{mode} includes {forbidden}");
            }
            assert_eq!(code.contains("$d=Discover"),mode=="policy_signal");
        }
        let code=source("inspect",None,None);
        assert!(code.contains("$beforeStamp=Policy-Stamp")&&code.contains("$afterStamp=Policy-Stamp")&&code.contains("$after=Discover"));
        for mode in ["launch","inventory","setup","setup_parallel"]{
            assert!(!source(mode,None,None).contains("RegQueryInfoKeyW"));
        }
    }
    #[test]fn safe_diagnostics(){
        for &(code,key,_) in ISSUES{
            let msg=map_error(code);
            assert_eq!(error_details(&msg).2,Some(key));
            assert_eq!(crate::help::topic_for(&msg),"firewall_unverified");
        }
        let process=|name:&str|Blocker{name:name.into(),pid:421,unverified:true};
        for name in ["ChatGPT.exe","Antigravity.exe","helper-runner.exe"]{
            let msg=blocked(map_error(10),Some(process(name)));
            let (summary,who,_)=error_details(&msg);
            assert_eq!(crate::help::topic_for(summary),"app_running");
            let who=who.unwrap();assert_eq!(who.pid,421);assert_eq!(who.name,name);assert!(who.unverified);
        }
        for name in [r"C:\app.exe","a/b.exe","<bad>.exe","foo\nbar.exe","x.exe --arg","secret@host.exe"]{
            assert_eq!(blocked(map_error(10),Some(process(name))),map_error(10));
        }
        assert!(error_details("arbitrary\n{\"name\":\"x.exe\",\"pid\":4,\"unverified\":false}").1.is_none());
    }
    #[test]fn transition_consent(){
        assert_eq!(transition_mode(PendingApps{chat:false,anti:false,blocker:None},|_|panic!()).unwrap(),"setup_parallel");
        for (chat,anti) in [(true,false),(false,true),(true,true)]{
            assert!(transition_mode(PendingApps{chat,anti,blocker:None},|_|false).is_err());
            assert_eq!(transition_mode(PendingApps{chat,anti,blocker:None},|s|{
                assert_eq!(s.contains("ChatGPT"),chat);
                assert_eq!(s.contains("Antigravity"),anti);
                true
            }).unwrap(),if chat&&anti{"force_both"}else if chat{"force_chat"}else{"force_anti"});
        }
        for m in ["force_both","prepare_transition","setup_parallel","setup","launch_parallel","cleanup"] {
            assert!(ps_argument(m,None,Some("S-1-5-21-1234")).len()<30000);
            let code=source(m,None,Some("S-1-5-21-1234"));
            assert_eq!(code.contains("$ForceApps='both'"),m=="force_both");
        }
    }
    #[test]fn script_bounded_and_no_real_config(){for m in ["port_owner","blocker","inspect","setup","launch","cleanup","cleanup_check","shortcut","migration_inspect","prepare_transition","inspect_parallel","setup_parallel","launch_parallel","inventory","inventory_parallel","policy_signal","policy_stamp"]{let s=ps_argument(m,Some(Target::Chatgpt),Some("S-1-5-21-1234"));assert!(s.len()<30000,"{m}: {}",s.len());}assert!(!SCRIPT.contains("netsh int"));assert!(!SCRIPT.contains("Set-NetFirewallProfile"));assert!(!SCRIPT.contains("Stop-Process"));}
    #[test]fn exact_cleanup_payload(){let decoded=source("cleanup",None,Some("S-1-5-21-1"));assert!(decoded.contains("if($Mode -eq 'cleanup')"));assert!(!decoded.contains("if($Mode -eq 'cleanup_check')"));assert!(decoded.contains("Remove-NetFirewallRule"));}
}
