use crate::{PORT,SafeResult,gateway::{Gateway,find_engine,GatewayLiveness,ProbeTicket,ProbeFailure,ProbeFailureKind},model::{ProxyProfile,ManagerState,Snapshot,Target,data_root,load_profile,save_profile,Catalog,ProfileEntry,Diagnostics,load_catalog,save_catalog,profile_root,validate_name,remove_profile,AppAvailability,ComparisonResult},platform::{self,Inspection}};
use std::{path::PathBuf,net::TcpListener,time::{Duration,Instant}};
use crate::{preferences::{self,StartupMode},history::{self,HistoryKind,HistoryEntry},help::{topic_for,public_error},model::{AppDetail,AppProtection,LegacyMigration},protection_cache::{self,CheckInterval}};
use crate::custom_apps::{AppId,AppRegistry,AppDraft,CustomApp,ProtectionMode,ProxyStrategy};
use crate::model::{AppMenuItem,CustomAppRow};
use std::collections::HashMap;
#[derive(Default)]
struct CustomRuntime{installed:bool,icon:Option<String>,protection_state:Option<&'static str>,verdict:Option<platform::CustomVerdict>}
const PARALLEL_PREF:&str="parallel-protection-v1.json";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum LaunchStep{ConnectVerified,ProbeConnected,StartVerifiedIdentity}
/// No firewall inspection here. The process-local verdict is required before entering this flow;
/// a cold route still proves its TLS probe and the final helper checks current executable identity.
fn run_launch_flow(cold:bool,mut step:impl FnMut(LaunchStep)->SafeResult<()>)->SafeResult<()>{
    if cold{step(LaunchStep::ConnectVerified)?;}
    else{step(LaunchStep::ProbeConnected)?;}
    step(LaunchStep::StartVerifiedIdentity)
}
// Lifetime guard for all production managers and their cleanup CLI. This is intentionally
// independent of Tauri single-instance routing so cleanup cannot race a live permit.
pub struct ProtectionProcessLock{_handle:std::os::windows::io::OwnedHandle}
fn acquire_protection_mutex(name:&str)->SafeResult<ProtectionProcessLock>{
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::{Foundation::{GetLastError,ERROR_ALREADY_EXISTS},System::Threading::CreateMutexW};
    let name:Vec<u16>=name.encode_utf16().chain(std::iter::once(0)).collect();
    let raw=unsafe{CreateMutexW(std::ptr::null(),0,name.as_ptr())};
    if raw.is_null(){return Err("Проверка работающего менеджера недоступна.".into());}
    let exists=unsafe{GetLastError()}==ERROR_ALREADY_EXISTS;
    let handle=unsafe{std::os::windows::io::OwnedHandle::from_raw_handle(raw)};
    if exists{return Err("Закройте работающий менеджер через «Выход».".into());}
    Ok(ProtectionProcessLock{_handle:handle})
}
pub fn acquire_protection_process_lock()->SafeResult<ProtectionProcessLock>{
    acquire_protection_mutex("Global\\NoProxyNoParty.PolicyGate.v1")
}
const RECHECK_PROTECTION:&str="Правила защиты не подтверждены в этом сеансе. Нажмите «Проверить» перед запуском.";
/// Shared decision seam: absent/expired/corrupt proof avoids needless fast reads; a
/// candidate is accepted only after an exact current signal match and durable observation.
fn accept_startup_candidate<P>(candidate:Option<P>,quick:impl FnOnce()->SafeResult<Option<String>>,
    matches:impl FnOnce(&P,&str)->bool,observe:impl FnOnce(&P)->Option<u64>)->Option<(P,u64)>{
    let proof=candidate?;
    let signal=quick().ok().flatten()?;
    if !matches(&proof,&signal){return None;}
    let observed=observe(&proof)?;
    Some((proof,observed))
}
fn complete_protection(i:&Inspection)->bool{
    i.configured && !i.legacy && (!i.chat_installed || i.chat_ready) && (!i.anti_installed || i.anti_ready)
}
fn known_inspection(i:&Inspection)->bool{
    // A verified read can prove rules absent or partial without granting protected launches.
    // Unknown/provider/timeouts and disabled firewall profiles are not usable observations.
    if matches!(i.verification_code,26|28|29|30){return false;}
    if i.verification_code==14 && !i.legacy && (i.chat_installed||i.anti_installed) && !i.configured{return false;}
    true
}
const RECOVERY_DELAYS:[u64;5]=[1,2,5,10,15];
const RECOVERY_WINDOW:Duration=Duration::from_secs(90);
const RECOVERING:&str="Восстанавливаем соединение с прокси. Запуск приложений приостановлен.";
const RECOVERY_EXPIRED:&str="Прокси не ответил после повторных попыток. Подключитесь снова.";
struct Recovery { attempts:usize,due:Instant,until:Instant }
impl Recovery {
    fn new(now:Instant)->Self{Self{attempts:0,due:now+Duration::from_secs(RECOVERY_DELAYS[0]),until:now+RECOVERY_WINDOW}}
    fn due(&self,now:Instant)->bool{now>=self.due}
    fn attempted(&mut self,now:Instant)->bool{
        if self.attempts>=RECOVERY_DELAYS.len() || now>=self.until{return false;}
        self.attempts+=1;true
    }
    fn reschedule(&mut self,now:Instant)->bool{
        if now>=self.until{return false;}
        let Some(delay)=RECOVERY_DELAYS.get(self.attempts) else{return false;};
        self.due=now+Duration::from_secs(*delay);true
    }
}
/// Non-owning background work. Holding this never keeps Xray running and never authorizes
/// a launch. Results can only be committed against the same session/policy/route version.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ProbeRevision { session:u64,policy:u64,route:Option<u64> }
pub struct HealthJob { revision:ProbeRevision, ticket:ProbeTicket, host:&'static str }
impl HealthJob {
    pub fn run(self)->(ProbeRevision,Result<(),ProbeFailure>){
        (self.revision,self.ticket.probe_health(self.host))
    }
}

fn parse_custom_mode(mode:&str)->SafeResult<ProtectionMode>{
    match mode{"proxy"=>Ok(ProtectionMode::ProxyOnly),"protected"=>Ok(ProtectionMode::Protected),_=>Err("Недопустимый режим приложения.".into())}
}
fn choose_custom_exe(parent:isize,language:crate::locale::Language)->SafeResult<Option<PathBuf>>{
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    use std::os::windows::ffi::OsStringExt;
    let mut name=vec![0u16;32768];
    let filter:Vec<u16>=language.pick("Приложения (*.exe)\0*.exe\0\0","Applications (*.exe)\0*.exe\0\0").encode_utf16().collect();
    let title:Vec<u16>=language.pick("Выберите исполняемый файл\0","Select an executable\0").encode_utf16().collect();
    let mut d:OPENFILENAMEW=unsafe{std::mem::zeroed()};
    d.lStructSize=std::mem::size_of_val(&d) as u32;d.hwndOwner=parent as _;
    d.lpstrFilter=filter.as_ptr();d.lpstrTitle=title.as_ptr();d.lpstrFile=name.as_mut_ptr();d.nMaxFile=name.len() as u32;
    d.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_PATHMUSTEXIST|OFN_FILEMUSTEXIST|OFN_NODEREFERENCELINKS;
    if unsafe{GetOpenFileNameW(&mut d)}==0{
        if unsafe{CommDlgExtendedError()}==0{return Ok(None);}return Err("Не удалось открыть диалог выбора файла.".into());
    }
    let end=name.iter().position(|v|*v==0).ok_or("Недопустимый путь приложения.")?;
    Ok(Some(PathBuf::from(std::ffi::OsString::from_wide(&name[..end]))))
}
fn shortcut_name(label:&str)->String{
    let label:String=label.chars().take(64).map(|c|if c.is_control()||matches!(c,'<'|'>'|':'|'"'|'/'|'\\'|'|'|'?'|'*'){'_'}else{c}).collect();
    let label=label.trim().trim_end_matches('.');
    format!("{} proxy.lnk",if label.is_empty(){"App"}else{label})
}
fn custom_shortcut_name(app:&CustomApp)->String{shortcut_name(&app.label)}
fn builtin_shortcut_name(t:Target)->String{shortcut_name(match t{Target::Chatgpt=>"ChatGPT",Target::Antigravity=>"Antigravity",Target::Chrome=>"Chrome"})}
fn choose_shortcut_path(parent:isize,language:crate::locale::Language,name:&str)->SafeResult<Option<PathBuf>>{
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    use std::os::windows::ffi::OsStringExt;
    let mut buffer=vec![0u16;32768];
    let suggested:Vec<_>=name.encode_utf16().collect();
    if suggested.len()>=buffer.len(){return Err("Недопустимое имя ярлыка.".into());}
    buffer[..suggested.len()].copy_from_slice(&suggested);
    let filter:Vec<u16>=language.pick("Ярлыки (*.lnk)\0*.lnk\0\0","Shortcuts (*.lnk)\0*.lnk\0\0").encode_utf16().collect();
    let title:Vec<u16>=language.pick("Сохранить ярлык\0","Save shortcut\0").encode_utf16().collect();
    let ext:Vec<u16>="lnk\0".encode_utf16().collect();
    let mut d:OPENFILENAMEW=unsafe{std::mem::zeroed()};
    d.lStructSize=std::mem::size_of_val(&d) as u32;d.hwndOwner=parent as _;
    d.lpstrFilter=filter.as_ptr();d.lpstrTitle=title.as_ptr();d.lpstrDefExt=ext.as_ptr();
    d.lpstrFile=buffer.as_mut_ptr();d.nMaxFile=buffer.len() as u32;
    d.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_PATHMUSTEXIST|OFN_NODEREFERENCELINKS|OFN_OVERWRITEPROMPT|OFN_NOREADONLYRETURN;
    if unsafe{GetSaveFileNameW(&mut d)}==0 {
        if unsafe{CommDlgExtendedError()}==0{return Ok(None);}return Err("Не удалось открыть диалог выбора файла.".into());
    }
    let end=buffer.iter().position(|v|*v==0).ok_or("Недопустимый путь ярлыка.")?;
    let file=PathBuf::from(std::ffi::OsString::from_wide(&buffer[..end]));
    if !platform::valid_shortcut_destination(&file){return Err("Выберите допустимый файл ярлыка с расширением .lnk.".into());}
    Ok(Some(file))
}
fn write_custom_shortcut_inner(app:&CustomApp,file:&std::path::Path)->SafeResult<bool>{
    if !platform::valid_shortcut_destination(file){return Err("Выберите допустимый файл ярлыка с расширением .lnk.".into());}
    use std::{process::{Command,Stdio},os::windows::{process::CommandExt,ffi::OsStringExt}};
    // The path is data passed in child-only environment variables, never interpolated into script.
    // The shortcut uses only the manager executable and stable registry ID, never a path/name/index.
    let mut system=vec![0u16;32768];
    let len=unsafe{windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(system.as_mut_ptr(),system.len() as u32)} as usize;
    if len==0||len>=system.len(){return Err("Системный каталог Windows недоступен.".into());}
    let ps=PathBuf::from(std::ffi::OsString::from_wide(&system[..len])).join("WindowsPowerShell\\v1.0\\powershell.exe");
    let manager=std::env::current_exe().map_err(|_|"Путь программы не определён.")?;
    let original_icon=crate::custom_apps::icon_data_uri(std::path::Path::new(&app.exe.path)).is_some();
    let icon_path=if original_icon{std::path::Path::new(&app.exe.path)}else{manager.as_path()};
    let script=r#"$ErrorActionPreference='Stop'
try {
 $file=$env:PM_LINK_DESTINATION
 if(!$file -or $file -notmatch '^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\)' -or [IO.Path]::GetExtension($file) -ine '.lnk'){exit 2}
    $tail=if($file -match '^[A-Za-z]:\\'){$file.Substring(3)}else{$file.Substring(2)}
    foreach($part in $tail.Split('\')){
      if(!$part -or $part -match '[\x00-\x1f<>:"/|?*]|[ .]$' -or $part -match '^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]|CONIN\$|CONOUT\$)(?:\.|$)'){exit 2}
    }
 $parent=[IO.Path]::GetDirectoryName($file)
 if(!$parent -or !(Test-Path -LiteralPath $parent -PathType Container)){exit 2}
 $manager=$env:PM_LINK_MANAGER
 $exe=$env:PM_LINK_ICON
 $id=$env:PM_LINK_ID
 if($id -cnotmatch '^custom-[0-9a-f]{32}$' -or ![IO.Path]::IsPathRooted($manager) -or ![IO.Path]::IsPathRooted($exe)){exit 2}
 if(!(Test-Path -LiteralPath $manager -PathType Leaf) -or !(Test-Path -LiteralPath $exe -PathType Leaf)){exit 2}
 $existing=Get-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
 if($existing -and ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint))){exit 13}
 $w=New-Object -ComObject WScript.Shell
 $a='--launch '+$id
 if($existing){
  $s=$w.CreateShortcut($file)
  if($s.TargetPath -ine $manager -or $s.Arguments -cne $a){exit 13}
  if($s.IconLocation -ine ($exe+',0')){$s.IconLocation=$exe+',0';$s.Save()}
  exit 0
 }
 $temporary=Join-Path $parent ('.pm-shortcut-'+[Guid]::NewGuid().ToString('N')+'.lnk')
 try{
  $s=$w.CreateShortcut($temporary)
  $s.TargetPath=$manager
  $s.Arguments=$a
  $s.WorkingDirectory=[IO.Path]::GetDirectoryName($manager)
  $s.IconLocation=$exe+',0'
  $s.Save()
  try{[IO.File]::Move($temporary,$file)}catch [IO.IOException]{exit 13}
 }finally{if([IO.File]::Exists($temporary)){[IO.File]::Delete($temporary)}}
 exit 0
}catch{exit 20}"#;
    let mut command=Command::new(ps);
    command.args(["-NoProfile","-NoLogo","-NonInteractive","-Command",script])
        .env("PM_LINK_DESTINATION",file)
        .env("PM_LINK_MANAGER",&manager).env("PM_LINK_ICON",icon_path).env("PM_LINK_ID",app.id.as_str());
    let mut child=command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(0x08000000).spawn()
        .map_err(|_|"Не удалось создать ярлык.")?;
    let until=Instant::now()+Duration::from_secs(15);
    loop{
        match child.try_wait(){
            Ok(Some(s)) if s.success()=>return Ok(original_icon),
            Ok(Some(s)) if s.code()==Some(13)=>return Err("Обнаружен конфликт ярлыка; ничего не перезаписано.".into()),
            Ok(Some(_))=>return Err("Не удалось создать ярлык.".into()),
            Ok(None) if Instant::now()<until=>std::thread::sleep(Duration::from_millis(60)),
            _=>{let _=child.kill();let _=child.wait();return Err("Не удалось создать ярлык вовремя.".into());}
        }
    }
}

pub struct Controller {
    pub profile:ProxyProfile, pub state:ManagerState, root:PathBuf,catalog:Catalog,catalog_valid:bool,history_valid:bool,fixture_profiles:std::collections::HashMap<String,ProxyProfile>,
    recovery:Option<Recovery>,health_revision:u64,route_generation:Option<u64>,
    parallel_allowed:bool, protection_verdict_stale:bool, inspection:Inspection, gateway:Option<Gateway>, last_probe:Instant, last_protection_check_ms:Option<u64>, probe_host:&'static str,
    startup_inspection_attempted:bool, session_inspection_usable:bool, last_firewall_check_at:Option<u64>,
    check_interval:CheckInterval, cache_saved:bool, last_signal_at:Option<u64>,
    policy_revision:u64,
    registry:AppRegistry,registry_valid:bool,custom_initialized:bool,custom_runtime:HashMap<String,CustomRuntime>,
    presence:crate::app_presence::PresenceCache,
    startup_connect_consumed:bool,
    #[cfg(test)] full_inspection_count:usize,
}
impl Controller {
    pub fn new()->SafeResult<Self>{
        let root=data_root()?;
        let (catalog,cat_err)=match load_catalog(&root){Ok(c)=>(c,None),Err(e)=>(Catalog::default(),Some(e))};
        let catalog_valid=cat_err.is_none();let (profile,err)=if !catalog_valid{(ProxyProfile::default(),cat_err)}else{match profile_root(&root,&catalog.selected_id,false).and_then(|d|load_profile(&d)){Ok(p)=>(p,None),Err(e)=>(ProxyProfile::default(),Some(e))}};
        let mut state=ManagerState::default();
        if let Some(e)=err{state.message=e;state.has_error=true;}
        match preferences::load_auto_connect(&root){Ok(v)=>state.auto_connect=v,Err(e)=>{if !state.has_error{state.message=e;state.has_error=true;}}}
        match preferences::load_startup_mode(&root){Ok(v)=>state.autostart_mode=v,Err(e)=>{if !state.has_error{state.message=e;state.has_error=true;}}}
        match crate::startup::current_mode(){Ok(Some(v))=>{state.autostart=true;state.autostart_mode=v;},Ok(None)=>{},Err(e)=>{if !state.has_error{state.message=e;state.has_error=true;}}}
        let history_valid=match history::load_history(&root){Ok(entries)=>{state.history=entries;true},Err(e)=>{if !state.has_error{state.message=e;state.has_error=true;}false}};
        let parallel_allowed=preferences::read_json::<bool>(&root,PARALLEL_PREF,64).ok().flatten().unwrap_or(false);
        let check_interval=match protection_cache::load_interval(&root){
            Ok(v)=>v,Err(e)=>{if !state.has_error{state.message=e;state.has_error=true;}CheckInterval::Startup}
        };
        let (registry,registry_valid)=match AppRegistry::load(&root){
            Ok(r)=>(r,true),Err(e)=>{if !state.has_error{state.message=e;state.has_error=true;}(AppRegistry::default(),false)}
        };
        Ok(Self{startup_connect_consumed:false,presence:Default::default(),registry,registry_valid,custom_initialized:false,custom_runtime:HashMap::new(),recovery:None,health_revision:0,route_generation:None,parallel_allowed,protection_verdict_stale:false,profile,state,root,catalog,catalog_valid,history_valid,fixture_profiles:Default::default(),inspection:Inspection::default(),gateway:None,last_probe:Instant::now(),last_protection_check_ms:None,probe_host:"chatgpt.com",startup_inspection_attempted:false,session_inspection_usable:false,last_firewall_check_at:None,check_interval,cache_saved:false,last_signal_at:None,policy_revision:0,#[cfg(test)] full_inspection_count:0})
    }
    #[cfg(debug_assertions)]
    pub fn fixture()->Self{
        let mut state=ManagerState::default();state.fixture=true;state.message="Тестовый режим: никаких реальных изменений Windows.".into();
        let inspection=Inspection{chat_installed:true,anti_installed:true,chrome_installed:true,chat_version:Some("1.2.3.4".into()),anti_version:Some("1.2.3".into()),chrome_version:Some("130.0.0.0".into()),..Default::default()};
        let mut c=Self{startup_connect_consumed:false,presence:Default::default(),registry:AppRegistry::default(),registry_valid:true,custom_initialized:false,custom_runtime:HashMap::new(),recovery:None,health_revision:0,route_generation:None,parallel_allowed:false,protection_verdict_stale:false,profile:ProxyProfile::default(),state,root:PathBuf::new(),catalog:Catalog::default(),catalog_valid:true,history_valid:true,fixture_profiles:Default::default(),inspection:Inspection::default(),gateway:None,last_probe:Instant::now(),last_protection_check_ms:None,probe_host:"chatgpt.com",startup_inspection_attempted:false,session_inspection_usable:false,last_firewall_check_at:None,check_interval:CheckInterval::Weekly,cache_saved:false,last_signal_at:None,policy_revision:0,#[cfg(test)] full_inspection_count:0};c.apply_inspection(inspection);c
    }
    /// Display-only work plan. The native observation runs off the controller
    /// lock, never uses profile secrets, the network, or Windows policy.
    pub fn plan_app_presence(&self)->Option<crate::app_presence::PresenceJob>{
        (!self.state.fixture).then(||crate::app_presence::PresenceJob::new(self.presence.revision,&self.registry,None))
    }
    pub fn accept_app_presence(&mut self,obs:crate::app_presence::Observation)->bool{self.presence.accept(obs)}
    fn already_open(&mut self,id:&str)->bool{
        use crate::app_presence::{PresenceJob,RunningState};
        let state=if self.state.fixture{self.presence.state(id,true)}
                  else{PresenceJob::new(self.presence.revision,&self.registry,Some(id)).single(id)};
        self.presence.observe_one(id,state);
        if state==RunningState::Running || self.presence.recent(id){
            self.state.message=if state==RunningState::Running{"Приложение уже запущено."}else{"Приложение запускается."}.into();
            self.state.has_error=false;true
        }else{false}
    }
    fn record_application_start(&mut self,id:&str){
        self.presence.started(id,self.state.fixture);
        if !self.state.fixture{
            use crate::app_presence::{PresenceJob,RunningState};
            if PresenceJob::new(self.presence.revision,&self.registry,Some(id)).single(id)==RunningState::Running{
                self.presence.observe_one(id,RunningState::Running);
            }
        }
    }
    pub fn snapshot(&self)->Snapshot{
        let mut status=self.state.clone();
        if status.recovering{status.connected=false;status.can_launch=false;status.can_launch_chrome=false;}
        // Diagnostics belong to this operation's error, never a previous inspection.
        status.protection_diagnostic=None;
        status.protection_verdict_stale=self.protection_verdict_stale;
        if status.has_error{
            status.protection_diagnostic=platform::operation_diagnostic(&status.message);
            let (summary,blocker,issue)=platform::error_details(&status.message);
            status.blocker=blocker;
            status.protection_issue=issue;
            // An error from a completed read can describe genuinely absent rules. It does
            // not by itself make a fresh, known separate-Chrome verdict unknown.
            status.rules_may_remain=issue.is_some() && summary.ends_with(platform::REMAINING);
            status.message=summary.to_string();
        }
        status.protection_checked_at=self.last_firewall_check_at;
        status.protection_check_interval=self.check_interval;
        status.protection_next_check_at=self.next_full_at();
        status.protection_signal_checked_at=self.last_signal_at;
        status.protection_signal_available=self.inspection.policy_stamp.is_some() && self.session_inspection_usable;
        status.protection_cache_saved=self.cache_saved;
        status.protection_session_ready=self.session_inspection_usable && !status.protection_verdict_stale && !self.inspection.legacy &&
            (!self.state.legacy_migration.present||self.inspection.parallel);
        if status.protection_verdict_stale || !self.session_inspection_usable {
            // A failed protection operation cannot reaffirm a previous successful snapshot even
            // after unrelated successful commands. The actual live policy checks stay untouched.
            status.protection_configured=false;status.chat_ready=false;status.anti_ready=false;
            status.can_launch=false;status.can_launch_chrome=false;status.app_protection.chatgpt.protected=false;
            status.app_protection.antigravity.protected=false;
        }
        status.error_code=if status.has_error{Some(topic_for(&status.message).into())}else{None};
        status.help_topic=status.error_code.clone().or_else(||if status.message.contains("иконкой менеджера"){Some("shortcut_icon".into())}else if self.inspection.legacy{Some("legacy_proxygateway".into())}else{None});
        // User-facing summaries are static categories; never return an arbitrary error.
        if status.has_error{status.message=public_error(&status.message).into();}
        if let Some(e)=status.connection_info_error.as_mut(){*e=public_error(e).into();}
        if let Some(e)=status.comparison_error.as_mut(){if e!="Сравнение отменено; показаны полученные результаты."{*e=public_error(e).into();}}
        if let Some(e)=status.diagnostics.message.as_mut(){
            if !matches!(e.as_str(),"Проверка соединения пройдена."|"Замер выполнен."|"Тестовый замер выполнен."|"Замер отменён."){*e=public_error(e).into();}
        }
        for r in &mut status.comparison{
            if !r.available||!matches!(r.message.as_str(),"Проверка пройдена."|"Тестовая проверка пройдена."){r.message=public_error(&r.message).into();}
        }
        let (app_menu,custom_apps)=self.app_snapshot(status.protection_session_ready && !status.recovering);
        Snapshot{status,profile:self.profile.public_copy(),profiles:self.catalog.summaries(),selected_profile_id:self.catalog.selected_id.clone(),app_menu,custom_apps,app_registry_valid:self.registry_valid}
    }
    fn apply_inspection(&mut self,ins:Inspection){
        #[cfg(test)] {self.full_inspection_count+=1;}
        let now=protection_cache::now();
        self.last_signal_at=None;
        self.apply_observation(ins,now);
    }
    fn apply_observation(&mut self,ins:Inspection,checked_at:Option<u64>){
        self.policy_revision=self.policy_revision.wrapping_add(1);
        self.session_inspection_usable=known_inspection(&ins)&&checked_at.is_some();
        if self.session_inspection_usable{self.last_firewall_check_at=checked_at;}
        self.cache_saved=false;
        if !self.session_inspection_usable{self.protection_verdict_stale=true;}
        // Only a freshly confirmed policy for every installed protected target can clear
        // a stale verdict. Old legacy rules and partial validation do not count.
        if self.session_inspection_usable && !ins.legacy &&
             (complete_protection(&ins) || (!ins.chat_installed && !ins.anti_installed)) {
            self.protection_verdict_stale=false;
        }
        fn detail(installed:bool,version:&Option<String>,protected:bool,old:&AppDetail)->AppDetail{
            let changed=old.changed||(old.version.is_some()&&version.is_some()&&old.version!=*version);
            AppDetail{installed,version:version.clone(),protected,changed}
        }
        let old=&self.state.app_protection;
        self.state.app_protection=AppProtection{
            chatgpt:detail(ins.chat_installed,&ins.chat_version,ins.chat_ready&&!ins.legacy,&old.chatgpt),
            antigravity:detail(ins.anti_installed,&ins.anti_version,ins.anti_ready&&!ins.legacy,&old.antigravity),
            chrome:detail(ins.chrome_installed,&ins.chrome_version,false,&old.chrome)};
        if ins.legacy{
            self.state.legacy_migration.present=true;self.state.legacy_migration.eligible=false;
            if !self.state.legacy_migration.checked{self.state.legacy_migration.reason="Обнаружена прежняя защита. Проверка переноса не изменяет конфигурацию.".into();}
        }else{self.state.legacy_migration=LegacyMigration::default();}
        self.inspection=ins;
        self.state.protection_configured=self.inspection.configured;self.state.chat_ready=self.inspection.chat_ready;self.state.anti_ready=self.inspection.anti_ready;self.state.app_availability=AppAvailability{chatgpt:self.inspection.chat_installed,antigravity:self.inspection.anti_installed,chrome:self.inspection.chrome_installed};
        self.state.firewall=if self.inspection.legacy{"ProxyGateway · проверьте совместимость".into()}
            else if self.inspection.parallel{"Правила проверены. Прежняя защита сохранена.".into()}
            else if self.inspection.configured{
                format!("Правила проверены: ChatGPT {}, Antigravity {}",if self.inspection.chat_ready{"✓"}else{"—"},if self.inspection.anti_ready{"✓"}else{"—"})
            }else{"Защита не настроена или не подтверждена".into()};
        self.state.chrome_availability=if self.inspection.chrome_installed{"Отдельный профиль Chrome; системная блокировка не применяется.".into()}else{"Доверенная установка Chrome не найдена.".into()};
        self.state.can_launch=self.state.connected && self.inspection.configured && !self.inspection.legacy;
        self.state.can_launch_chrome=self.state.connected && self.inspection.chrome_installed && !self.inspection.legacy;
    }
    fn next_full_at(&self)->Option<u64>{
        if !self.session_inspection_usable || self.protection_verdict_stale{return None;}
        self.last_firewall_check_at.and_then(|at|self.check_interval.next_full_at(at))
    }
    fn invalidate_session_only(&mut self){
        self.policy_revision=self.policy_revision.wrapping_add(1);
        for runtime in self.custom_runtime.values_mut(){
            if runtime.verdict.take().is_some(){runtime.protection_state=Some("stale");}
        }
        self.session_inspection_usable=false;self.protection_verdict_stale=true;
        self.inspection.policy_signal=None;self.inspection.policy_stamp=None;
        self.cache_saved=false;
        self.state.firewall="Правила Windows не подтверждены. Требуется ручная проверка.".into();
    }
    /// Invalidate durable proof before *any* new full attempt or owned rule mutation.
    /// If storage cannot be invalidated, fail closed without running the operation.
    fn clear_durable(&mut self)->SafeResult<()>{
        self.cache_saved=false;
        if self.state.fixture{return Ok(());}
        if let Err(e)=protection_cache::invalidate(&self.root){
            self.invalidate_session_only();self.stop_gateway();return Err(e);
        }
        Ok(())
    }
    fn invalidate_protection(&mut self){
        self.invalidate_session_only();
        let _=self.clear_durable(); // current permit is denied even if storage is unavailable
    }
    fn prepare_protection_mutation(&mut self)->SafeResult<()>{
        self.invalidate_session_only();
        self.clear_durable()
    }
    fn persist_current_proof(&mut self){
        self.cache_saved=false;
        if self.state.fixture || self.check_interval==CheckInterval::Startup || !self.session_inspection_usable ||
           self.protection_verdict_stale || self.inspection.legacy{return;}
        if let (Some(at),Some(signal))=(self.last_firewall_check_at,self.inspection.policy_signal.as_deref()){
            self.cache_saved=protection_cache::save(&self.root,&self.inspection,signal,at,self.parallel_allowed).is_ok();
        }
    }
    pub fn set_protection_check_interval(&mut self,interval:CheckInterval)->SafeResult<()>{
        if interval==self.check_interval{return Ok(());}
        // Switching to startup-only persistence never leaves an older durable positive proof.
        if interval==CheckInterval::Startup{self.clear_durable()?;}
        if !self.state.fixture{protection_cache::save_interval(&self.root,interval)?;}
        self.check_interval=interval;
        self.policy_revision=self.policy_revision.wrapping_add(1);
        // Daily/weekly changes preserve receipt and observed-at high-water unchanged.
        // Never create a new persisted receipt from an older in-memory/cache-restored result.
        if self.session_inspection_usable && !self.protection_verdict_stale{self.state.has_error=false;self.state.message="Период проверки при запуске изменён.".into();}Ok(())
    }
    fn require_session_verdict(&self)->SafeResult<()>{
        if !self.session_inspection_usable || self.protection_verdict_stale{return Err(RECHECK_PROTECTION.into());}
        if self.inspection.legacy || (self.state.legacy_migration.present && !self.inspection.parallel){
            return Err("Найден прежний ProxyGateway. Рабочий шлюз не изменён; требуется отдельный перенос или проверка.".into());
        }
        Ok(())
    }
    /// One startup decision: use a complete, unexpired durable proof only after matching a
    /// fresh combined app+policy signal. Otherwise make one full attempt.
    pub fn initialize_protection(&mut self)->SafeResult<()>{
        if self.startup_inspection_attempted{
            return if self.session_inspection_usable && !self.protection_verdict_stale{Ok(())}else{Err(RECHECK_PROTECTION.into())};
        }
        self.startup_inspection_attempted=true;
        if !self.state.fixture && self.check_interval!=CheckInterval::Startup{
            if let Some(now)=protection_cache::now(){
                if let Some(proof)=protection_cache::load(&self.root,self.check_interval,now,self.parallel_allowed){
                    let signal=platform::quick_signal().ok().flatten();
                    let fast=accept_startup_candidate(Some(&proof),||Ok(signal.clone()),
                        |p,s|p.matches_signal(s),|p|{
                            let observed=protection_cache::now()?;
                            if !p.next_full_at(self.check_interval).is_some_and(|due|observed<due){return None;}
                            protection_cache::record_observed(&self.root,p,observed).ok()?;
                            Some(observed)
                        }).map(|(_,observed)|(proof.inspection.clone(),observed));
                    let restored=fast.or_else(||{
                        let signal=signal.as_ref()?;
                        if proof.matches_signal(signal){return None;} // original observation could not be recorded
                        let current=platform::targeted_match(&proof.inspection)?;
                        if current.policy_signal.as_ref()!=Some(signal){return None;}
                        let observed=protection_cache::now()?;
                        if !proof.next_full_at(self.check_interval).is_some_and(|due|observed<due){return None;}
                        protection_cache::record_rebased(&self.root,&proof,&current,observed).ok()?;
                        Some((current,observed))
                    });
                    if let Some((inspection,observed))=restored{
                        self.last_signal_at=Some(observed);
                        self.apply_observation(inspection,Some(proof.checked_at));
                        self.cache_saved=true;return Ok(());
                    }
                }
            }
        }
        self.refresh()?;
        if !self.session_inspection_usable{return Err(self.inspection.verification_error_detailed());}
        Ok(())
    }
    fn refresh(&mut self)->SafeResult<()>{
        // Never allow an older persisted positive verdict to survive a new failed check.
        self.clear_durable()?;
        if self.state.fixture{
            let i=self.inspection.clone();
            self.apply_inspection(i);
            return Ok(());
        }
        match platform::inspect(self.parallel_allowed){
            Ok(i)=>{
                let unknown=!known_inspection(&i);
                let lost=self.gateway.is_some() && (unknown || i.legacy || self.inspection.chat_ready&&!i.chat_ready || self.inspection.anti_ready&&!i.anti_ready);
                let reason=if i.legacy{"Найден прежний ProxyGateway. Рабочий шлюз не изменён; требуется отдельный перенос или проверка.".into()}else{i.verification_error_detailed()};
                self.apply_inspection(i);
                if lost{self.invalidate_protection();self.stop_gateway();return Err(reason);}
                self.persist_current_proof();
                Ok(())
            }
            Err(e)=>{
                self.apply_observation(Inspection::default(),None);self.invalidate_protection();if self.gateway.is_some(){self.stop_gateway();}
                Err(e)
            }
        }
    }
    pub fn save(&mut self,p:ProxyProfile)->SafeResult<()>{
        if !self.catalog_valid{return Err("Каталог профилей повреждён; сохранение отменено до восстановления.".into());}if self.gateway.is_some()||self.state.connected{return Err("Выключите подключение перед изменением профиля.".into());}
        let p=p.merge_password(&self.profile)?;
        if self.state.fixture{self.fixture_profiles.insert(self.catalog.selected_id.clone(),p.clone());}else{save_profile(&profile_root(&self.root,&self.catalog.selected_id,true)?,&p)?;}
        self.profile=p;self.clear_measurements(); self.state.message="Профиль сохранён".into();self.state.has_error=false;Ok(())
    }
    fn clear_measurements(&mut self){self.state.connection_info=None;self.state.connection_info_error=None;self.state.diagnostics=Diagnostics::default();self.state.comparison.clear();self.state.comparison_error=None;}
    fn require_off(&self)->SafeResult<()>{if !self.catalog_valid{return Err("Каталог профилей повреждён; операции отменены до восстановления.".into());}if self.gateway.is_some()||self.state.connected{Err("Выключите прокси перед сменой профиля.".into())}else{Ok(())}}
    fn persist_catalog(&self,c:&Catalog)->SafeResult<()>{if self.state.fixture{Ok(())}else{save_catalog(&self.root,c)}}
    fn read_profile(&self,id:&str)->SafeResult<ProxyProfile>{
        if self.state.fixture{Ok(self.fixture_profiles.get(id).cloned().unwrap_or_default())}else{load_profile(&profile_root(&self.root,id,false)?)}
    }
    pub fn create_profile(&mut self,name:String)->SafeResult<()>{
        self.require_off()?;if self.catalog.entries.len()>=40{return Err("Максимум 40 профилей.".into());}
        let name=validate_name(&name)?;if self.catalog.entries.iter().any(|e|e.name.eq_ignore_ascii_case(&name)||e.name.to_lowercase()==name.to_lowercase()){return Err("Название профиля уже используется.".into());}let mut next=self.catalog.clone();let id=next.new_id();
        next.entries.push(ProfileEntry{id:id.clone(),name});next.selected_id=id;
        self.persist_catalog(&next)?;self.catalog=next;self.profile=ProxyProfile::default();self.clear_measurements();self.state.message="Новый профиль. Введите параметры прокси.".into();self.state.has_error=false;Ok(())
    }
    pub fn select_profile(&mut self,id:String)->SafeResult<()>{
        self.require_off()?;if !self.catalog.entries.iter().any(|p|p.id==id){return Err("Профиль не найден.".into());}
        let p=self.read_profile(&id)?;let mut next=self.catalog.clone();next.selected_id=id;self.persist_catalog(&next)?;self.catalog=next;self.profile=p;self.clear_measurements();self.state.message="Профиль выбран; подключение выключено.".into();self.state.has_error=false;Ok(())
    }
    pub fn rename_profile(&mut self,id:String,name:String)->SafeResult<()>{
        self.require_off()?;let name=validate_name(&name)?;if self.catalog.entries.iter().any(|e|e.id!=id&&e.name.to_lowercase()==name.to_lowercase()){return Err("Название профиля уже используется.".into());}let mut next=self.catalog.clone();let p=next.entries.iter_mut().find(|p|p.id==id).ok_or("Профиль не найден.")?;p.name=name;self.persist_catalog(&next)?;self.catalog=next;self.state.message="Название профиля сохранено.".into();self.state.has_error=false;Ok(())
    }
    pub fn delete_profile(&mut self,id:String)->SafeResult<()>{
        self.require_off()?;if self.catalog.entries.len()<=1{return Err("Оставьте хотя бы один профиль.".into());}
        if !self.catalog.entries.iter().any(|p|p.id==id){return Err("Профиль не найден.".into());}
        let mut next=self.catalog.clone();next.entries.retain(|p|p.id!=id);
        let selected=next.selected_id==id;if selected{next.selected_id=next.entries[0].id.clone();}
        let p=if selected{Some(self.read_profile(&next.selected_id)?)}else{None};
        self.persist_catalog(&next)?;self.catalog=next;if let Some(p)=p{self.profile=p;self.clear_measurements();}
        self.state.comparison.clear();if self.state.fixture{self.fixture_profiles.remove(&id);}else{remove_profile(&self.root,&id).map_err(|_|"Профиль убран из списка, но зашифрованный файл удалить не удалось.")?;}
        self.state.message="Профиль удалён.".into();self.state.has_error=false;Ok(())
    }
    fn stop_gateway(&mut self){
        self.health_revision=self.health_revision.wrapping_add(1);self.recovery=None;self.route_generation=None;self.state.recovering=false;
        drop(self.gateway.take());self.state.connected=false;self.state.can_launch=false;self.state.can_launch_chrome=false;self.state.gateway="Выключен".into();self.clear_measurements();
    }
    pub fn disconnect(&mut self)->SafeResult<()>{
        self.stop_gateway(); self.state.message=if self.state.protection_configured{"Прокси выключен. Менеджер не менял правила при отключении.".into()}else{"Прокси выключен.".into()};self.state.has_error=false;Ok(())
    }
    pub fn connect(&mut self)->SafeResult<()>{if !self.catalog_valid{return Err("Каталог профилей повреждён.".into());}self.connect_for("chatgpt.com")}
    fn connect_for(&mut self,host:&'static str)->SafeResult<()>{
        if self.state.recovering{return Err(RECOVERING.into());}
        self.require_session_verdict()?;
        if self.state.fixture{self.profile.validate()?;self.state.connected=true;self.state.gateway="Тест: доступен".into();self.state.message="Тестовое подключение".into();self.state.can_launch=self.inspection.configured;self.state.can_launch_chrome=true;self.state.has_error=false;self.diag_success(42);return Ok(());}
        self.connect_with_session_verdict(host)
    }
    fn connect_with_session_verdict(&mut self,host:&'static str)->SafeResult<()>{
        self.require_session_verdict()?;
        self.profile.validate()?;
        // Identity-only gate must also precede a cold shortcut's gateway. It neither reads
        // firewall rules nor renews the session permit. Launch separately checks identity.
        if let Err(e)=platform::validate_inventory(&self.inspection){
            self.invalidate_protection();self.stop_gateway();return Err(e);
        }
        self.stop_gateway();
        let mut g=match Gateway::start(&find_engine()?,&self.profile,PORT){Ok(g)=>g,Err(e)=>{self.diag_failure(&e);return Err(e);}};
        let route=g.route_generation();let measure=Instant::now();if let Err(e)=g.probe(host){self.diag_failure(&e);return Err(e);}if g.route_generation()!=route{return Err("Маршрут прокси изменился во время подключения. Повторите подключение.".into());}self.route_generation=route;self.diag_success(measure.elapsed().as_millis() as u64);
        self.probe_host=host;
        self.gateway=Some(g);
        self.state.connected=true;self.state.gateway="Подключение проверено".into();self.state.message="Подключение проверено. Вход в приложения не проверялся.".into();self.state.has_error=false;
        self.state.can_launch=self.inspection.configured;
        self.state.can_launch_chrome=self.inspection.chrome_installed;
        self.last_probe=Instant::now();
        Ok(())
    }
    fn diag_success(&mut self,ms:u64){self.state.diagnostics.latency_ms=Some(ms);self.state.diagnostics.auth_status=Some(if self.profile.username.is_empty(){"Не задана".into()}else{"Задана; соединение проверено".into()});self.state.diagnostics.message=Some("Проверка соединения пройдена.".into());}
    fn diag_failure(&mut self,e:&str){self.state.diagnostics.latency_ms=None;self.state.diagnostics.auth_status=Some("Не подтверждена".into());self.state.diagnostics.message=Some(public_error(e).into());}
    pub fn speed_test(&mut self,cancel:&std::sync::atomic::AtomicBool)->SafeResult<()>{
        self.state.diagnostics.speed_mbps=None;if cancel.load(std::sync::atomic::Ordering::Acquire){self.state.diagnostics.message=Some("Замер отменён.".into());return Ok(());}
        if self.state.recovering{return Err(RECOVERING.into());}if !self.state.connected{return Err("Сначала подключите прокси.".into());}
        if self.state.fixture{self.state.diagnostics.speed_mbps=Some(18.4);self.state.diagnostics.message=Some("Тестовый замер выполнен.".into());return Ok(());}
        let result=match self.gateway.as_mut(){Some(g)=>g.speed_test(cancel),None=>Err("Шлюз недоступен.".into())};
        match result{Ok(mbps)=>{self.state.diagnostics.speed_mbps=Some(mbps);self.state.diagnostics.message=Some("Замер выполнен.".into());},Err(e)=>{self.state.diagnostics.message=Some(public_error(&e).into());}}
        Ok(())
    }
    pub fn test(&mut self)->SafeResult<()>{if self.state.recovering{return Err(RECOVERING.into());}if !self.catalog_valid{return Err("Каталог профилей повреждён.".into());}
        if self.state.fixture{self.profile.validate()?;self.diag_success(42);self.state.message="Проверка пройдена (fixture)".into();self.state.has_error=false;return Ok(());}
        self.profile.validate()?;
        if self.gateway.is_some(){
            let started=Instant::now();if let Err(e)=self.probe_active("chatgpt.com"){self.diag_failure(&e);return Err(e);}self.diag_success(started.elapsed().as_millis() as u64);
        }else{
            // Different ephemeral local port, never reanimate a stopped managed browser session.
            let reserved=TcpListener::bind(("127.0.0.1",0)).map_err(|_|"Не удалось выделить тестовый порт.")?;
            let port=reserved.local_addr().map_err(|_|"Не удалось определить тестовый порт.")?.port();
            drop(reserved);
            let mut g=match Gateway::start(&find_engine()?,&self.profile,port){Ok(g)=>g,Err(e)=>{self.diag_failure(&e);return Err(e);}};
            let started=Instant::now();if let Err(e)=g.probe("chatgpt.com"){self.diag_failure(&e);return Err(e);}self.diag_success(started.elapsed().as_millis() as u64);
        }
        self.state.message="Проверка соединения пройдена.".into();self.state.has_error=false;self.last_probe=Instant::now();Ok(())
    }
    pub fn check_connection_info(&mut self)->SafeResult<()>{
        self.state.connection_info=None;self.state.connection_info_error=None;
        if self.state.recovering{return Err(RECOVERING.into());}if !self.state.connected{return Err("Сначала подключите прокси.".into());}
        #[cfg(debug_assertions)] if self.state.fixture{self.state.connection_info=Some(crate::geo::fixture_info());return Ok(());}
        let result=match self.gateway.as_mut(){Some(g)=>g.connection_info(),None=>Err("Шлюз недоступен.".into())};
        match result{Ok(info)=>self.state.connection_info=Some(info),Err(_)=>self.state.connection_info_error=Some("Не удалось получить сведения о внешнем IP через прокси.".into())}
        Ok(())
    }
    pub fn setup(&mut self)->SafeResult<()>{
        if self.state.fixture{if self.state.connected{return Err("Перед настройкой защиты выключите прокси.".into());}let mut i=self.inspection.clone();i.configured=true;i.chat_ready=true;i.anti_ready=true;i.verification_code=0;i.verification_store=None;i.verification_reason=None;self.apply_inspection(i);self.state.message="Тестовые правила подтверждены (fixture)".into();self.state.has_error=false;return Ok(());}
        if self.gateway.is_some(){return Err("Перед настройкой защиты выключите прокси.".into());}
        // A rule-changing operation invalidates the process-local verdict until its mandatory
        // post-setup inspection succeeds; a partial change or cancellation cannot reuse it.
        self.prepare_protection_mutation()?;
        let i=platform::setup()?;
        self.apply_inspection(i);
        if !self.session_inspection_usable || self.protection_verdict_stale || !complete_protection(&self.inspection){
            self.invalidate_protection();return Err(self.inspection.verification_error_detailed());
        }
        self.persist_current_proof();
        self.state.message="Правила Windows установлены и сверены. Не отключаются при выходе.".into();self.state.has_error=false;Ok(())
    }
    pub fn launch(&mut self,t:Target)->SafeResult<()>{
        if self.state.recovering{return Err(RECOVERING.into());}
        self.require_session_verdict()?;
        if !self.inspection.ready(t){return Err("Приложение или необходимые правила защиты не подтверждены. Запуск отменён.".into());}
        if self.already_open(t.key()){return Ok(());}
        if self.state.fixture{if !self.state.connected{self.connect()?;}self.record_application_start(t.key());self.state.message=format!("Тестовый запуск: {}",t.key());self.state.has_error=false;return Ok(());}
        // Ordinary launch reuses the process-local verdict. A discovered identity
        // change invalidates it and requires the explicit protection check.
        self.launch_once(t)?;
        self.record_application_start(t.key());
        self.state.message=match t{Target::Chatgpt=>"ChatGPT запущен через управляемый прокси.",Target::Antigravity=>"Antigravity запущен через управляемый прокси.",Target::Chrome=>"Chrome Proxy запущен с отдельным профилем."}.into();
        self.state.has_error=false;self.probe_host=t.health_host();self.last_probe=Instant::now();Ok(())
    }
    fn launch_once(&mut self,t:Target)->SafeResult<()>{
        run_launch_flow(self.gateway.is_none(),|step|match step{
            LaunchStep::ConnectVerified=>self.connect_with_session_verdict(t.health_host()),
            LaunchStep::ProbeConnected=>self.probe_active(t.health_host()),
            LaunchStep::StartVerifiedIdentity=>{
                if let Err(e)=platform::launch(t,&self.inspection){
                    if platform::launch_protection_lost(&e){
                        self.invalidate_protection();self.stop_gateway();
                    }
                    return Err(e);
                }
                Ok(())
            }
        })
    }
    pub fn verify_protection(&mut self)->SafeResult<()>{
        let started=Instant::now();
        let fresh=self.refresh();
        self.last_protection_check_ms=u64::try_from(started.elapsed().as_millis()).ok();
        fresh?;
        self.state.message=if self.inspection.legacy && !(self.parallel_allowed && self.inspection.verification_diagnostic().is_some()){
            "Обнаружена прежняя защита ProxyGateway. Требуется отдельный перенос.".into()
        }else if complete_protection(&self.inspection) && !self.protection_verdict_stale && self.session_inspection_usable {
            "Правила защиты проверены.".into()
        }else{self.inspection.verification_error_detailed()};
        self.state.has_error=!complete_protection(&self.inspection) || self.protection_verdict_stale || !self.session_inspection_usable;
        if !self.session_inspection_usable{self.protection_verdict_stale=true;}
        Ok(())
    }
    pub fn compare_profiles(&mut self,include_speed:bool,cancel:&std::sync::atomic::AtomicBool)->SafeResult<()>{
        use std::sync::atomic::Ordering;
        self.require_off()?;self.state.comparison.clear();self.state.comparison_error=None;
        let entries=self.catalog.entries.clone();let mut items=Vec::new();
        for e in entries{if let Ok(p)=self.read_profile(&e.id){if p.validate().is_ok(){items.push((e,p));}}}
        if items.is_empty()||items.len()>8{return Err("Для сравнения нужно от 1 до 8 настроенных профилей.".into());}
        for (e,p) in items{
            if cancel.load(Ordering::Acquire){self.state.comparison_error=Some("Сравнение отменено.".into());break;}
            let mut r=ComparisonResult{id:e.id,name:e.name,available:false,latency_ms:None,auth_status:None,message:"Не подтверждено".into(),speed_mbps:None};
            if self.state.fixture{r.available=true;r.latency_ms=Some(42);r.auth_status=Some("Тестовая авторизация".into());r.message="Тестовая проверка пройдена.".into();if include_speed{r.speed_mbps=Some(18.4);}}
            else{
                let result=(||->SafeResult<()>{
                    let socket=TcpListener::bind(("127.0.0.1",0)).map_err(|_|"Не удалось выделить тестовый порт.")?;
                    let port=socket.local_addr().map_err(|_|"Не удалось определить порт.")?.port();drop(socket);
                    let mut g=Gateway::start(&find_engine()?,&p,port)?;if cancel.load(Ordering::Acquire){return Err("Отменено.".into());}
                    let started=Instant::now();g.probe("chatgpt.com")?;
                    r.available=true;r.latency_ms=Some(started.elapsed().as_millis() as u64);r.auth_status=Some(if p.username.is_empty(){"Не задана".into()}else{"Задана; соединение проверено".into()});r.message="Проверка пройдена.".into();
                    if include_speed&&!cancel.load(Ordering::Acquire){match g.speed_test(cancel){Ok(mbps)=>r.speed_mbps=Some(mbps),Err(e)=>r.message=public_error(&e).into()}}
                    Ok(())
                })();
                if let Err(e)=result{r.message=public_error(&e).into();r.auth_status=Some("Не подтверждена".into());}
            }
            self.state.comparison.push(r);
        }
        if cancel.load(Ordering::Acquire){self.state.comparison_error=Some("Сравнение отменено; показаны полученные результаты.".into());self.state.message="Сравнение отменено.".into();}else{self.state.message="Сравнение завершено; выбранный профиль не менялся.".into();}self.state.has_error=false;Ok(())
    }
    pub fn export_profiles(&mut self)->SafeResult<()>{
        self.require_off()?;
        let mut entries=Vec::new();for e in &self.catalog.entries{if let Ok(p)=self.read_profile(&e.id){if let Ok(t)=crate::transfer::TransferProfile::from_profile(e.name.clone(),&p){entries.push(t);}}}
        if entries.is_empty(){return Err("Нет настроенных профилей для экспорта.".into());}
        let count=entries.len();let skipped=self.catalog.entries.len()-count;if !self.state.fixture{let Some(path)=crate::transfer::choose_json(true,self.state.language)?else{self.state.message="Экспорт отменён.".into();self.state.has_error=false;return Ok(());};crate::transfer::write_file(&path,entries)?;}
        self.state.message=format!("Экспорт: {count} профилей без логинов/паролей. Пропущено: {skipped}.");self.state.has_error=false;Ok(())
    }
    pub fn import_profiles(&mut self)->SafeResult<()>{
        self.require_off()?;let entries=if self.state.fixture{vec![crate::transfer::TransferProfile{name:"Импорт fixture".into(),scheme:"socks5".into(),host:"proxy.example.test".into(),port:8000}]}else{let Some(path)=crate::transfer::choose_json(false,self.state.language)?else{return Ok(());};crate::transfer::read_file(&path)?};
        if self.catalog.entries.len()+entries.len()>40{return Err("Максимум 40 профилей вместе с импортом.".into());}
        let mut next=self.catalog.clone();let mut created=Vec::new();
        for t in entries{let p=t.blank_auth()?;let mut name=validate_name(&t.name)?;let base=name.clone();let mut number=2;
            while next.entries.iter().any(|e|e.name.to_lowercase()==name.to_lowercase()){name=format!("{} ({number})",base.chars().take(40).collect::<String>());number+=1;}
            let id=next.new_id();next.entries.push(ProfileEntry{id:id.clone(),name});created.push((id,p));
        }
        let mut saved:Vec<String>=Vec::new();
        for (id,p) in &created{
            let result=if self.state.fixture{self.fixture_profiles.insert(id.clone(),p.clone());Ok(())}else{profile_root(&self.root,id,true).and_then(|d|save_profile(&d,p))};
            if let Err(e)=result{for old in &saved{if self.state.fixture{self.fixture_profiles.remove(old);}else{let _=remove_profile(&self.root,old);}}return Err(e);}saved.push(id.clone());
        }
        if let Err(e)=self.persist_catalog(&next){for id in &saved{if self.state.fixture{self.fixture_profiles.remove(id);}else{let _=remove_profile(&self.root,id);}}return Err(e);}
        self.catalog=next;self.state.comparison.clear();self.state.message="Профили добавлены. Введите логины и пароли при необходимости.".into();self.state.has_error=false;Ok(())
    }
    fn startup_message(&mut self){self.state.message=if self.state.autostart{match (self.state.autostart_mode,self.state.auto_connect){
        (StartupMode::Tray,false)=>"При входе в Windows менеджер откроется в трее без подключения.",
        (StartupMode::Window,false)=>"При входе в Windows менеджер откроет окно без подключения.",
        (StartupMode::Tray,true)=>"При входе в Windows менеджер откроется в трее с автоподключением.",
        (StartupMode::Window,true)=>"При входе в Windows менеджер откроет окно с автоподключением."
    }}else{"Автозапуск выключен; выбранный режим сохранён."}.into();self.state.has_error=false;}
    pub fn set_auto_connect(&mut self,enabled:bool)->SafeResult<()>{
        if !self.state.fixture{preferences::save_auto_connect(&self.root,enabled)?;}
        self.state.auto_connect=enabled;
        self.state.message=if enabled{"Автоподключение при запуске включено."}else{"Автоподключение при запуске выключено."}.into();
        self.state.has_error=false;Ok(())
    }
    /// The primary startup entry point may consume this choice once. Never
    /// turn a preference edit, a tray reopen, or a retry into a connection.
    pub fn auto_connect_on_startup_once(&mut self)->SafeResult<()>{
        if std::mem::replace(&mut self.startup_connect_consumed,true)||!self.state.auto_connect||self.state.connected{return Ok(());}
        if !self.startup_inspection_attempted{return Err(RECHECK_PROTECTION.into());}
        self.require_registry()?;
        // Same saved active profile and exact ordinary connection path as the
        // main button. No CLI secrets, policy changes, fallback, or retry.
        self.connect()
    }
    pub fn set_autostart(&mut self,enabled:bool)->SafeResult<()>{
        self.state.autostart=if self.state.fixture{enabled}else{crate::startup::set_with_mode(enabled,self.state.autostart_mode)?};self.startup_message();Ok(())
    }
    pub fn set_autostart_mode(&mut self,mode:StartupMode)->SafeResult<()>{
        if !self.state.fixture{
            let active=crate::startup::current_mode()?;let old=self.state.autostart_mode;
            preferences::save_startup_mode(&self.root,mode)?;
            if active.is_some(){if let Err(e)=crate::startup::set_with_mode(true,mode){let _=preferences::save_startup_mode(&self.root,old);return Err(e);}}
            self.state.autostart=active.is_some();
        }
        self.state.autostart_mode=mode;self.startup_message();Ok(())
    }

    fn require_registry(&self)->SafeResult<()>{
        if self.registry_valid{Ok(())}else{Err("Список приложений повреждён; операции отменены до восстановления.".into())}
    }
    fn persist_registry(&mut self,next:AppRegistry)->SafeResult<()>{
        if !self.state.fixture{next.save(&self.root)?;}
        // Presentation changes do not discard running status; the revision only
        // prevents an older async scan from publishing into a changed catalog.
        self.presence.catalog_changed(&next,self.state.fixture);
        self.registry=next;Ok(())
    }
    fn app_snapshot(&self,session_ready:bool)->(Vec<AppMenuItem>,Vec<CustomAppRow>){
        let mut menu=Vec::new();let mut rows=Vec::new();
        for (position,placement) in self.registry.placements().iter().enumerate(){
            let id=placement.id.as_str().to_string();
            let name=match placement.id.builtin(){
                Some(Target::Chatgpt)=>"ChatGPT".to_string(),
                Some(Target::Antigravity)=>"Antigravity".to_string(),
                Some(Target::Chrome)=>"Chrome Proxy".to_string(),
                None=>self.registry.custom(&placement.id).map(|a|a.label.clone()).unwrap_or_default(),
            };
            menu.push(AppMenuItem{running_state:self.presence.state(&id,self.state.fixture),id:id.clone(),name:name.clone(),visible:placement.visible_on_main,position,selected_for_batch:placement.selected_for_batch});
            if let Some(app)=self.registry.custom(&placement.id){
                let runtime=self.custom_runtime.get(&id);
                let installed=runtime.is_some_and(|r|r.installed);
                let protected=app.mode==ProtectionMode::Protected;
                let state=if !installed{"stale"}else if protected{runtime.and_then(|r|r.protection_state).unwrap_or("not_configured")}else{"unprotected"};
                let mode=if protected{"protected"}else{"proxy"};
                let strategy=if app.strategy==ProxyStrategy::Chromium{"chromium"}else{"environment"};
                let exe_name=std::path::Path::new(&app.exe.path).file_name().and_then(|s|s.to_str()).unwrap_or("EXE").to_owned();
                rows.push(CustomAppRow{id,name,exe_name,mode,strategy,visible:placement.visible_on_main,installed,protection_state:state,
                    can_launch:session_ready && self.registry_valid && installed && (!protected||state=="verified"),icon_data:runtime.and_then(|r|r.icon.clone())});
            }
        }
        (menu,rows)
    }
    fn read_custom(&mut self,id:&AppId)->SafeResult<CustomApp>{
        self.require_registry()?;
        if self.state.fixture{return self.registry.custom(id).cloned().ok_or("Приложение не найдено.".into());}
        match self.registry.resolve_custom(id){
            Ok(app)=>Ok(app),
            Err(e)=>{
                let mut previously_ready=false;
                if let Some(runtime)=self.custom_runtime.get_mut(id.as_str()){
                    previously_ready=runtime.verdict.take().is_some();
                    runtime.installed=false;runtime.protection_state=Some("stale");
                }
                if previously_ready && self.gateway.is_some(){self.stop_gateway();}
                Err(e)
            }
        }
    }
    fn refresh_custom_row(&mut self,id:&AppId){
        let runtime=match self.read_custom(id){
            Ok(app)=>{
                let icon=if self.state.fixture{None}else{crate::custom_apps::icon_data_uri(std::path::Path::new(&app.exe.path))};
                CustomRuntime{installed:true,icon,protection_state:Some(if app.mode==ProtectionMode::Protected{"not_configured"}else{"unprotected"}),verdict:None}
            },
            Err(_)=>CustomRuntime{installed:false,icon:None,protection_state:Some("stale"),verdict:None},
        };
        self.custom_runtime.insert(id.as_str().to_owned(),runtime);
    }
    fn set_custom_unknown(&mut self,id:&AppId){
        if let Some(r)=self.custom_runtime.get_mut(id.as_str()){r.verdict=None;r.protection_state=Some("unknown");}
    }
    fn record_custom_verdict(&mut self,app:&CustomApp,verdict:platform::CustomVerdict)->bool{
        let matching=verdict.id==app.id && verdict.ready && verdict.checked_identity.as_deref()==Some(app.identity_digest().as_str()) && verdict.code==0;
        let r=self.custom_runtime.entry(app.id.as_str().into()).or_default();
        r.installed=true;
        r.protection_state=Some(if matching{"verified"}else if matches!(verdict.code,24|25){"not_configured"}else{"unknown"});
        r.verdict=if matching{Some(verdict)}else{None};
        matching
    }
    #[cfg(debug_assertions)]
    fn fixture_custom_verdict(app:&CustomApp)->platform::CustomVerdict{
        platform::CustomVerdict{id:app.id.clone(),ready:true,code:0,checked_identity:Some(app.identity_digest())}
    }
    /// One initial inventory/owned-rule read for each explicitly protected custom entry.
    /// No background firewall queries or per-launch rule scans.
    pub fn initialize_custom_apps(&mut self){
        if self.custom_initialized{return;}
        self.custom_initialized=true;
        if !self.registry_valid{return;}
        let ids=self.registry.custom_entries().iter().map(|app|app.id.clone()).collect::<Vec<_>>();
        let mut apps=Vec::new();let mut specs=Vec::new();
        for id in ids{
            self.refresh_custom_row(&id);
            if let Ok(app)=self.read_custom(&id){
                if app.mode==ProtectionMode::Protected{
                    if self.state.fixture{continue;}
                    match app.checked_spec(){
                        Ok(spec)=>{specs.push(spec);apps.push(app);},
                        Err(_)=>self.set_custom_unknown(&id)
                    }
                }
            }
        }
        if specs.is_empty(){return;}
        match platform::verify_custom(&specs){
            Ok(verdicts)=>{
                let mut mapped:HashMap<_,_>=verdicts.into_iter().map(|v|(v.id.as_str().to_owned(),v)).collect();
                for app in apps{if let Some(v)=mapped.remove(app.id.as_str()){self.record_custom_verdict(&app,v);}else{self.set_custom_unknown(&app.id);}}
            },
            Err(_)=>for app in apps{self.set_custom_unknown(&app.id);}
        }
    }
    pub fn set_app_menu(&mut self,entries:Vec<(String,bool)>)->SafeResult<()>{
        self.require_registry()?;
        let old=self.registry.placements();
        if entries.len()!=old.len(){return Err("Список приложений изменился. Откройте настройки заново.".into());}
        let mut layout=Vec::with_capacity(entries.len());
        for (id,visible) in entries{
            let id=AppId::parse(&id)?;
            let mut item=old.iter().find(|p|p.id==id).cloned().ok_or("Приложение не найдено.")?;
            item.visible_on_main=visible;layout.push(item);
        }
        let mut next=self.registry.clone();next.set_layout(layout)?;self.persist_registry(next)
    }
    pub fn set_app_visibility(&mut self,id:String,visible:bool)->SafeResult<()>{
        let parsed=AppId::parse(&id)?;
        let mut layout=self.registry.placements().to_vec();
        let item=layout.iter_mut().find(|p|p.id==parsed).ok_or("Приложение не найдено.")?;
        item.visible_on_main=visible;
        self.set_app_menu(layout.into_iter().map(|p|(p.id.as_str().to_owned(),p.visible_on_main)).collect())
    }
    pub fn move_app(&mut self,id:String,direction:String)->SafeResult<()>{
        let parsed=AppId::parse(&id)?;
        let mut layout=self.registry.placements().to_vec();
        let i=layout.iter().position(|p|p.id==parsed).ok_or("Приложение не найдено.")?;
        let j=match direction.as_str(){"up"=>i.saturating_sub(1),"down"=>(i+1).min(layout.len().saturating_sub(1)),_=>return Err("Недопустимый порядок.".into())};
        layout.swap(i,j);
        self.set_app_menu(layout.into_iter().map(|p|(p.id.as_str().to_owned(),p.visible_on_main)).collect())
    }
    pub fn register_custom_app(&mut self,mode:String,visible:bool,action:Option<String>,parent:isize)->SafeResult<()>{
        self.require_registry()?;
        let mode=parse_custom_mode(&mode)?;
        let action=action.as_deref().unwrap_or("add");
        if !matches!(action,"add"|"launch"|"shortcut"){return Err("Недопустимое действие.".into());}
        let mut next=self.registry.clone();
        let id=if self.state.fixture{
            #[cfg(debug_assertions)] {next.register_fixture("Fixture App".into(),mode,ProxyStrategy::Environment,visible)?}
            #[cfg(not(debug_assertions))] {return Err("Недопустимый тестовый режим.".into());}
        }else{
            let Some(path)=choose_custom_exe(parent,self.state.language)? else{
                if action=="shortcut"{self.shortcut_cancel();}
                return Ok(());
            };
            let stem=path.file_stem().and_then(|s|s.to_str()).unwrap_or("Приложение");
            let label:String=stem.chars().filter(|ch|!ch.is_control()).take(64).collect();
            let label=if label.trim().is_empty(){"Приложение".to_string()}else{label};
            let path=path.into_os_string().into_string().map_err(|_|"Недопустимый путь приложения.")?;
            next.register(AppDraft{label,path,helper_paths:vec![],mode,strategy:ProxyStrategy::Environment,visible_on_main:visible})?
        };
        // When registering only to create a shortcut, let the user cancel both native
        // pickers without writing a shortcut or adding a new registry entry.
        let shortcut_file=if action=="shortcut"&&!self.state.fixture {
            let app=next.custom(&id).ok_or("Приложение не найдено.")?;
            let Some(file)=choose_shortcut_path(parent,self.state.language,&custom_shortcut_name(app))? else{
                self.shortcut_cancel();return Ok(());
            };
            Some(file)
        }else{None};
        self.persist_registry(next)?;
        self.refresh_custom_row(&id);
        self.state.message=if mode==ProtectionMode::Protected{"Приложение добавлено. Настройте и проверьте его защиту.".into()}else{"Приложение добавлено. Использование настроек прокси зависит от самого приложения.".into()};
        self.state.has_error=false;
        match action{"launch"=>self.launch_app_id(&id),"shortcut"=>self.custom_shortcut_at(&id,shortcut_file.as_deref()),_=>Ok(())}
    }
    pub fn rename_custom_app(&mut self,id:String,name:String)->SafeResult<()>{
        self.require_registry()?;let id=AppId::parse(&id)?;
        let mut next=self.registry.clone();next.rename(&id,name)?;self.persist_registry(next)
    }
    fn require_custom_mutation_off(&self)->SafeResult<()>{
        if self.gateway.is_some()||self.state.connected{return Err("Перед изменением защиты выключите прокси.".into());}Ok(())
    }
    pub fn set_custom_app_mode(&mut self,id:String,mode:String,parent:isize)->SafeResult<()>{
        self.require_registry()?;self.require_custom_mutation_off()?;
        let id=AppId::parse(&id)?;let mode=parse_custom_mode(&mode)?;
        let previous=self.registry.custom(&id).cloned().ok_or("Приложение не найдено.")?;
        if previous.mode==mode{return Ok(());}
        let mut next=self.registry.clone();
        #[cfg(debug_assertions)]
        if self.state.fixture{next.set_mode_fixture(&id,mode)?;}else{next.set_mode(&id,mode)?;}
        #[cfg(not(debug_assertions))]
        next.set_mode(&id,mode)?;
        if previous.mode==ProtectionMode::Protected{
            self.set_custom_unknown(&id);self.clear_durable()?;
            if !self.state.fixture{platform::remove_custom_protection(&previous.protected_spec(),parent)?;}
        }
        self.persist_registry(next)?;self.refresh_custom_row(&id);Ok(())
    }
    pub fn remove_custom_app(&mut self,id:String,parent:isize)->SafeResult<()>{
        self.require_registry()?;
        let id=AppId::parse(&id)?;
        let mut next=self.registry.clone();let removed=next.remove(&id)?;
        if removed.mode==ProtectionMode::Protected{
            self.require_custom_mutation_off()?;
            self.set_custom_unknown(&id);self.clear_durable()?;
            if !self.state.fixture{platform::remove_custom_protection(&removed.protected_spec(),parent)?;}
        }
        self.persist_registry(next)?;self.custom_runtime.remove(id.as_str());Ok(())
    }
    pub fn rebind_custom_app(&mut self,id:String,confirmed:bool)->SafeResult<()>{
        self.require_registry()?;self.require_custom_mutation_off()?;
        if !confirmed{return Err("Операция отменена.".into());}
        let id=AppId::parse(&id)?;
        if self.registry.custom(&id).is_none(){return Err("Приложение не найдено.".into());}
        let mut next=self.registry.clone();
        if !self.state.fixture{next.refresh_identity(&id)?;}
        self.persist_registry(next)?;
        // A newly confirmed file never inherits the previous protected session verdict.
        self.refresh_custom_row(&id);
        self.state.message="Обновлённый файл подтверждён. Для защищённого приложения нужна ручная проверка.".into();self.state.has_error=false;Ok(())
    }
    pub fn configure_custom_app(&mut self,id:String,parent:isize)->SafeResult<()>{
        self.require_custom_mutation_off()?;
        let id=AppId::parse(&id)?;let app=self.read_custom(&id)?;
        if app.mode!=ProtectionMode::Protected{return Err("Выберите режим защиты приложения.".into());}
        self.set_custom_unknown(&id);self.clear_durable()?;
        #[cfg(debug_assertions)]
        if self.state.fixture{self.record_custom_verdict(&app,Self::fixture_custom_verdict(&app));return Ok(());}
        let spec=app.checked_spec()?;
        let result=platform::configure_custom_protection(&spec,parent)?;
        if !self.record_custom_verdict(&app,result){return Err("Защита приложения не подтверждена.".into());}
        self.state.message="Блокировка прямого выхода выбранных EXE подтверждена.".into();self.state.has_error=false;
        Ok(())
    }
    pub fn verify_custom_app(&mut self,id:String)->SafeResult<()>{
        let id=AppId::parse(&id)?;let app=self.read_custom(&id)?;
        if app.mode!=ProtectionMode::Protected{return Err("Выберите режим защиты приложения.".into());}
        // Never let an earlier verdict survive a failed/unknown explicit check.
        let was_ready=self.custom_runtime.get(id.as_str()).and_then(|r|r.verdict.as_ref()).is_some();
        self.set_custom_unknown(&id);
        #[cfg(debug_assertions)]
        if self.state.fixture{self.record_custom_verdict(&app,Self::fixture_custom_verdict(&app));return Ok(());}
        let spec=match app.checked_spec(){Ok(spec)=>spec,Err(e)=>{if was_ready{self.stop_gateway();}return Err(e);}};
        let result=platform::verify_custom(&[spec]);
        match result{
            Ok(mut rows) if rows.len()==1 && rows[0].id==id=>{
                if self.record_custom_verdict(&app,rows.remove(0)){
                    self.state.message="Блокировка прямого выхода выбранных EXE подтверждена.".into();self.state.has_error=false;Ok(())
                }else{if was_ready{self.stop_gateway();}Err("Защита приложения не подтверждена.".into())}
            },
            _=>{if was_ready{self.stop_gateway();}Err("Не удалось подтвердить защиту приложения.".into())}
        }
    }
    pub fn launch_app_id(&mut self,id:&AppId)->SafeResult<()>{
        if let Some(target)=id.builtin(){return self.launch(target);}
        let app=self.read_custom(id)?;
        self.require_session_verdict()?;
        if self.state.recovering{return Err(RECOVERING.into());}
        if app.mode==ProtectionMode::Protected{
            let valid=self.custom_runtime.get(id.as_str()).and_then(|r|r.verdict.as_ref()).is_some_and(|v|v.ready&&v.checked_identity.as_deref()==Some(app.identity_digest().as_str()));
            if !valid{return Err("Защита приложения не подтверждена. Нажмите «Проверить».".into());}
        }
        if self.already_open(id.as_str()){return Ok(());}
        if self.state.fixture{if !self.state.connected{self.connect()?;}}
        else{
            if self.gateway.is_none(){self.connect_with_session_verdict("www.google.com")?;}else{self.probe_active("www.google.com")?;}
            // Confirm the exact selected identity again after potentially long gateway startup.
            let app=self.read_custom(id)?;
            let verdict=self.custom_runtime.get(id.as_str()).and_then(|r|r.verdict.as_ref());
            if let Err(e)=platform::launch_custom(&app,verdict){
                if app.mode==ProtectionMode::Protected{self.set_custom_unknown(id);}
                return Err(e);
            }
            self.probe_host="www.google.com";self.last_probe=Instant::now();
        }
        self.record_application_start(id.as_str());
        self.state.message=if app.mode==ProtectionMode::Protected{"Запущено с настройкой прокси; блокировка прямого выхода выбранных EXE подтверждена.".into()}else{"Запущено с настройкой прокси. Приложение может её не использовать.".into()};
        self.state.has_error=false;Ok(())
    }
    fn shortcut_cancel(&mut self){
        self.state.message="Создание ярлыка отменено.".into();
        self.state.has_error=false;
    }
    pub fn custom_shortcut(&mut self,id:String)->SafeResult<()>{self.custom_shortcut_with_parent(id,0)}
    pub fn custom_shortcut_with_parent(&mut self,id:String,parent:isize)->SafeResult<()>{
        let id=AppId::parse(&id)?;
        if let Some(t)=id.builtin(){return self.shortcut_with_parent(t,parent);}
        let app=self.read_custom(&id)?;
        let file=if self.state.fixture{None}else{choose_shortcut_path(parent,self.state.language,&custom_shortcut_name(&app))?};
        self.custom_shortcut_at(&id,file.as_deref())
    }
    fn custom_shortcut_at(&mut self,id:&AppId,file:Option<&std::path::Path>)->SafeResult<()>{
        if !self.state.fixture&&file.is_none(){self.shortcut_cancel();return Ok(());}
        let app=self.read_custom(id)?;
        self.state.message=if self.state.fixture{"Тестовый ярлык: ничего не создано.".into()}else if write_custom_shortcut_inner(&app,file.ok_or("Недопустимый путь ярлыка.")?)?{
            "Управляемый ярлык создан с иконкой приложения.".into()
        }else{"Ярлык создан с иконкой менеджера: исходная иконка недоступна.".into()};
        self.state.has_error=false;Ok(())
    }
    pub fn shortcut(&mut self,t:Target)->SafeResult<()>{self.shortcut_with_parent(t,0)}
    pub fn shortcut_with_parent(&mut self,t:Target,parent:isize)->SafeResult<()>{
        self.state.message=if self.state.fixture{"Тестовый ярлык: ничего не создано.".into()}else{
            let Some(file)=choose_shortcut_path(parent,self.state.language,&builtin_shortcut_name(t))? else{self.shortcut_cancel();return Ok(());};
            let result=platform::shortcut(t,&file)?;
            match (result.original_icon,result.refreshed){(true,true)=>"Управляемый ярлык обновлён с иконкой приложения.",(true,false)=>"Управляемый ярлык создан с иконкой приложения.",(false,true)=>"Ярлык обновлён с иконкой менеджера: исходная иконка недоступна.",(false,false)=>"Ярлык создан с иконкой менеджера: исходная иконка недоступна."}.into()
        };self.state.has_error=false;Ok(())
    }
    pub fn check_legacy_migration(&mut self)->SafeResult<()>{
        let report=if self.state.fixture{platform::LegacyInspection{blocker:None,present:true,rule_count:37,active_rule_count:37,uncovered:10,unknown:0,task_present:true,task_running:true,task_enabled:true,gateway_running:true,apps_running:true,flag_present:true,startup_present:true}}else{platform::migration_inspect()?};
        let mut blockers=Vec::new();
        if report.present{
            if report.rule_count>0||report.active_rule_count>0{blockers.push("Обнаружены правила прежней защиты.".into());}
            if report.uncovered>0{blockers.push("Не подтверждено покрытие всех процессов прежней защиты. Отключать старые правила нельзя.".into());}
            if report.unknown>0||report.rule_count!=report.active_rule_count{blockers.push("Есть неподтверждённые или различающиеся правила. Нужна отдельная проверка владельца и фильтров.".into());}
            if report.apps_running{
                blockers.push(report.blocker.as_ref().filter(|b|b.valid()).map(|b|b.label()).unwrap_or_else(||"Приложения запущены. После подтверждения менеджер попросит их закрыться.".into()));
            }
            if report.task_running||report.task_enabled{blockers.push("Старая задача защиты работает или включена.".into());}else if report.task_present{blockers.push("Старая задача защиты присутствует; состояние нужно сохранить.".into());}
            if report.gateway_running{blockers.push("Прежний шлюз работает. Его нельзя автоматически останавливать.".into());}
            if report.flag_present||report.startup_present{blockers.push("Обнаружены признаки старого запуска/защиты; они оставлены без изменений.".into());}
        }
        let changed=report.present!=(self.inspection.legacy||self.inspection.parallel);
        if changed{self.invalidate_protection();self.stop_gateway();}
        let reason=if report.present{"Для новых запусков можно настроить собственную защиту. Прежние правила останутся на месте."}else{"Прежний ProxyGateway проверкой не обнаружен. Перенос не выполнялся."};
        self.state.legacy_migration=LegacyMigration{present:report.present,eligible:false,checked:true,reason:reason.into(),blockers};
        self.state.message=if changed{RECHECK_PROTECTION.into()}else{reason.into()};self.state.has_error=changed;Ok(())
    }
    /// Move managed launches only. The previous gateway may protect other programs.
    pub fn adopt_protection(&mut self,profile_id:&str)->SafeResult<()>{
        self.adopt_from_window(profile_id,0)
    }
    pub fn adopt_from_window(&mut self,profile_id:&str,parent:isize)->SafeResult<()>{
        self.require_off()?;
        let migration=&self.state.legacy_migration;
        if !migration.present || !migration.checked || self.inspection.parallel || self.catalog.selected_id!=profile_id{
            return Err("Повторите проверку совместимости с ProxyGateway.".into());
        }
        self.profile.validate()?;
        let inspection=if self.state.fixture{
            self.test()?;
            Inspection{configured:true,chat_ready:true,anti_ready:true,legacy:false,parallel:true,verification_code:0,verification_store:None,verification_reason:None,..self.inspection.clone()}
        }else{
            // Reserve the fixed port while probing a separate one and throughout setup.
            let _reservation=TcpListener::bind(("127.0.0.1",PORT)).map_err(|_|platform::port_error())?;
            self.test()?;
            self.prepare_protection_mutation()?;
            let result=platform::adopt(parent)?;
            if !known_inspection(&result)||!complete_protection(&result)||!result.parallel{return Err(result.verification_error_detailed());}
            preferences::write_json(&self.root,PARALLEL_PREF,&true)?;
            result
        };
        self.parallel_allowed=true;
        self.apply_inspection(inspection);
        if !self.session_inspection_usable || self.protection_verdict_stale || !complete_protection(&self.inspection){
            self.invalidate_protection();return Err(self.inspection.verification_error_detailed());
        }
        self.persist_current_proof();
        self.state.message="Новая защита проверена. Подключитесь и запускайте приложения из менеджера.".into();
        self.state.has_error=false;
        Ok(())
    }
    pub fn record_history(&mut self,kind:HistoryKind,result:&SafeResult<()>){
        let (ok,latency,speed,code)=match kind{
            HistoryKind::Diagnostic=>(result.is_ok()&&self.state.diagnostics.latency_ms.is_some(),self.state.diagnostics.latency_ms,None,Some("proxy_unreachable")),
            HistoryKind::Geo=>(result.is_ok()&&self.state.connection_info.is_some(),None,None,Some("geo_unavailable")),
            HistoryKind::Speed=>(result.is_ok()&&self.state.diagnostics.speed_mbps.is_some(),None,self.state.diagnostics.speed_mbps,Some("speed_unavailable")),
            HistoryKind::Compare=>(result.is_ok()&&self.state.comparison_error.is_none()&&self.state.comparison.iter().any(|r|r.available),None,None,Some("comparison")),
            HistoryKind::Protection=>(result.is_ok()&&self.state.protection_configured&&!self.state.has_error&&!self.protection_verdict_stale&&self.session_inspection_usable&&(!self.inspection.chat_installed||self.inspection.chat_ready)&&(!self.inspection.anti_installed||self.inspection.anti_ready),self.last_protection_check_ms,None,Some("firewall_unverified"))};
        let code=if ok{None}else{result.as_ref().err().map(|e|topic_for(e)).or(code)};
        let mut next=self.state.history.clone();history::push_history(&mut next,HistoryEntry::new(kind,ok,if ok||kind==HistoryKind::Protection{latency}else{None},if ok{speed}else{None},code));
        if self.state.fixture||(self.history_valid&&history::save_history(&self.root,&next).is_ok()){self.state.history=next;}
    }
    pub fn clear_history(&mut self)->SafeResult<()>{if !self.state.fixture{history::save_history(&self.root,&[])?;}self.history_valid=true;self.state.history.clear();self.state.message="История проверок очищена.".into();self.state.has_error=false;Ok(())}
    fn begin_recovery(&mut self,now:Instant){
        if self.recovery.is_some(){return;}
        self.recovery=Some(Recovery::new(now));self.state.recovering=true;
        self.state.can_launch=false;self.state.can_launch_chrome=false;
        self.clear_measurements();
        self.state.gateway="Восстановление соединения".into();
        self.state.message=RECOVERING.into();self.state.has_error=false;
    }
    fn route_hint(&mut self,now:Instant){
        self.begin_recovery(now);
        // Debounce an actual new route generation without ever delaying a due attempt
        // or renewing the quota/wall budget on a noisy VPN.
        if let Some(r)=&mut self.recovery{r.due=r.due.min(now+Duration::from_secs(1));}
    }
    fn hard_stop(&mut self,message:&str){
        self.stop_gateway();self.fail(message);
    }
    fn transient(&mut self,now:Instant)->SafeResult<()>{
        if let Some(r)=&mut self.recovery{
            if !r.reschedule(now){self.hard_stop(RECOVERY_EXPIRED);return Err(RECOVERY_EXPIRED.into());}
        }else{self.begin_recovery(now);}
        Err(RECOVERING.into())
    }
    fn handle_health(&mut self,result:Result<(),ProbeFailure>,now:Instant)->SafeResult<()>{
        match result {
            Err(e) if matches!(e.kind,ProbeFailureKind::Transient|ProbeFailureKind::OwnershipUnknown)=>self.transient(now),
            Err(e)=>{self.hard_stop(e.message);Err(e.message.into())}
            Ok(())=>{
                if self.recovery.as_ref().is_some_and(|r|now>=r.until){self.hard_stop(RECOVERY_EXPIRED);return Err(RECOVERY_EXPIRED.into());}
                if self.recovery.take().is_some(){
                    self.state.recovering=false;self.state.has_error=false;
                    self.state.gateway="Подключение проверено".into();self.state.message="Соединение с прокси восстановлено.".into();
                    self.state.can_launch=self.inspection.configured && !self.inspection.legacy;
                    self.state.can_launch_chrome=self.inspection.chrome_installed && !self.inspection.legacy;
                }
                self.last_probe=now;Ok(())
            }
        }
    }
    fn probe_active(&mut self,host:&'static str)->SafeResult<()>{
        self.require_session_verdict()?;
        if self.recovery.is_some(){return Err(RECOVERING.into());}
        self.health_revision=self.health_revision.wrapping_add(1); // supersedes any background probe
        let g=self.gateway.as_mut().ok_or("Локальный шлюз недоступен.")?;
        let route=g.route_generation();let result=g.probe_health(host);
        let changed=g.route_generation()!=route;
        if result.is_ok() && changed{return self.transient(Instant::now());}
        if result.is_ok(){self.route_generation=route;}
        self.handle_health(result,Instant::now())
    }
    pub fn plan_gateway_health(&mut self)->Option<HealthJob>{self.plan_gateway_health_if(true)}
    pub fn plan_gateway_health_if(&mut self,worker_available:bool)->Option<HealthJob>{
        if self.state.fixture{return None;}
        let (live,route)={let g=self.gateway.as_mut()?;(g.liveness(),g.route_generation())};
        let now=Instant::now();
        if matches!(live,GatewayLiveness::Missing|GatewayLiveness::Conflict|GatewayLiveness::Exited){
            self.hard_stop("Локальный шлюз недоступен или порт сменил владельца.");return None;
        }
        if self.recovery.as_ref().is_some_and(|r|now>=r.until){self.hard_stop(RECOVERY_EXPIRED);return None;}
        if !self.session_inspection_usable || self.protection_verdict_stale || self.inspection.legacy {
            self.hard_stop(RECHECK_PROTECTION);return None;
        }
        // Health monitoring never schedules a protection read. It uses the process-local verdict.
        if self.require_session_verdict().is_err(){return None;}
        if route!=self.route_generation{self.route_generation=route;self.route_hint(now);}
        if live==GatewayLiveness::Unknown{self.begin_recovery(now);}
        if !worker_available{
            if now.saturating_duration_since(self.last_probe)>=Duration::from_secs(45){self.begin_recovery(now);}
            return None;
        }
        if let Some(r)=self.recovery.as_mut(){
            if !r.due(now){return None;}
            if !r.attempted(now){self.hard_stop(RECOVERY_EXPIRED);return None;}
        }else if now.saturating_duration_since(self.last_probe)<Duration::from_secs(30){return None;}
        if live==GatewayLiveness::Unknown{let _=self.transient(now);return None;}
        let ticket=match self.gateway.as_ref()?.health_ticket(){
            Ok(ticket)=>ticket,Err(e)=>{let _=self.handle_health(Err(e),now);return None;}
        };
        self.health_revision=self.health_revision.wrapping_add(1);
        Some(HealthJob{revision:ProbeRevision{session:self.health_revision,policy:self.policy_revision,route},ticket,host:self.probe_host})
    }
    fn relevant_probe(&self,key:ProbeRevision,fatal:bool)->bool{
        key.session==self.health_revision &&
            (fatal || (key.policy==self.policy_revision && self.require_session_verdict().is_ok()))
    }
    pub fn accept_gateway_health(&mut self,key:ProbeRevision,result:Result<(),ProbeFailure>){
        let fatal=result.as_ref().err().is_some_and(|e|!matches!(e.kind,ProbeFailureKind::Transient|ProbeFailureKind::OwnershipUnknown));
        if self.gateway.is_none()||!self.relevant_probe(key,fatal){return;}
        let g=self.gateway.as_mut().unwrap();let route=g.route_generation();let live=g.liveness();
        let now=Instant::now();
        match live{
            GatewayLiveness::Missing|GatewayLiveness::Conflict|GatewayLiveness::Exited=>{
                self.hard_stop("Локальный шлюз недоступен или порт сменил владельца.");return;
            }
            _=>{}
        }
        // Never allow route churn to mask a hard probe failure such as authentication or TLS.
        if fatal{
            let _=self.handle_health(result,now);return;
        }
        if live!=GatewayLiveness::Owned||route!=key.route{
            let changed=route!=key.route;self.route_generation=route;let _=self.transient(now);
            if changed && self.gateway.is_some(){self.route_hint(now);}return;
        }
        let _=self.handle_health(result,now);
    }
    pub fn tick(&mut self){
        if let Some(job)=self.plan_gateway_health(){let (k,r)=job.run();self.accept_gateway_health(k,r);}
    }
    pub fn fail(&mut self,e:&str){if self.state.recovering && e==RECOVERING{self.state.message=e.into();self.state.has_error=false;return;}if platform::issue_for(e).is_some(){self.invalidate_protection();if self.gateway.is_some(){self.stop_gateway();}}self.state.message=e.into();self.state.has_error=true;}
}
impl Drop for Controller{fn drop(&mut self){self.stop_gateway();}}

#[cfg(all(test,debug_assertions))]
#[test]
fn recovery_never_publishes_green_or_launches_and_disconnect_revokes_it(){
    let mut c=Controller::fixture();c.profile=ProxyProfile{host:"proxy.example.test".into(),port:8080,..Default::default()};
    c.setup().unwrap();c.connect().unwrap();let now=Instant::now();
    assert!(c.transient(now).is_err());
    let s=c.snapshot().status;assert!(s.recovering && !s.connected && !s.can_launch && !s.can_launch_chrome);
    let stale_policy=ProbeRevision{session:c.health_revision,policy:c.policy_revision.wrapping_add(1),route:None};
    assert!(c.relevant_probe(stale_policy,true));assert!(!c.relevant_probe(stale_policy,false));
    assert!(!c.relevant_probe(ProbeRevision{session:stale_policy.session.wrapping_add(1),..stale_policy},true));
    assert!(c.launch(Target::Chatgpt).is_err() && c.connect().is_err() && c.test().is_err());
    assert!(c.rename_profile("default".into(),"No".into()).is_err());
    c.handle_health(Ok(()),now+Duration::from_secs(2)).unwrap();
    let s=c.snapshot().status;assert!(s.connected && !s.recovering && s.can_launch);
    c.transient(now).unwrap_err();let epoch=c.health_revision;c.disconnect().unwrap();
    assert!(c.recovery.is_none() && c.health_revision!=epoch && !c.snapshot().status.connected);
    c.accept_gateway_health(ProbeRevision{session:epoch,policy:c.policy_revision,route:None},Ok(()));
    assert!(!c.snapshot().status.connected && !c.snapshot().status.recovering);
}
#[cfg(all(test,debug_assertions))]
#[test]
fn recovery_schedule_bounded_and_route_events_never_extend_deadline(){
    let mut c=Controller::fixture();c.state.connected=true;let start=Instant::now();let mut now=start;
    c.begin_recovery(now);let deadline=c.recovery.as_ref().unwrap().until;
    for (n,secs) in [1,2,5,10,15].into_iter().enumerate(){
        let r=c.recovery.as_mut().unwrap();assert_eq!(r.attempts,n);
        assert_eq!(r.due,now+Duration::from_secs(secs));assert!(!r.due(now));
        now=r.due;assert!(r.due(now));assert!(r.attempted(now));
        c.begin_recovery(now);assert_eq!(c.recovery.as_ref().unwrap().until,deadline);
        assert!(c.transient(now).is_err());
    }
    assert!(c.recovery.is_none()&&!c.state.connected && c.state.has_error);
    assert_eq!(c.snapshot().status.message,RECOVERY_EXPIRED);
    c.state.connected=true;c.begin_recovery(start);c.recovery.as_mut().unwrap().due=start+Duration::from_secs(15);
    c.route_hint(start);let earlier=c.recovery.as_ref().unwrap().due;
    c.route_hint(start+Duration::from_millis(100));assert_eq!(earlier,start+Duration::from_secs(1));
    assert_eq!(c.recovery.as_ref().unwrap().due,earlier);assert_eq!(c.recovery.as_ref().unwrap().until,deadline);
    assert!(c.handle_health(Ok(()),deadline).is_err()&&!c.state.connected);
}
#[cfg(all(test,debug_assertions))]
#[test]
fn elapsed_startup_receipt_does_not_revoke_live_session(){
    let mut c=Controller::fixture();
    c.profile=ProxyProfile{host:"proxy.example.test".into(),port:8080,..Default::default()};
    c.setup().unwrap();
    c.startup_inspection_attempted=true;
    let now=protection_cache::now().unwrap();
    c.last_firewall_check_at=Some(now-604801);
    let at=c.last_firewall_check_at;
    let count=c.full_inspection_count;
    assert!(c.next_full_at().unwrap()<now); // the durable proof expires for a *new* startup
    assert!(c.snapshot().status.protection_session_ready);
    c.connect().unwrap();
    for _ in 0..10{c.tick();}
    c.launch(Target::Chatgpt).unwrap();
    c.launch(Target::Antigravity).unwrap();
    assert_eq!(c.full_inspection_count,count);
    assert_eq!(c.last_firewall_check_at,at);
    c.disconnect().unwrap();
    c.verify_protection().unwrap();
    assert_eq!(c.full_inspection_count,count+1);
    assert!(c.last_firewall_check_at.unwrap()>at.unwrap());
}

#[cfg(all(test,debug_assertions))]
#[test]
fn antigravity_stays_an_ordinary_protected_launch_target(){
    let mut c=Controller::fixture();
    c.profile=ProxyProfile{host:"proxy.example.test".into(),port:8080,..Default::default()};
    assert!(c.launch(Target::Antigravity).is_err());
    c.setup().unwrap();let full=c.full_inspection_count;let at=c.last_firewall_check_at;
    let snapshot=c.snapshot();
    assert!(snapshot.status.anti_ready&&snapshot.status.app_protection.antigravity.protected);
    let value=serde_json::to_value(snapshot).unwrap();
    let status=value["status"].as_object().unwrap();
    assert!(status.keys().all(|key|!key.starts_with("antigravity")));
    assert_eq!(status["appProtection"]["antigravity"]["protected"],true);
    c.connect().unwrap();c.launch(Target::Antigravity).unwrap();
    assert!(c.snapshot().status.connected);assert_eq!(c.full_inspection_count,full);
    assert_eq!(c.last_firewall_check_at,at);
    c.disconnect().unwrap();
}

#[cfg(test)]
#[test]
fn startup_candidate_needs_one_matching_fast_check_and_durable_observation(){
    use std::cell::Cell;
    let reads=Cell::new(0);let observed=Cell::new(0);
    for (candidate,signal,write,expected,expected_reads) in [
        (None,Some("same"),true,false,0),
        (Some("same"),Some("same"),true,true,1),
        (Some("same"),Some("changed"),true,false,1),
        (Some("same"),None,true,false,1),
        (Some("same"),Some("same"),false,false,1),
    ]{
        reads.set(0);observed.set(0);
        let hit=accept_startup_candidate(candidate,||{reads.set(reads.get()+1);Ok(signal.map(str::to_owned))},
            |p,s|*p==s,|_|{observed.set(observed.get()+1);write.then_some(123)});
        assert_eq!(hit.is_some(),expected);
        assert_eq!(reads.get(),expected_reads);
        if expected{assert_eq!(hit.unwrap().1,123);}
    }
}

#[cfg(all(test,debug_assertions))]
#[test]
fn startup_interval_changes_do_not_renew_live_proof_or_clear_failure(){
    let mut c=Controller::fixture();
    c.setup().unwrap();
    c.startup_inspection_attempted=true;
    let now=protection_cache::now().unwrap();
    c.last_firewall_check_at=Some(now-800000);
    let original_time=c.last_firewall_check_at;
    let full_count=c.full_inspection_count;
    c.cache_saved=true;
    for interval in [CheckInterval::Daily,CheckInterval::Weekly]{
        c.set_protection_check_interval(interval).unwrap();
        assert!(c.cache_saved);
        assert!(c.next_full_at().unwrap()<now);
        assert!(c.require_session_verdict().is_ok());
        assert_eq!(c.last_firewall_check_at,original_time);
        assert_eq!(c.full_inspection_count,full_count);
    }
    c.set_protection_check_interval(CheckInterval::Startup).unwrap();
    assert!(!c.cache_saved&&c.next_full_at().is_none());
    assert!(c.require_session_verdict().is_ok());
    c.set_protection_check_interval(CheckInterval::Weekly).unwrap();
    assert!(!c.cache_saved);
    assert_eq!(c.last_firewall_check_at,original_time);
    assert_eq!(c.full_inspection_count,full_count);
    c.invalidate_session_only();
    assert!(c.require_session_verdict().is_err());
    c.set_protection_check_interval(CheckInterval::Daily).unwrap();
    assert!(c.require_session_verdict().is_err());
    assert!(!c.snapshot().status.protection_session_ready);
    assert_eq!(c.full_inspection_count,full_count);
}

#[cfg(test)]
#[test]
fn protection_cleanup_and_manager_exclude_each_other(){
    // Isolated fixture name: never touch the production lock or actual rules.
    let name=format!("Local\\NoProxyNoParty.PolicyGate.fixture.{}",std::process::id());
    let first=acquire_protection_mutex(&name).unwrap();
    assert!(acquire_protection_mutex(&name).is_err());
    drop(first);
    let next=acquire_protection_mutex(&name).unwrap();
    assert!(acquire_protection_mutex(&name).is_err());
    drop(next);
}


#[cfg(all(test,debug_assertions))]
#[test]
fn shortcut_defaults_and_canceled_selection_are_safe(){
    assert_eq!(builtin_shortcut_name(Target::Chatgpt),"ChatGPT proxy.lnk");
    assert_eq!(builtin_shortcut_name(Target::Antigravity),"Antigravity proxy.lnk");
    assert_eq!(builtin_shortcut_name(Target::Chrome),"Chrome proxy.lnk");
    assert_eq!(shortcut_name("Моя программа"),"Моя программа proxy.lnk");
    assert_eq!(shortcut_name("app/name"),"app_name proxy.lnk");
    let mut c=Controller::fixture();
    // Simulate cancellation after the native picker without invoking it. No path,
    // app lookup, registry write or shortcut creator should be touched.
    c.state.fixture=false;
    let id=AppId::parse("custom-00000000000000000000000000000001").unwrap();
    c.custom_shortcut_at(&id,None).unwrap();
    assert_eq!(c.state.message,"Создание ярлыка отменено.");
    assert!(!c.state.has_error);
    c.state.fixture=true;
}

#[cfg(all(test,debug_assertions))]
#[test]
fn custom_shortcut_readback_isolated_and_never_uses_presentation_as_identity(){
    use std::{process::{Command,Stdio},os::windows::{process::CommandExt,ffi::OsStringExt}};
    struct Temp(PathBuf,Vec<PathBuf>);
    impl Drop for Temp{fn drop(&mut self){for path in &self.1{if path.parent()==Some(self.0.as_path()){let _=std::fs::remove_file(path);}}let _=std::fs::remove_dir(&self.0);}}
    let mut dir=Temp(std::env::temp_dir().join(format!("ProxyManagerShortcutFixture-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos())),Vec::new());
    std::fs::create_dir(&dir.0).unwrap();
    let mut registry=AppRegistry::default();
    let id=registry.register_fixture("Fixture".into(),ProtectionMode::ProxyOnly,ProxyStrategy::Environment,false).unwrap();
    let mut app=registry.custom(&id).unwrap().clone();
    let fake=dir.0.join("no-icon.exe");dir.1.push(fake.clone());
    std::fs::write(&fake,b"not a runnable executable").unwrap();
    app.exe.path=fake.to_string_lossy().into_owned();
    assert_eq!(custom_shortcut_name(&app),"Fixture proxy.lnk");
    // Save As can choose a different name from the suggested one.
    let link=dir.0.join("My selected name.lnk");dir.1.push(link.clone());
    assert!(!write_custom_shortcut_inner(&app,&link).unwrap()); // manager fallback
    assert!(link.is_file());
    let mut system=vec![0u16;32768];
    let len=unsafe{windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(system.as_mut_ptr(),system.len() as u32)} as usize;
    assert!(len>0&&len<system.len());
    let ps=PathBuf::from(std::ffi::OsString::from_wide(&system[..len])).join("WindowsPowerShell\\v1.0\\powershell.exe");
    let manager=std::env::current_exe().unwrap();
    let readback="$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:PM_TEST_LNK); if($s.TargetPath -ine $env:PM_TEST_MANAGER -or $s.Arguments -cne ('--launch '+$env:PM_TEST_ID) -or $s.IconLocation -ine ($env:PM_TEST_MANAGER+',0')){exit 1};exit 0";
    let result=Command::new(ps).args(["-NoProfile","-NonInteractive","-Command",readback]).env("PM_TEST_LNK",&link).env("PM_TEST_MANAGER",&manager).env("PM_TEST_ID",id.as_str()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(0x08000000).status().unwrap();
    assert!(result.success());
    // An unrelated existing file at this exact name is not overwritten.
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link,b"foreign link").unwrap();
    assert!(write_custom_shortcut_inner(&app,&link).is_err());
    assert_eq!(std::fs::read(&link).unwrap(),b"foreign link");
}

#[cfg(all(test,debug_assertions))]
#[test]
fn hidden_custom_entry_stable_id_and_independent_proof(){
    let mut c=Controller::fixture();
    c.profile=ProxyProfile{host:"proxy.example.test".into(),port:8080,..Default::default()};
    c.setup().unwrap();
    c.register_custom_app("protected".into(),false,None,0).unwrap();
    let id=c.registry.custom_entries()[0].id.clone();
    let s=c.snapshot();
    let row=s.custom_apps.iter().find(|r|r.id==id.as_str()).unwrap();
    assert!(!row.visible && row.protection_state=="not_configured" && !row.can_launch);
    assert!(c.launch_app_id(&id).is_err());
    c.custom_shortcut(id.as_str().into()).unwrap();
    c.configure_custom_app(id.as_str().into(),0).unwrap();
    assert_eq!(c.snapshot().custom_apps[0].protection_state,"verified");
    c.move_app(id.as_str().into(),"up".into()).unwrap();
    c.rename_custom_app(id.as_str().into(),"Renamed".into()).unwrap();
    assert_eq!(c.snapshot().custom_apps[0].protection_state,"verified");
    assert!(c.rebind_custom_app(id.as_str().into(),false).is_err());
    c.rebind_custom_app(id.as_str().into(),true).unwrap();
    assert_eq!(c.snapshot().custom_apps[0].protection_state,"not_configured");
    assert!(c.launch_app_id(&id).is_err());
    c.verify_custom_app(id.as_str().into()).unwrap();
    c.launch_app_id(&id).unwrap();
    c.disconnect().unwrap();
    c.remove_custom_app(id.as_str().into(),0).unwrap();
    assert!(c.launch_app_id(&id).is_err());
}

#[cfg(all(test,debug_assertions))]
#[test]
fn running_rows_refuse_relaunch_without_reconnecting_and_reset_on_exit(){
    use crate::app_presence::RunningState;
    let mut c=Controller::fixture();
    c.profile=ProxyProfile{host:"proxy.example.test".into(),port:8080,..ProxyProfile::default()};
    c.setup().unwrap();
    c.register_custom_app("proxy".into(),false,None,0).unwrap();
    let custom=c.registry.custom_entries()[0].id.clone();
    let checks=c.full_inspection_count;
    for id in [AppId::from_builtin(Target::Chatgpt),AppId::from_builtin(Target::Antigravity),AppId::from_builtin(Target::Chrome),custom]{
        let row=|c:&Controller| c.snapshot().app_menu.into_iter().find(|r|r.id==id.as_str()).unwrap().running_state;
        assert_eq!(row(&c),RunningState::Stopped);
        c.launch_app_id(&id).unwrap();assert_eq!(row(&c),RunningState::Running);
        c.disconnect().unwrap();c.launch_app_id(&id).unwrap();
        assert!(!c.state.connected && !c.state.has_error);
        assert_eq!(c.state.message,"Приложение уже запущено.");
        c.presence.observe_one(id.as_str(),RunningState::Stopped);assert_eq!(row(&c),RunningState::Stopped);
        c.launch_app_id(&id).unwrap();assert!(c.state.connected);c.disconnect().unwrap();
    }
    assert_eq!(c.full_inspection_count,checks);
}
#[cfg(all(test,debug_assertions))]
#[test]
fn startup_policy_permit_is_process_local_and_never_automatically_rechecks(){
    let mut c=Controller::fixture();
    c.profile=ProxyProfile{host:"proxy.example.test".into(),port:8080,..ProxyProfile::default()};
    // Fixture constructor seeds a known synthetic discovery; model an actual new process.
    c.startup_inspection_attempted=false;c.session_inspection_usable=false;
    c.last_firewall_check_at=None;c.full_inspection_count=0;
    assert!(!c.snapshot().status.protection_session_ready);
    assert!(c.connect().is_err() && c.launch(Target::Chrome).is_err());
    assert_eq!(c.full_inspection_count,0);
    c.initialize_protection().unwrap();
    c.initialize_protection().unwrap();
    assert_eq!(c.full_inspection_count,1);
    let checked_at=c.last_firewall_check_at;
    // Known missing protected rules do not block isolated Chrome; unconfirmed protected targets do not launch.
    c.connect().unwrap();c.launch(Target::Chrome).unwrap();
    assert!(c.launch(Target::Chatgpt).is_err());
    c.tick();assert_eq!(c.full_inspection_count,1);assert_eq!(c.last_firewall_check_at,checked_at);
    c.disconnect().unwrap();c.setup().unwrap();
    assert_eq!(c.full_inspection_count,2); // simulated mandatory post-setup check
    c.connect().unwrap();c.launch(Target::Chatgpt).unwrap();c.launch(Target::Antigravity).unwrap();c.tick();
    assert_eq!(c.full_inspection_count,2);
    c.disconnect().unwrap();
    c.fail("Сохранённые правила защиты не прошли проверку.");
    c.test().unwrap();
    assert!(c.connect().is_err() && c.launch(Target::Chatgpt).is_err());
    c.verify_protection().unwrap();
    assert_eq!(c.full_inspection_count,3);
    assert!(c.snapshot().status.protection_session_ready);
    c.connect().unwrap();

    // Failed startup is never retried automatically, not even through a second shortcut.
    let mut failed=Controller::fixture();failed.profile=c.profile.clone();
    failed.startup_inspection_attempted=false;failed.session_inspection_usable=false;
    failed.last_firewall_check_at=None;failed.full_inspection_count=0;
    failed.inspection.verification_code=29;
    assert!(failed.initialize_protection().is_err());assert!(failed.initialize_protection().is_err());
    assert!(failed.connect().is_err() && failed.launch(Target::Chrome).is_err());
    assert_eq!(failed.full_inspection_count,1);
    // A new explicit read finds no protected installations; isolated Chrome can recover.
    failed.inspection=Inspection{chrome_installed:true,..Inspection::default()};
    failed.verify_protection().unwrap();
    assert_eq!(failed.full_inspection_count,2);
    assert!(failed.snapshot().status.protection_session_ready);
    failed.connect().unwrap();failed.launch(Target::Chrome).unwrap();
}

#[cfg(test)]
#[test]
fn launch_flow_never_rechecks_firewall_and_still_guards_start(){
    use LaunchStep::*;
    for (cold,expected) in [
        (true,vec![ConnectVerified,StartVerifiedIdentity]),
        (false,vec![ProbeConnected,StartVerifiedIdentity])
    ] {
        let mut calls=Vec::new();
        run_launch_flow(cold,|step|{calls.push(step);Ok(())}).unwrap();
        assert_eq!(calls,expected);
        // Any required step, including the final combined live verification, may fail.
        // No subsequent work should run in that case.
        for fail_at in 0..expected.len(){
            let mut denied=Vec::new();
            let result=run_launch_flow(cold,|step|{
                denied.push(step);
                if denied.len()==fail_at+1{Err("fixture refusal".into())}else{Ok(())}
            });
            assert!(result.is_err());
            assert_eq!(denied,expected[..=fail_at]);
        }
    }
}

#[cfg(all(test,debug_assertions))]
#[test]
fn failed_protection_snapshot_cannot_reaffirm_previous_success(){
    let mut c=Controller::fixture();
    c.profile=ProxyProfile{host:"proxy.example.test".into(),port:8080,..ProxyProfile::default()};
    c.setup().unwrap();
    c.state.can_launch=true;
    c.fail("Сохранённые правила защиты не прошли проверку.");
    let stale=c.snapshot().status;
    assert_eq!(stale.protection_issue,Some("persistent"));
    assert!(!stale.protection_configured && !stale.chat_ready && !stale.anti_ready && !stale.can_launch);
    assert!(!stale.app_protection.chatgpt.protected && !stale.app_protection.antigravity.protected);
    // Publishing the failure must not change actual policy state or infer that the old gateway broke.
    assert!(c.state.protection_configured);
    assert_eq!(stale.gateway,"Выключен");
    assert!(stale.protection_verdict_stale);
    c.test().unwrap();
    let unrelated=c.snapshot().status;
    assert!(!unrelated.has_error && unrelated.protection_verdict_stale && !unrelated.protection_configured);
    let partial=Inspection{configured:true,chat_ready:true,anti_ready:false,chat_installed:true,anti_installed:true,..c.inspection.clone()};
    c.apply_inspection(partial);
    let unconfirmed=c.snapshot().status;
    assert!(unconfirmed.protection_verdict_stale && !unconfirmed.protection_configured);
    let r=c.verify_protection();
    assert!(r.is_ok() && c.state.has_error);
    c.record_history(HistoryKind::Protection,&r);
    assert_eq!(c.state.history[0].kind,HistoryKind::Protection);
    assert!(!c.state.history[0].ok);
    assert!(c.state.history[0].latency_ms.is_some());
    c.setup().unwrap();
    let recovered=c.snapshot().status;
    assert!(recovered.protection_configured && recovered.chat_ready && recovered.anti_ready && !recovered.protection_verdict_stale);
    assert!(recovered.protection_issue.is_none() && recovered.protection_diagnostic.is_none());
    let r=c.verify_protection();
    c.record_history(HistoryKind::Protection,&r);
    assert!(r.is_ok() && c.state.history[0].ok && c.state.history[0].latency_ms.is_some());
}
