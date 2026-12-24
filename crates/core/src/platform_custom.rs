//! Scoped custom Win32 application policy. No generic network interception.
//! Protected rules cover only the explicitly registered executable paths.
//! Proxy-only launch invokes no firewall/UAC/system-proxy operation.
use super::{ps,wide,current_sid,map_error,REMAINING,NO_WINDOW,SCRIPT};
use crate::{custom_apps::{self,AppId,CustomApp,ProtectedAppSpec,ProtectionMode,ProxyStrategy,ExecutableSpec},SafeResult,PORT};
use base64::{Engine as _,engine::general_purpose::STANDARD};
use serde::{Deserialize,Serialize};
use std::io::{Read,Write};
use std::path::Path;
use std::process::{Command,Stdio};
use std::os::windows::process::CommandExt;
use std::thread;
use std::time::{Duration,Instant};
use windows_sys::Win32::{Foundation::CloseHandle,System::Threading::{WaitForSingleObject,GetExitCodeProcess},UI::Shell::{ShellExecuteExW,SHELLEXECUTEINFOW,SEE_MASK_NOCLOSEPROCESS}};
const COMMON:&str=include_str!("platform_custom_common.ps1");
const POLICY:&str=include_str!("platform_custom_policy.ps1");
const BAD:&str="Не удалось безопасно проверить выбранное приложение.";
const START:&str="Не удалось запустить выбранное приложение.";
const SIZE:&str="Слишком много данных для безопасной настройки. Уменьшите число вспомогательных EXE.";
const MAX_DATA:usize=1_048_576;
const MAX_OUTPUT:u64=65_536;
#[derive(Clone,Debug)]
pub struct CustomVerdict{
    pub id:AppId,pub ready:bool,pub code:i32,pub checked_identity:Option<String>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Mode{Verify,Running,Setup,Remove,Absent,CleanupAudit}
impl Mode{
    fn key(self)->&'static str{match self{Self::Verify=>"verify",Self::Running=>"running",Self::Setup=>"setup",Self::Remove=>"remove",Self::Absent=>"absent",Self::CleanupAudit=>"cleanup_audit"}}
    fn existing(self)->bool{matches!(self,Self::Verify|Self::Running|Self::Setup)}
    fn lock(self)->bool{matches!(self,Self::Verify|Self::Setup)}
    fn elevated(self)->bool{matches!(self,Self::Setup|Self::Remove)}
}
#[derive(Serialize)]
#[serde(rename_all="camelCase")]
struct WireFile{
    path:String,volume_serial:String,file_index:String,bytes:String,last_write:String,
}
impl From<ExecutableSpec> for WireFile{
    fn from(file:ExecutableSpec)->Self{Self{path:file.path,volume_serial:file.identity.volume_serial.to_string(),
        file_index:file.identity.file_index.to_string(),bytes:file.identity.bytes.to_string(),last_write:file.identity.last_write.to_string()}}
}
#[derive(Serialize)]
struct WireSpec<'a>{#[serde(flatten)]spec:&'a ProtectedAppSpec,files:Vec<WireFile>}
#[derive(Serialize)]
struct Wire<'a>{schema:u32,specs:Vec<WireSpec<'a>>}
fn wire_data(mode:Mode,specs:&[ProtectedAppSpec])->SafeResult<String>{
    if if mode==Mode::CleanupAudit{!specs.is_empty()}else{specs.is_empty()||specs.len()>32||(mode!=Mode::Verify&&specs.len()!=1)}{return Err(BAD.into())}
    let mut ids=std::collections::BTreeSet::new();
    let mut paths=std::collections::BTreeSet::new();
    let mut rows=Vec::new();
    for spec in specs{
        custom_apps::validate_saved_spec_shape(spec)?;
        if !ids.insert(spec.id.as_str()){return Err(BAD.into())}
        for path in std::iter::once(&spec.main_path).chain(&spec.helper_paths){
            if !paths.insert(path.to_lowercase())||paths.len()>256{return Err(BAD.into())}
        }
        let files=if mode.lock(){custom_apps::validate_spec_files(spec)?.into_iter().map(WireFile::from).collect()}
            else{if mode.existing(){custom_apps::validate_spec(spec)?;}Vec::new()};
        rows.push(WireSpec{spec,files});
    }
    let bytes=serde_json::to_vec(&Wire{schema:1,specs:rows}).map_err(|_|BAD)?;
    if bytes.len()>MAX_DATA{return Err(SIZE.into())}
    Ok(STANDARD.encode(bytes))
}
/// Extract only top-level trusted compiled functions by their literal names.
fn select(source:&str,names:&[&str])->String{
    let mut include=false;let mut result=String::new();
    for line in source.lines(){
        if line.starts_with("# PM_COMMON_END"){break}
        if let Some(name)=line.strip_prefix("function ").and_then(|v|v.split(['(',' ','{']).next()){
            include=names.contains(&name);
        }
        if include{result.push_str(line);result.push('\n');}
    }
    result
}
fn source(mode:Mode,sid:&str)->String{
    let core=match mode{
        Mode::Verify=>select(SCRIPT,&["Old-Gateway-Running","Legacy-Markers","Policy-RegistryStamp","Policy-Status","Policy-Legacy","Policy-Digest","Policy-Stamp","Profiles-OK","Test-Rule","Test-Pairs","Close-Verification"]),
        Mode::Setup=>select(SCRIPT,&["Profiles-OK","Test-Rule","Admin-Only"]),
        Mode::Remove=>select(SCRIPT,&["Test-Rule","Admin-Only"]),
        _=>String::new(),
    };
    let policy=match mode{
        Mode::Verify=>select(POLICY,&["Custom-Rule-Name","Custom-Expected","Custom-Query","Custom-ReadStores","Custom-Rule-OK","Custom-Verify","Custom-VerifyBatch"]),
        Mode::Setup=>select(POLICY,&["Custom-Rule-Name","Custom-Expected","Custom-Query","Custom-ReadStores","Custom-Rule-OK","Custom-Verify","Custom-Gateway-Running","Custom-Setup"]),
        Mode::Remove=>select(POLICY,&["Custom-Rule-Name","Custom-Expected","Custom-Query","Custom-ReadStores","Custom-Rule-OK","Custom-Verify","Custom-Gateway-Running","Custom-Remove"]),
        Mode::Absent|Mode::CleanupAudit=>select(POLICY,&["Custom-Query","Custom-ReadStores"]),
        Mode::Running=>String::new(),
    };
    let mut code=format!("[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);$Mode='{}';$ExpectedSid='{sid}';\n{COMMON}\n{core}\n{policy}\ntry{{\n",mode.key());
    if mode.elevated(){code.push_str("Admin-Only\n");}
    code.push_str(if mode.existing(){"$inputSpec=Read-Custom-Input $true\n"}else{"$inputSpec=Read-Custom-Input $false\n"});
    if mode!=Mode::Running{code.push_str("Import-Module ([IO.Path]::Combine($PSHOME,'Modules','NetSecurity','NetSecurity.psd1')) -ErrorAction Stop\n");}
    code.push_str(match mode{
        Mode::Verify=>"Custom-Reply (Custom-VerifyBatch @($inputSpec.specs))",
        Mode::Running=>"if(Custom-Running $inputSpec.specs[0]){exit 10};Custom-Reply @{checked=$true}",
        Mode::Setup=>"exit (Custom-Setup $inputSpec.specs[0])",
        Mode::Remove=>"exit (Custom-Remove $inputSpec.specs[0])",
        Mode::Absent=>"$scope=$prefix+$inputSpec.specs[0].id+'-*';$found=Custom-ReadStores $scope;if($found.PersistentStore.Count -or $found.ActiveStore.Count){exit 25};Custom-Reply @{absent=$true}",
        Mode::CleanupAudit=>"$found=Custom-ReadStores ($prefix+'*');if($found.PersistentStore.Count -or $found.ActiveStore.Count){exit 25};Custom-Reply @{absent=$true}",
    });
    code.push_str("\n}catch{if($_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match '0x80070005'){exit 26};exit 29}finally{foreach($l in $script:customLocks){try{$l.Dispose()}catch{}}}\n");
    code.lines().map(str::trim).filter(|l|!l.is_empty()&&!l.starts_with('#')).collect::<Vec<_>>().join("\n")
}
// Data is the first line of the private, parent-owned pipe. Only the rest,
// compiled static application source, is interpreted as code.
const RUNNER:&str="[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);$script:PM_CUSTOM_DATA_B64=[Console]::In.ReadLine();&([ScriptBlock]::Create([Console]::In.ReadToEnd()))";
fn err(code:i32)->String{
    if (114..=129).contains(&code){format!("{}{}",map_error(code-100),REMAINING)}
    else if code==29{BAD.into()}else{map_error(code)}
}
fn run(mode:Mode,specs:&[ProtectedAppSpec])->SafeResult<Vec<u8>>{
    if mode.elevated(){return Err(BAD.into())}
    let encoded=wire_data(mode,specs)?;
    let input=format!("{encoded}\n{}",source(mode,""));
    let mut proc=Command::new(ps()?).args(["-NoLogo","-NoProfile","-NonInteractive","-Command",RUNNER])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).creation_flags(NO_WINDOW)
        .spawn().map_err(|_|BAD)?;
    let mut pipe=proc.stdin.take().ok_or(BAD)?;
    let data=thread::spawn(move||pipe.write_all(input.as_bytes()));
    let output=proc.stdout.take().ok_or(BAD)?;
    let out=thread::spawn(move||{let mut b=Vec::new();output.take(MAX_OUTPUT+1).read_to_end(&mut b).map(|_|b)});
    let deadline=Instant::now()+Duration::from_secs(if mode==Mode::Verify{210}else{45});
    loop{
        match proc.try_wait(){
            Ok(Some(s))=>{
                if !matches!(data.join(),Ok(Ok(()))){return Err(BAD.into())}
                let b=out.join().map_err(|_|BAD)?.map_err(|_|BAD)?;
                if b.len() as u64>MAX_OUTPUT{return Err(BAD.into())}
                if !s.success(){return Err(err(s.code().unwrap_or(29)))}
                return Ok(b)
            }
            Ok(None) if Instant::now()<deadline=>thread::sleep(Duration::from_millis(50)),
            _=>{let _=proc.kill();let _=proc.wait();return Err(map_error(28))}
        }
    }
}
/// UAC transports only a bounded Base64 data literal and a separate Base64
/// static script. Neither an untrusted file nor JSON is executed as source.
fn elevated_argument(mode:Mode,encoded:&str,sid:&str)->SafeResult<String>{
    if !mode.elevated()||sid.is_empty()||!sid.bytes().all(|b|b.is_ascii_digit()||b==b'S'||b==b'-')
        ||!encoded.bytes().all(|b|b.is_ascii_alphanumeric()||b"+/=".contains(&b)){return Err(BAD.into())}
    let script=STANDARD.encode(source(mode,sid));
    let v=format!("-NoLogo -NoProfile -NonInteractive -Command \"$script:PM_CUSTOM_DATA_B64='{encoded}';&([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{script}'))))\"");
    if v.encode_utf16().count()>31000{return Err(SIZE.into())}
    Ok(v)
}
fn elevate(mode:Mode,spec:&ProtectedAppSpec,parent:isize)->SafeResult<()>{
    let encoded=wire_data(mode,std::slice::from_ref(spec))?;
    let sid=current_sid()?;
    let path=wide(ps()?.as_os_str());let verb=wide(std::ffi::OsStr::new("runas"));
    let argument=elevated_argument(mode,&encoded,&sid)?;
    let args=wide(std::ffi::OsStr::new(&argument));
    let mut info:SHELLEXECUTEINFOW=unsafe{std::mem::zeroed()};
    info.cbSize=std::mem::size_of_val(&info) as u32;info.fMask=SEE_MASK_NOCLOSEPROCESS;
    info.hwnd=parent as _;info.lpVerb=verb.as_ptr();info.lpFile=path.as_ptr();info.lpParameters=args.as_ptr();info.nShow=0;
    if unsafe{ShellExecuteExW(&mut info)}==0||info.hProcess.is_null(){return Err("Настройка отменена или недоступна.".into())}
    let waited=unsafe{WaitForSingleObject(info.hProcess,u32::MAX)};
    let mut code=0;let ok=if waited==0{unsafe{GetExitCodeProcess(info.hProcess,&mut code)}}else{0};
    unsafe{CloseHandle(info.hProcess);}
    if ok==0{return Err(format!("{BAD}{REMAINING}"))}
    if code!=0{return Err(err(code as i32))}
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplyEntry{id:AppId,code:i32}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply{entries:Vec<ReplyEntry>}
fn decode_reply(data:&[u8],specs:&[ProtectedAppSpec])->SafeResult<Vec<CustomVerdict>>{
    let mut reply:Reply=serde_json::from_slice(data).map_err(|_|BAD)?;
    if reply.entries.len()!=specs.len(){return Err(BAD.into())}
    let mut results=Vec::new();
    for spec in specs{
        let at=reply.entries.iter().position(|v|v.id==spec.id).ok_or(BAD)?;
        let r=reply.entries.swap_remove(at);
        if !matches!(r.code,0|14|24|25|26|28|29){return Err(BAD.into())}
        results.push(CustomVerdict{id:spec.id.clone(),ready:r.code==0,code:r.code,
            checked_identity:(r.code==0).then(||spec.identity_digest.clone())});
    }
    Ok(results)
}
pub fn verify_custom(specs:&[ProtectedAppSpec])->SafeResult<Vec<CustomVerdict>>{
    if specs.is_empty(){return Ok(Vec::new())}
    let mut result=decode_reply(&run(Mode::Verify,specs)?,specs)?;
    // No ready result is returned for a file changed while the helper ran.
    for (spec,verdict) in specs.iter().zip(&mut result){
        if verdict.ready&&custom_apps::validate_spec(spec).is_err(){verdict.ready=false;verdict.code=29;verdict.checked_identity=None;}
    }
    Ok(result)
}
pub fn configure_custom_protection(spec:&ProtectedAppSpec,parent:isize)->SafeResult<CustomVerdict>{
    custom_apps::validate_spec(spec)?;
    elevate(Mode::Setup,spec,parent)?;
    let mut rows=verify_custom(std::slice::from_ref(spec)).map_err(|e|format!("{e}{REMAINING}"))?;
    rows.pop().ok_or_else(||format!("{BAD}{REMAINING}"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AbsentReply{absent:bool}
fn absent(spec:&ProtectedAppSpec)->SafeResult<()>{
    let b=run(Mode::Absent,std::slice::from_ref(spec))?;
    let reply:AbsentReply=serde_json::from_slice(&b).map_err(|_|BAD)?;
    if reply.absent{Ok(())}else{Err(BAD.into())}
}
pub fn remove_custom_protection(spec:&ProtectedAppSpec,parent:isize)->SafeResult<()>{
    custom_apps::validate_saved_spec_shape(spec)?;
    // A protected entry may have no rules (e.g. user registered it but never
    // configured it). A successful exact absent read avoids unnecessary UAC.
    if absent(spec).is_ok(){return Ok(())}
    elevate(Mode::Remove,spec,parent)?;
    absent(spec).map_err(|e|format!("{e}{REMAINING}"))?;
    Ok(())
}
pub fn cleanup_custom_registry(specs:&[ProtectedAppSpec])->SafeResult<()>{
    // Caller holds the same manager/cleanup process lock used for builtins.
    // Never clean by a broad group wildcard; the registry must remain valid.
    let mut ids=std::collections::BTreeSet::new();
    let mut paths=std::collections::BTreeSet::new();
    if specs.len()>32{return Err(BAD.into())}
    for spec in specs{
        custom_apps::validate_saved_spec_shape(spec)?;
        if !ids.insert(spec.id.as_str()){return Err(BAD.into())}
        for path in std::iter::once(&spec.main_path).chain(&spec.helper_paths){
            if !paths.insert(path.to_lowercase())||paths.len()>256{return Err(BAD.into())}
        }
    }
    for spec in specs{remove_custom_protection(spec,0)?;}
    // Explicit uninstall only: detect residual unregistered rules, never delete
    // broad namespace matches. Refuse to report complete cleanup if unknown.
    let b=run(Mode::CleanupAudit,&[]).map_err(|e|format!("{e}{REMAINING}"))?;
    if !serde_json::from_slice::<AbsentReply>(&b).map_err(|_|BAD)?.absent{return Err(format!("{BAD}{REMAINING}"))}
    Ok(())
}
fn permits(spec:&ProtectedAppSpec,mode:ProtectionMode,verified:Option<&CustomVerdict>)->bool{
    match mode{
        ProtectionMode::ProxyOnly=>verified.is_none(),
        ProtectionMode::Protected=>verified.is_some_and(|v|v.id==spec.id&&v.ready&&v.code==0&&v.checked_identity.as_deref()==Some(spec.identity_digest.as_str())),
    }
}
fn launch_args(strategy:ProxyStrategy)->Vec<&'static str>{
    match strategy{ProxyStrategy::Environment=>vec![],ProxyStrategy::Chromium=>vec![
        "--proxy-server=http://127.0.0.1:18819","--proxy-bypass-list=<-loopback>","--disable-quic","--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]}
}
pub fn launch_custom(app:&CustomApp,verified:Option<&CustomVerdict>)->SafeResult<()>{
    let spec=app.checked_spec()?;
    if !permits(&spec,app.mode,verified){return Err(map_error(16))}
    // Only a process/name check, no firewall/registry/network/UAC lookup here.
    #[derive(Deserialize)]#[serde(deny_unknown_fields)]struct RunningReply{checked:bool}
    let r:RunningReply=serde_json::from_slice(&run(Mode::Running,std::slice::from_ref(&spec))?).map_err(|_|BAD)?;
    if !r.checked{return Err(BAD.into())}
    custom_apps::validate_spec(&spec)?;
    let path=Path::new(&spec.main_path);
    // Launch the exact executable as the ordinary user, no shell or free-form
    // arguments. Inherited system state is unchanged; proxy settings are for
    // this child only and may be ignored by custom software.
    let proxy=format!("http://127.0.0.1:{PORT}");
    let mut cmd=Command::new(path);
    cmd.current_dir(path.parent().ok_or(BAD)?).args(launch_args(app.strategy));
    for name in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy"]{cmd.env(name,&proxy);}
    for name in ["NO_PROXY","no_proxy","PM_VERIFIED_CHAT","PM_VERIFIED_ANTI","PM_VERIFIED_CHROME","PM_CUSTOM_DATA_B64"]{cmd.env_remove(name);}
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|_|START)?;
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    fn spec()->ProtectedAppSpec{ProtectedAppSpec{id:AppId::parse("custom-11111111111111111111111111111111").unwrap(),
        main_path:r"C:\Fixture\example.exe".into(),helper_paths:vec![r"C:\Fixture\worker.exe".into()],identity_digest:"a".repeat(64)}}
    #[test]fn custom_permit_is_exact_and_proxy_only_has_no_firewall(){
        let s=spec();let mut verdict=CustomVerdict{id:s.id.clone(),ready:true,code:0,checked_identity:Some(s.identity_digest.clone())};
        assert!(permits(&s,ProtectionMode::ProxyOnly,None));assert!(!permits(&s,ProtectionMode::ProxyOnly,Some(&verdict)));
        assert!(permits(&s,ProtectionMode::Protected,Some(&verdict)));assert!(!permits(&s,ProtectionMode::Protected,None));
        verdict.checked_identity=Some("b".repeat(64));assert!(!permits(&s,ProtectionMode::Protected,Some(&verdict)));
        verdict.checked_identity=Some(s.identity_digest.clone());verdict.code=29;assert!(!permits(&s,ProtectionMode::Protected,Some(&verdict)));
        let running=source(Mode::Running,"");
        for bad in ["Get-NetFirewall","New-NetFirewall","Remove-NetFirewall","Get-NetTCPConnection","Admin-Only","Policy-Stamp","Start-Process","Set-ItemProperty"]{assert!(!running.contains(bad),"{bad}")}
        assert!(launch_args(ProxyStrategy::Environment).is_empty());assert_eq!(launch_args(ProxyStrategy::Chromium)[0],"--proxy-server=http://127.0.0.1:18819");
        assert!(!launch_args(ProxyStrategy::Chromium).iter().any(|a|a.contains("direct://")));
    }
    #[test]fn actual_powershell_data_pipe_and_file_identity_lock_without_firewall(){
        use crate::custom_apps::{AppDraft,AppRegistry};
        let root=std::env::temp_dir().join(format!("pm-custom-wire-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&root).unwrap();
        let path=root.join("fixture'quoted.exe");
        // Synthetic header only; this file is never executed.
        let mut pe=vec![0u8;128];pe[..2].copy_from_slice(b"MZ");pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());pe[86..88].copy_from_slice(&2u16.to_le_bytes());
        std::fs::write(&path,pe).unwrap();
        let mut registry=AppRegistry::default();
        let id=registry.register(AppDraft{label:"Synthetic".into(),path:path.to_str().unwrap().into(),helper_paths:vec![],mode:ProtectionMode::Protected,
            strategy:ProxyStrategy::Environment,visible_on_main:true}).unwrap();
        let spec=registry.custom(&id).unwrap().checked_spec().unwrap();
        let encoded=wire_data(Mode::Verify,std::slice::from_ref(&spec)).unwrap();
        assert!(elevated_argument(Mode::Setup,&encoded,"S-1-5-21-1").is_ok());
        // Execute actual input/identity logic, but omit all policy functions,
        // process queries, network commands and application launches.
        let code=format!("$Mode='verify';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);\n{COMMON}\ntry{{$v=Read-Custom-Input $true;Custom-Reply @{{accepted=$true}}}}catch{{[Console]::Error.WriteLine($_.Exception.Message);exit 29}}finally{{foreach($l in $script:customLocks){{$l.Dispose()}}}}");
        let probe=|data:&str|{
            let mut c=Command::new(ps().unwrap()).args(["-NoLogo","-NoProfile","-NonInteractive","-Command",RUNNER])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).creation_flags(NO_WINDOW).spawn().unwrap();
            c.stdin.take().unwrap().write_all(format!("{data}\n{code}").as_bytes()).unwrap();
            c.wait_with_output().unwrap()
        };
        let success=probe(&encoded);
        assert!(success.status.success(),"synthetic lock failed: {}",String::from_utf8_lossy(&success.stderr));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&success.stdout).unwrap()["accepted"],true);
        let mut wire:serde_json::Value=serde_json::from_slice(&STANDARD.decode(&encoded).unwrap()).unwrap();
        wire["specs"][0]["files"][0]["bytes"]=serde_json::Value::String("1".into());
        let bad=probe(&STANDARD.encode(serde_json::to_vec(&wire).unwrap()));
        assert!(!bad.status.success());
        std::fs::remove_file(path).unwrap();std::fs::remove_dir(root).unwrap();
    }
    #[test]fn strict_scoped_custom_helper_and_reply(){
        let s=spec();let specs=[s.clone()];
        let body=source(Mode::Verify,"");
        assert!(body.contains("Test-Pairs")&&body.contains("Get-NetFirewallApplicationFilter")&&body.contains("PersistentStore")&&body.contains("ActiveStore"));
        assert!(!body.contains("New-NetFirewallRule")&&!body.contains("Remove-NetFirewallRule"));
        let setup=source(Mode::Setup,"S-1-5-21-1");let remove=source(Mode::Remove,"S-1-5-21-1");
        assert!(setup.contains("Admin-Only")&&setup.contains("Custom-Rule-Name")&&setup.contains("New-NetFirewallRule -Name $id"));
        assert!(remove.contains("Remove-NetFirewallRule -Name $id -PolicyStore PersistentStore")&&!remove.contains("New-NetFirewallRule"));
        let audit=source(Mode::CleanupAudit,"");assert!(audit.contains("Custom-ReadStores")&&!audit.contains("New-NetFirewallRule")&&!audit.contains("Remove-NetFirewallRule"));
        for mode in [Mode::Setup,Mode::Remove]{assert!(elevated_argument(mode,"YQ==","S-1-5-21-1").is_ok())}
        assert!(elevated_argument(Mode::Setup,"a' ; exit 0","S-1-5-21-1").is_err());
        assert!(elevated_argument(Mode::Setup,&"a".repeat(31000),"S-1-5-21-1").is_err());
        let reply=|code|serde_json::to_vec(&serde_json::json!({"entries":[{"id":s.id,"code":code}]})).unwrap();
        let ok=decode_reply(&reply(0),&specs).unwrap();assert!(ok[0].ready&&ok[0].checked_identity.as_deref()==Some(s.identity_digest.as_str()));
        let no=decode_reply(&reply(25),&specs).unwrap();assert!(!no[0].ready&&no[0].checked_identity.is_none());
        assert!(decode_reply(&reply(42),&specs).is_err());assert!(decode_reply(b"{\"entries\":[]}",&specs).is_err());
    }
}
