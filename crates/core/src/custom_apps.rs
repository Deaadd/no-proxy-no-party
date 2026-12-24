//! Versioned custom-app registry. The registry is desired configuration, not
//! a firewall or launch permit. All launchable/protected identities must be
//! checked again. UI layout has no bearing on protection membership.
use crate::{model::Target,preferences,SafeResult};
use serde::{Deserialize,Deserializer,Serialize};
use sha2::{Digest,Sha256};
use std::collections::{BTreeSet,HashSet};
use std::fs::{self,OpenOptions};
use std::io::{Read,Seek,SeekFrom};
use std::os::windows::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle};
use std::path::{Component,Path,PathBuf,Prefix};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom,BCRYPT_USE_SYSTEM_PREFERRED_RNG};

const FILE:&str="custom-apps-v1.json";
const SCHEMA:u32=1;
const MAX_REG:u64=512*1024;
const MAX_CUSTOM:usize=32;
const MAX_HELPERS:usize=16;
const MAX_FILES:usize=256;
const MAX_EXE:u64=8*1024*1024*1024;
const REPARSE:u32=0x400;
const OPEN_REPARSE_POINT:u32=0x00200000;
const BAD_ID:&str="Недопустимый идентификатор приложения.";
const BAD_REG:&str="Список приложений повреждён или имеет неподдерживаемый формат.";
const BAD_PATH:&str="Выберите обычный локальный EXE-файл приложения без ссылок.";
const UNAVAILABLE:&str="Файл приложения недоступен или используется.";
const CHANGED:&str="Исполняемый файл приложения изменился. Подтвердите новый файл и проверьте защиту.";
const DUPLICATE:&str="Этот исполняемый файл уже используется в списке приложений.";
const BUILTIN_KEYS:[&str;3]=["chrome","chatgpt","antigravity"];

#[derive(Clone,Debug,PartialEq,Eq,PartialOrd,Ord,Hash,Serialize)]
#[serde(transparent)]
pub struct AppId(String);
impl AppId{
    pub fn parse(s:&str)->SafeResult<Self>{
        if BUILTIN_KEYS.contains(&s)||s.strip_prefix("custom-").is_some_and(valid_custom_id){Ok(Self(s.into()))}
        else{Err(BAD_ID.into())}
    }
    pub fn as_str(&self)->&str{&self.0}
    pub fn builtin(&self)->Option<Target>{Target::parse(self.as_str()).ok()}
    pub fn is_custom(&self)->bool{self.0.starts_with("custom-")}
    pub fn custom_id(&self)->Option<&str>{self.0.strip_prefix("custom-")}
    pub fn from_builtin(target:Target)->Self{Self(target.key().into())}
}
impl<'de> Deserialize<'de> for AppId{
    fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
fn valid_custom_id(s:&str)->bool{
    s.len()==32&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&s.bytes().any(|b|b!=b'0')
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ProtectionMode{#[default]ProxyOnly,Protected}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ProxyStrategy{#[default]Environment,Chromium}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct AppPlacement{pub id:AppId,pub visible_on_main:bool,#[serde(default)]pub selected_for_batch:bool}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct FileIdentity{pub volume_serial:u32,pub file_index:u64,pub bytes:u64,pub last_write:u64}
impl FileIdentity{
    fn valid(&self)->bool{self.file_index!=0&&(88..=MAX_EXE).contains(&self.bytes)&&self.last_write!=0}
    fn key(&self)->(u32,u64){(self.volume_serial,self.file_index)}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct ExecutableSpec{pub path:String,pub identity:FileIdentity}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct CustomApp{
    pub id:AppId,pub label:String,pub exe:ExecutableSpec,pub helpers:Vec<ExecutableSpec>,
    pub mode:ProtectionMode,pub strategy:ProxyStrategy,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct AppDraft{
    pub label:String,pub path:String,#[serde(default)]pub helper_paths:Vec<String>,
    pub mode:ProtectionMode,pub strategy:ProxyStrategy,pub visible_on_main:bool,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct ProtectedAppSpec{
    pub id:AppId,pub main_path:String,pub helper_paths:Vec<String>,pub identity_digest:String,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct AppRegistry{schema:u32,custom:Vec<CustomApp>,placements:Vec<AppPlacement>}
impl Default for AppRegistry{
    fn default()->Self{Self{schema:SCHEMA,custom:vec![],placements:BUILTIN_KEYS.iter().map(|s|AppPlacement{
        id:AppId((*s).into()),visible_on_main:true,selected_for_batch:false}).collect()}}
}
fn valid_label(s:&str)->bool{
    !s.is_empty()&&s.trim()==s&&s.chars().count()<=64&&!s.chars().any(|c|c.is_control())
}
fn make_label(s:String)->SafeResult<String>{
    let s=s.trim().to_owned();if !valid_label(&s){return Err("Название приложения: от 1 до 64 символов.".into())}Ok(s)
}
fn local_shape(path:&Path)->SafeResult<(String,Vec<std::ffi::OsString>)>{
    let value=path.to_str().ok_or(BAD_PATH)?;
    if value.encode_utf16().count()>1024||value.contains('/')||value.chars().any(|c|c.is_control()){return Err(BAD_PATH.into())}
    let mut it=path.components();
    let letter=match it.next(){Some(Component::Prefix(p))=>match p.kind(){Prefix::Disk(c)=>c,_=>return Err(BAD_PATH.into())},_=>return Err(BAD_PATH.into())};
    if it.next()!=Some(Component::RootDir){return Err(BAD_PATH.into())}
    let mut parts=Vec::new();
    for c in it{
        let Component::Normal(s)=c else{return Err(BAD_PATH.into())};
        let s=s.to_str().ok_or(BAD_PATH)?;
        if s.is_empty()||s.ends_with(['.',' '])||s.contains([':','*','?','"','<','>','|']){return Err(BAD_PATH.into())}
        parts.push(std::ffi::OsString::from(s));
    }
    if parts.is_empty()||parts.len()>64||!path.extension().and_then(|v|v.to_str()).is_some_and(|s|s.eq_ignore_ascii_case("exe")){
        return Err(BAD_PATH.into())
    }
    let leaf=path.file_name().and_then(|x|x.to_str()).ok_or(BAD_PATH)?.to_ascii_lowercase();
    // Built-ins have their own launch/protection contract. Common shared
    // interpreters/system hosts and the existing proxy engine are not apps in
    // this release: a path-wide block would affect unrelated tasks.
    if ["chatgpt.exe","antigravity.exe","chrome.exe","xray.exe","proxy-manager.exe","proxy-manager-core.exe",
        "no-proxy-no-party.exe","no proxy, no party.exe","cmd.exe","powershell.exe","powershell_ise.exe","pwsh.exe",
        "wscript.exe","cscript.exe","rundll32.exe","regsvr32.exe","mshta.exe","conhost.exe","svchost.exe","explorer.exe",
        "dllhost.exe","msiexec.exe","services.exe","wininit.exe","lsass.exe"].contains(&leaf.as_str()){
        return Err(BAD_PATH.into())
    }
    let lower=value.to_lowercase();
    if lower.contains(r"\programs\antigravity\")||lower.contains(r"\windowsapps\openai.codex_")
        ||lower.contains(r"\google\chrome\application\"){return Err(BAD_PATH.into())}
    Ok((format!("{}:\\",letter as char),parts))
}
fn wide(path:&Path)->Vec<u16>{path.as_os_str().encode_wide().chain(Some(0)).collect()}
#[repr(C)]struct FileTime{lo:u32,hi:u32}
#[repr(C)]struct HandleInfo{attributes:u32,created:FileTime,access:FileTime,write:FileTime,volume:u32,
    size_hi:u32,size_lo:u32,links:u32,index_hi:u32,index_lo:u32}
#[link(name="kernel32")]
extern "system"{
    fn GetDriveTypeW(root:*const u16)->u32;
    fn GetWindowsDirectoryW(buffer:*mut u16,size:u32)->u32;
    fn GetFinalPathNameByHandleW(file:*mut std::ffi::c_void,buffer:*mut u16,size:u32,flags:u32)->u32;
    fn GetFileInformationByHandle(file:*mut std::ffi::c_void,info:*mut HandleInfo)->i32;
}
fn under_path(path:&str,root:&str)->bool{
    let p=path.to_lowercase();let r=root.trim_end_matches('\\').to_lowercase();
    p==r||p.strip_prefix(&r).is_some_and(|tail|tail.starts_with('\\'))
}
fn check_scope(path:&Path)->SafeResult<()>{
    let (volume,parts)=local_shape(path)?;
    if unsafe{GetDriveTypeW(wide(Path::new(&volume)).as_ptr())}!=3{return Err(BAD_PATH.into())}
    let mut w=[0u16;1024];let n=unsafe{GetWindowsDirectoryW(w.as_mut_ptr(),w.len() as u32)} as usize;
    if n==0||n>=w.len(){return Err(BAD_PATH.into())}
    let windows=String::from_utf16(&w[..n]).map_err(|_|BAD_PATH)?;
    if under_path(path.to_str().ok_or(BAD_PATH)?,&windows){return Err(BAD_PATH.into())}
    let mut current=PathBuf::from(volume);
    let count=parts.len();
    for (i,p) in parts.iter().enumerate(){
        current.push(p);let meta=fs::symlink_metadata(&current).map_err(|_|UNAVAILABLE)?;
        if meta.file_attributes()&REPARSE!=0||if i+1==count{!meta.is_file()}else{!meta.is_dir()}{return Err(BAD_PATH.into())}
    }
    if let Ok(ours)=std::env::current_exe(){
        if let (Some(p),Some(o))=(path.to_str(),ours.to_str()){
            if p.eq_ignore_ascii_case(o){return Err(BAD_PATH.into())}
        }
    }
    Ok(())
}
fn handle_path(file:&fs::File)->SafeResult<String>{
    let mut w=[0u16;2048];
    let n=unsafe{GetFinalPathNameByHandleW(file.as_raw_handle() as _,w.as_mut_ptr(),w.len() as u32,0)} as usize;
    if n==0||n>=w.len(){return Err(BAD_PATH.into())}
    let s=String::from_utf16(&w[..n]).map_err(|_|BAD_PATH)?;
    let normal=s.strip_prefix(r"\\?\").ok_or(BAD_PATH)?.to_owned();
    local_shape(Path::new(&normal))?;Ok(normal)
}
fn handle_identity(file:&fs::File)->SafeResult<FileIdentity>{
    let mut h:HandleInfo=unsafe{std::mem::zeroed()};
    if unsafe{GetFileInformationByHandle(file.as_raw_handle() as _,&mut h)}==0
        ||h.attributes&REPARSE!=0||h.attributes&0x10!=0||h.links!=1{return Err(BAD_PATH.into())}
    let result=FileIdentity{volume_serial:h.volume,file_index:(u64::from(h.index_hi)<<32)|u64::from(h.index_lo),
        bytes:(u64::from(h.size_hi)<<32)|u64::from(h.size_lo),last_write:(u64::from(h.write.hi)<<32)|u64::from(h.write.lo)};
    if !result.valid(){return Err(BAD_PATH.into())}Ok(result)
}
fn check_pe(file:&mut fs::File,identity:&FileIdentity)->SafeResult<()>{
    let mut header=[0u8;64];file.read_exact(&mut header).map_err(|_|BAD_PATH)?;
    if &header[..2]!=b"MZ"{return Err(BAD_PATH.into())}
    let pe=u32::from_le_bytes([header[60],header[61],header[62],header[63]]) as u64;
    if pe<64||pe>1_048_576||pe+24>identity.bytes{return Err(BAD_PATH.into())}
    file.seek(SeekFrom::Start(pe)).map_err(|_|BAD_PATH)?;
    let mut h=[0u8;24];file.read_exact(&mut h).map_err(|_|BAD_PATH)?;
    let characteristics=u16::from_le_bytes([h[22],h[23]]);
    if &h[..4]!=b"PE\0\0"||h[4..6]==[0,0]||characteristics&0x0002==0||characteristics&0x2000!=0{return Err(BAD_PATH.into())}
    Ok(())
}
/// Native metadata only. Read a bounded DOS/PE header; never execute the
/// selected file or inspect its configuration/content. No write/delete share.
pub fn validate_candidate(path:&Path)->SafeResult<ExecutableSpec>{
    check_scope(path)?;
    let mut file=OpenOptions::new().read(true).share_mode(1).custom_flags(OPEN_REPARSE_POINT)
        .open(path).map_err(|_|UNAVAILABLE)?;
    let actual=handle_path(&file)?;
    check_scope(Path::new(&actual))?;
    let identity=handle_identity(&file)?;
    check_pe(&mut file,&identity)?;
    if handle_identity(&file)?!=identity||handle_path(&file)?!=actual{return Err(CHANGED.into())}
    // Re-open by canonical path just to confirm the same file ID, not merely
    // that a path exists. Same-user adversarial replacement after the caller
    // releases this handle is not an OS sandbox; launcher rechecks at start.
    let verify=OpenOptions::new().read(true).share_mode(1).custom_flags(OPEN_REPARSE_POINT)
        .open(&actual).map_err(|_|UNAVAILABLE)?;
    if handle_identity(&verify)?!=identity||handle_path(&verify)?!=actual{return Err(CHANGED.into())}
    Ok(ExecutableSpec{path:actual,identity})
}
fn checked_file(f:&ExecutableSpec)->SafeResult<ExecutableSpec>{
    let current=validate_candidate(Path::new(&f.path))?;
    if &current!=f{return Err(CHANGED.into())}Ok(current)
}
fn push_bytes(h:&mut Sha256,b:&[u8]){h.update((b.len() as u64).to_le_bytes());h.update(b);}
fn spec_hash(id:&AppId,exe:&ExecutableSpec,helpers:&[ExecutableSpec])->String{
    let mut h=Sha256::new();push_bytes(&mut h,b"pm-custom-app-identity-v1");push_bytes(&mut h,id.as_str().as_bytes());
    let mut add=|p:&ExecutableSpec|{
        push_bytes(&mut h,p.path.as_bytes());h.update(p.identity.volume_serial.to_le_bytes());h.update(p.identity.file_index.to_le_bytes());
        h.update(p.identity.bytes.to_le_bytes());h.update(p.identity.last_write.to_le_bytes());
    };
    add(exe);
    let mut hs:Vec<&ExecutableSpec>=helpers.iter().collect();hs.sort_by(|a,b|a.path.cmp(&b.path));
    for f in hs{add(f)}
    format!("{:x}",h.finalize())
}
fn validate_files(exe:&ExecutableSpec,helpers:&[ExecutableSpec])->SafeResult<()>{
    if helpers.len()>MAX_HELPERS{return Err(BAD_REG.into())}
    let mut ids=HashSet::new();let mut paths=HashSet::new();
    for f in std::iter::once(exe).chain(helpers){
        local_shape(Path::new(&f.path))?;
        if !f.identity.valid()||!ids.insert(f.identity.key())||!paths.insert(f.path.to_lowercase()){return Err(DUPLICATE.into())}
    }
    Ok(())
}
fn resolve_files(path:&str,helpers:&[String])->SafeResult<(ExecutableSpec,Vec<ExecutableSpec>)>{
    if helpers.len()>MAX_HELPERS{return Err(BAD_REG.into())}
    let e=validate_candidate(Path::new(path))?;
    let hs=helpers.iter().map(|p|validate_candidate(Path::new(p))).collect::<SafeResult<Vec<_>>>()?;
    validate_files(&e,&hs)?;Ok((e,hs))
}
impl CustomApp{
    pub fn identity_digest(&self)->String{spec_hash(&self.id,&self.exe,&self.helpers)}
    pub fn saved_spec(&self)->ProtectedAppSpec{ProtectedAppSpec{id:self.id.clone(),main_path:self.exe.path.clone(),
        helper_paths:self.helpers.iter().map(|x|x.path.clone()).collect(),identity_digest:self.identity_digest()}}
    /// Stored desired specification. Not a current verification/launch permit.
    pub fn protected_spec(&self)->ProtectedAppSpec{self.saved_spec()}
    pub fn checked_spec(&self)->SafeResult<ProtectedAppSpec>{
        if !self.id.is_custom(){return Err(BAD_ID.into())}
        validate_files(&self.exe,&self.helpers)?;
        checked_file(&self.exe)?;for p in &self.helpers{checked_file(p)?;}
        Ok(self.saved_spec())
    }
}
pub fn validate_spec_files(s:&ProtectedAppSpec)->SafeResult<Vec<ExecutableSpec>>{
    if !s.id.is_custom(){return Err(BAD_ID.into())}
    let (exe,helpers)=resolve_files(&s.main_path,&s.helper_paths)?;
    if exe.path!=s.main_path||helpers.iter().map(|h|h.path.as_str()).ne(s.helper_paths.iter().map(String::as_str))
        ||spec_hash(&s.id,&exe,&helpers)!=s.identity_digest{return Err(CHANGED.into())}
    Ok(std::iter::once(exe).chain(helpers).collect())
}
pub fn validate_spec(s:&ProtectedAppSpec)->SafeResult<()>{validate_spec_files(s).map(|_|())}
impl AppRegistry{
    pub fn load(root:&Path)->SafeResult<Self>{
        let r=preferences::read_json::<Self>(root,FILE,MAX_REG)?.unwrap_or_default();
        r.validate()?;Ok(r)
    }
    pub fn save(&self,root:&Path)->SafeResult<()>{
        self.validate()?;
        if serde_json::to_vec(self).map_err(|_|BAD_REG)?.len() as u64>MAX_REG{return Err(BAD_REG.into())}
        preferences::write_json(root,FILE,self)
    }
    fn validate(&self)->SafeResult<()>{
        if self.schema!=SCHEMA||self.custom.len()>MAX_CUSTOM||self.placements.len()!=BUILTIN_KEYS.len()+self.custom.len(){return Err(BAD_REG.into())}
        let mut keys:BTreeSet<AppId>=BUILTIN_KEYS.iter().map(|s|AppId((*s).into())).collect();
        let mut files=HashSet::new();let mut paths=HashSet::new();
        for app in &self.custom{
            if !app.id.is_custom()||!keys.insert(app.id.clone())||!valid_label(&app.label){return Err(BAD_REG.into())}
            validate_files(&app.exe,&app.helpers)?;
            for e in std::iter::once(&app.exe).chain(&app.helpers){
                if !files.insert(e.identity.key())||!paths.insert(e.path.to_lowercase()){return Err(DUPLICATE.into())}
            }
        }
        if files.len()>MAX_FILES{return Err(BAD_REG.into())}
        let mut placement_keys=BTreeSet::new();
        for p in &self.placements{if !placement_keys.insert(p.id.clone()){return Err(BAD_REG.into())}}
        if placement_keys!=keys{return Err(BAD_REG.into())}Ok(())
    }
    pub fn placements(&self)->&[AppPlacement]{&self.placements}
    pub fn custom_entries(&self)->&[CustomApp]{&self.custom}
    pub fn custom(&self,id:&AppId)->Option<&CustomApp>{self.custom.iter().find(|x|&x.id==id)}
    fn custom_mut(&mut self,id:&AppId)->SafeResult<&mut CustomApp>{self.custom.iter_mut().find(|x|&x.id==id).ok_or(BAD_ID.into())}
    fn next_id(&self)->SafeResult<AppId>{
        for _ in 0..8{
            let mut raw=[0u8;16];let rc=unsafe{BCryptGenRandom(std::ptr::null_mut(),raw.as_mut_ptr(),raw.len() as u32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)};
            if rc<0{return Err(BAD_REG.into())}
            let s=format!("custom-{}",raw.iter().map(|b|format!("{b:02x}")).collect::<String>());
            if let Ok(id)=AppId::parse(&s){if self.custom(&id).is_none(){return Ok(id)}}
        }
        Err(BAD_REG.into())
    }
    pub fn register(&mut self,draft:AppDraft)->SafeResult<AppId>{
        if self.custom.len()>=MAX_CUSTOM{return Err(BAD_REG.into())}
        let id=self.next_id()?;let label=make_label(draft.label)?;
        let (exe,helpers)=resolve_files(&draft.path,&draft.helper_paths)?;
        let app=CustomApp{id:id.clone(),label,exe,helpers,mode:draft.mode,strategy:draft.strategy};
        let mut candidate=self.clone();candidate.custom.push(app);
        candidate.placements.push(AppPlacement{id:id.clone(),visible_on_main:draft.visible_on_main,selected_for_batch:false});
        candidate.validate()?;*self=candidate;Ok(id)
    }
    pub fn edit(&mut self,id:&AppId,draft:AppDraft)->SafeResult<()>{
        let mut candidate=self.clone();let app=candidate.custom_mut(id)?;
        let (exe,helpers)=resolve_files(&draft.path,&draft.helper_paths)?;
        app.label=make_label(draft.label)?;app.exe=exe;app.helpers=helpers;app.mode=draft.mode;app.strategy=draft.strategy;
        let p=candidate.placements.iter_mut().find(|x|&x.id==id).ok_or(BAD_ID)?;
        p.visible_on_main=draft.visible_on_main;candidate.validate()?;*self=candidate;Ok(())
    }
    pub fn rename(&mut self,id:&AppId,label:String)->SafeResult<()>{self.custom_mut(id)?.label=make_label(label)?;Ok(())}
    pub fn set_mode(&mut self,id:&AppId,mode:ProtectionMode)->SafeResult<()>{
        if mode==ProtectionMode::Protected{self.resolve_custom(id)?;}
        self.custom_mut(id)?.mode=mode;Ok(())
    }
    #[cfg(debug_assertions)]
    pub fn set_mode_fixture(&mut self,id:&AppId,mode:ProtectionMode)->SafeResult<()>{
        // Only a debug fixture caller, never production IPC.
        let a=self.custom_mut(id)?;
        if a.exe.identity.volume_serial!=42||!a.exe.path.starts_with(r"C:\ProxyManagerFixture\"){return Err(BAD_ID.into())}
        a.mode=mode;Ok(())
    }
    pub fn set_strategy(&mut self,id:&AppId,strategy:ProxyStrategy)->SafeResult<()>{self.custom_mut(id)?.strategy=strategy;Ok(())}
    pub fn refresh_identity(&mut self,id:&AppId)->SafeResult<()>{
        let mut c=self.clone();let app=c.custom_mut(id)?;
        let old_path=app.exe.path.clone();let old_helpers=app.helpers.iter().map(|x|x.path.clone()).collect::<Vec<_>>();
        let (exe,helpers)=resolve_files(&old_path,&old_helpers)?;
        if exe.path!=old_path||helpers.iter().map(|x|x.path.as_str()).ne(old_helpers.iter().map(String::as_str)){return Err(CHANGED.into())}
        app.exe=exe;app.helpers=helpers;c.validate()?;*self=c;Ok(())
    }
    pub fn set_layout(&mut self,layout:Vec<AppPlacement>)->SafeResult<()>{
        let mut candidate=self.clone();candidate.placements=layout;candidate.validate()?;*self=candidate;Ok(())
    }
    pub fn set_visibility(&mut self,id:&AppId,visible:bool)->SafeResult<()>{
        self.placements.iter_mut().find(|p|&p.id==id).ok_or(BAD_ID)?.visible_on_main=visible;Ok(())
    }
    pub fn remove(&mut self,id:&AppId)->SafeResult<CustomApp>{
        let i=self.custom.iter().position(|a|&a.id==id).ok_or(BAD_ID)?;
        let mut candidate=self.clone();let app=candidate.custom.remove(i);candidate.placements.retain(|p|&p.id!=id);
        candidate.validate()?;*self=candidate;Ok(app)
    }
    pub fn resolve_custom(&self,id:&AppId)->SafeResult<CustomApp>{
        let app=self.custom(id).ok_or(BAD_ID)?;app.checked_spec()?;Ok(app.clone())
    }
    pub fn protected_specs(&self)->SafeResult<Vec<ProtectedAppSpec>>{
        let mut result=self.custom.iter().filter(|a|a.mode==ProtectionMode::Protected).map(CustomApp::checked_spec).collect::<SafeResult<Vec<_>>>()?;
        result.sort_by(|a,b|a.id.cmp(&b.id));Ok(result)
    }
    pub fn saved_protected_specs(&self)->Vec<ProtectedAppSpec>{
        let mut result=self.custom.iter().filter(|a|a.mode==ProtectionMode::Protected).map(CustomApp::saved_spec).collect::<Vec<_>>();
        result.sort_by(|a,b|a.id.cmp(&b.id));result
    }
    /// Desired protected set identity; never a proof. Visibility, order, label,
    /// proxy-only items, launch strategy and batch choice do not affect it.
    pub fn policy_digest(&self)->String{
        let mut sha=Sha256::new();push_bytes(&mut sha,b"pm-custom-policy-v1");
        for s in self.saved_protected_specs(){push_bytes(&mut sha,s.id.as_str().as_bytes());push_bytes(&mut sha,s.identity_digest.as_bytes());}
        format!("{:x}",sha.finalize())
    }
    #[cfg(debug_assertions)]
    pub fn register_fixture(&mut self,label:String,mode:ProtectionMode,strategy:ProxyStrategy,visible_on_main:bool)->SafeResult<AppId>{
        let label=make_label(label)?;
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(1);
        let n=NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        let id=AppId::parse(&format!("custom-{n:032x}"))?;
        if self.custom(&id).is_some(){return Err(BAD_REG.into())}
        let mut candidate=self.clone();candidate.custom.push(CustomApp{id:id.clone(),label,mode,strategy,
            exe:ExecutableSpec{path:format!(r"C:\ProxyManagerFixture\app-{n}.exe"),identity:FileIdentity{volume_serial:42,file_index:n,bytes:128,last_write:1}},helpers:vec![]});
        candidate.placements.push(AppPlacement{id:id.clone(),visible_on_main,selected_for_batch:false});candidate.validate()?;
        *self=candidate;Ok(id)
    }
}

/// Stored scope shape only, for removing exactly owned named rules even
/// after an uninstall. Does not authorize a launch or establish current
/// identity. Removal still must verify ownership/group and exact rule key.
pub fn validate_saved_spec_shape(s:&ProtectedAppSpec)->SafeResult<()>{
    if !s.id.is_custom()||s.helper_paths.len()>MAX_HELPERS||s.identity_digest.len()!=64||
        !s.identity_digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(BAD_REG.into())}
    let mut paths=HashSet::new();
    for p in std::iter::once(&s.main_path).chain(&s.helper_paths){
        let (volume,_)=local_shape(Path::new(p))?;
        if unsafe{GetDriveTypeW(wide(Path::new(&volume)).as_ptr())}!=3{return Err(BAD_PATH.into())}
        let mut w=[0u16;1024];let n=unsafe{GetWindowsDirectoryW(w.as_mut_ptr(),w.len() as u32)} as usize;
        if n==0||n>=w.len()||under_path(p,&String::from_utf16(&w[..n]).map_err(|_|BAD_PATH)?){return Err(BAD_PATH.into())}
        if !paths.insert(p.to_lowercase()){return Err(DUPLICATE.into())}
    }
    Ok(())
}

// Native resource extraction for the user-selected, revalidated custom
// executable only. This loads icons, never starts the binary or shell verb.
mod native_icon{
    use super::*;
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    type H=*mut std::ffi::c_void;
    const W:usize=32;
    const N:usize=W*W*4;
    #[repr(C)]struct BitmapHeader{size:u32,width:i32,height:i32,planes:u16,bits:u16,compression:u32,
        image_size:u32,x_ppm:i32,y_ppm:i32,colors_used:u32,colors_important:u32}
    #[link(name="shell32")]extern "system"{
        fn ExtractIconExW(path:*const u16,index:i32,large:*mut H,small:*mut H,count:u32)->u32;
    }
    #[link(name="user32")]extern "system"{
        fn DestroyIcon(icon:H)->i32;
        fn DrawIconEx(dc:H,x:i32,y:i32,icon:H,cx:i32,cy:i32,step:u32,brush:H,flags:u32)->i32;
    }
    #[link(name="gdi32")]extern "system"{
        fn CreateCompatibleDC(dc:H)->H;
        fn DeleteDC(dc:H)->i32;
        fn CreateDIBSection(dc:H,info:*const BitmapHeader,usage:u32,bits:*mut H,section:H,offset:u32)->H;
        fn SelectObject(dc:H,obj:H)->H;
        fn DeleteObject(obj:H)->i32;
        fn GdiFlush()->i32;
    }
    struct Icon(H);
    impl Drop for Icon{fn drop(&mut self){unsafe{DestroyIcon(self.0);}}}
    struct Dc(H);
    impl Drop for Dc{fn drop(&mut self){unsafe{DeleteDC(self.0);}}}
    struct Bitmap(H);
    impl Drop for Bitmap{fn drop(&mut self){unsafe{DeleteObject(self.0);}}}
    fn image(icon:&Icon,background:u8)->Option<[u8;N]>{
        let dc=Dc(unsafe{CreateCompatibleDC(std::ptr::null_mut())});
        if dc.0.is_null(){return None}
        let info=BitmapHeader{size:40,width:W as i32,height:-(W as i32),planes:1,bits:32,compression:0,
            image_size:N as u32,x_ppm:0,y_ppm:0,colors_used:0,colors_important:0};
        let mut bits:H=std::ptr::null_mut();
        let bitmap=Bitmap(unsafe{CreateDIBSection(dc.0,&info,0,&mut bits,std::ptr::null_mut(),0)});
        if bitmap.0.is_null()||bits.is_null(){return None}
        let previous=unsafe{SelectObject(dc.0,bitmap.0)};
        if previous.is_null()||previous as isize==-1{return None}
        let pixels=unsafe{std::slice::from_raw_parts_mut(bits.cast::<u8>(),N)};
        for p in pixels.chunks_exact_mut(4){p[..3].fill(background);p[3]=0;}
        let drawn=unsafe{DrawIconEx(dc.0,0,0,icon.0,W as i32,W as i32,0,std::ptr::null_mut(),3)}!=0;
        // Restore the DC selection before deleting the bitmap.
        let flushed=unsafe{GdiFlush()}!=0;
        let restored=unsafe{SelectObject(dc.0,previous)};
        if restored.is_null()||restored as isize==-1{drop(dc);drop(bitmap);return None}
        if !drawn||!flushed{return None}
        let mut out=[0u8;N];out.copy_from_slice(pixels);Some(out)
    }
    pub(super) fn ico_from_images(black:&[u8;N],white:&[u8;N])->Vec<u8>{
        let mut result=Vec::with_capacity(22+40+N+W*4);
        let b16=|v:u16|v.to_le_bytes();let b32=|v:u32|v.to_le_bytes();
        result.extend_from_slice(&b16(0));result.extend_from_slice(&b16(1));result.extend_from_slice(&b16(1));
        result.extend_from_slice(&[W as u8,W as u8,0,0]);result.extend_from_slice(&b16(1));result.extend_from_slice(&b16(32));
        result.extend_from_slice(&b32((40+N+W*4) as u32));result.extend_from_slice(&b32(22));
        result.extend_from_slice(&b32(40));result.extend_from_slice(&b32(W as u32));result.extend_from_slice(&b32((W*2) as u32));
        result.extend_from_slice(&b16(1));result.extend_from_slice(&b16(32));result.extend_from_slice(&b32(0));
        result.extend_from_slice(&b32((N+W*4) as u32));result.extend_from_slice(&[0;16]);
        let mut and_mask=[0u8;W*4];
        // ICO bitmap rows are bottom-up. Two rendered backgrounds derive
        // transparency for both classic AND/XOR and modern alpha icons.
        for y in (0..W).rev(){for x in 0..W{
            let i=(y*W+x)*4;
            let gap=(0..3).map(|k|u32::from(white[i+k].saturating_sub(black[i+k]))).sum::<u32>();
            let a=(255u32).saturating_sub((gap+1)/3);
            let mut p=[0u8;4];p[3]=a as u8;
            if a==0{let row=W-1-y;and_mask[row*4+x/8]|=0x80>>(x%8);}
            else{for k in 0..3{p[k]=((u32::from(black[i+k])*255+a/2)/a).min(255) as u8;}}
            result.extend_from_slice(&p);
        }}
        result.extend_from_slice(&and_mask);result
    }
    pub(super) fn extract(path:&Path)->Option<String>{
        let spec=validate_candidate(path).ok()?;
        let hold=OpenOptions::new().read(true).share_mode(1).custom_flags(OPEN_REPARSE_POINT).open(&spec.path).ok()?;
        if handle_identity(&hold).ok()?!=spec.identity||handle_path(&hold).ok()?!=spec.path{return None}
        let mut h:H=std::ptr::null_mut();
        let count=unsafe{ExtractIconExW(wide(Path::new(&spec.path)).as_ptr(),0,&mut h,std::ptr::null_mut(),1)};
        if count!=1||h.is_null(){if !h.is_null(){drop(Icon(h));}return None}
        let icon=Icon(h);
        let black=image(&icon,0)?;let white=image(&icon,255)?;
        if handle_identity(&hold).ok()?!=spec.identity||handle_path(&hold).ok()?!=spec.path{return None}
        let bytes=ico_from_images(&black,&white);
        Some(format!("data:image/x-icon;base64,{}",STANDARD.encode(bytes)))
    }
}
/// Bounded 32px ICO encoded as a data URI; no executable path or network URL
/// in the result. Fetch/cache on registration or explicit UI demand, not poll.
pub fn icon_data_uri(path:&Path)->Option<String>{native_icon::extract(path)}

#[cfg(test)]
mod tests{
    use super::*;
    struct Fixture(PathBuf);
    impl Fixture{
        fn new()->Self{
            let n=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let root=std::env::temp_dir().join(format!("pm-custom-registry-{}-{n}",std::process::id()));
            fs::create_dir(&root).unwrap();Self(root)
        }
        fn exe(&self,name:&str)->String{
            let p=self.0.join(name);
            let mut b=[0u8;128];b[..2].copy_from_slice(b"MZ");b[60..64].copy_from_slice(&64u32.to_le_bytes());
            b[64..68].copy_from_slice(b"PE\0\0");b[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
            b[86..88].copy_from_slice(&0x0002u16.to_le_bytes());fs::write(&p,b).unwrap();
            p.to_str().unwrap().into()
        }
        fn draft(path:String,mode:ProtectionMode)->AppDraft{AppDraft{label:"Fixture App".into(),path,
            helper_paths:vec![],mode,strategy:ProxyStrategy::Environment,visible_on_main:false}}
    }
    impl Drop for Fixture{
        fn drop(&mut self){
            // Unique temp fixture; fixed test files only, no recursive cleanup.
            for f in ["first.exe","second.exe","helper.exe","alias.exe","broken.exe","custom-apps-v1.json"]{
                let _=fs::remove_file(self.0.join(f));
            }
            let _=fs::remove_dir(&self.0);
        }
    }
    #[test]fn stable_id_hidden_placement_and_policy_independence(){
        let f=Fixture::new();let mut r=AppRegistry::load(&f.0).unwrap();
        assert_eq!(r.placements().iter().map(|x|x.id.as_str()).collect::<Vec<_>>(),["chrome","chatgpt","antigravity"]);
        let empty=r.policy_digest();
        let id=r.register(Fixture::draft(f.exe("first.exe"),ProtectionMode::ProxyOnly)).unwrap();
        assert!(id.is_custom());assert_eq!(r.policy_digest(),empty);assert_eq!(r.custom(&id).unwrap().mode,ProtectionMode::ProxyOnly);
        assert!(!r.placements().iter().find(|p|p.id==id).unwrap().visible_on_main);
        let mut order=r.placements().to_vec();order.reverse();order[0].visible_on_main=true;order[0].selected_for_batch=true;
        r.set_layout(order).unwrap();r.rename(&id,"Renamed fixture".into()).unwrap();
        assert_eq!(r.policy_digest(),empty);r.save(&f.0).unwrap();
        let loaded=AppRegistry::load(&f.0).unwrap();assert_eq!(loaded,r);
        assert_eq!(&loaded.resolve_custom(&id).unwrap().id,&id);
        assert!(r.set_layout(vec![]).is_err());assert_eq!(r,loaded);
        r.set_mode(&id,ProtectionMode::Protected).unwrap();let protect=r.policy_digest();assert_ne!(protect,empty);
        let spec=r.protected_specs().unwrap();validate_spec(&spec[0]).unwrap();
        r.set_visibility(&id,false).unwrap();r.set_strategy(&id,ProxyStrategy::Chromium).unwrap();
        assert_eq!(r.policy_digest(),protect);
        r.set_mode(&id,ProtectionMode::ProxyOnly).unwrap();assert_eq!(r.policy_digest(),empty);
        r.save(&f.0).unwrap();assert_eq!(AppRegistry::load(&f.0).unwrap(),r);
        r.remove(&id).unwrap();assert!(r.resolve_custom(&id).is_err());assert_eq!(r.placements().len(),3);
        let id2=r.register(Fixture::draft(f.exe("second.exe"),ProtectionMode::ProxyOnly)).unwrap();
        assert_ne!(id,id2);assert!(r.resolve_custom(&id).is_err());r.save(&f.0).unwrap();
        assert_eq!(AppRegistry::load(&f.0).unwrap(),r);
    }
    #[test]fn protected_exact_helper_identity_changes_and_duplicate_denial(){
        let f=Fixture::new();let main=f.exe("first.exe");let helper=f.exe("helper.exe");
        let mut r=AppRegistry::default();let mut d=Fixture::draft(main.clone(),ProtectionMode::Protected);d.helper_paths=vec![helper.clone()];
        let id=r.register(d).unwrap();let old=r.policy_digest();let prior=r.saved_protected_specs()[0].clone();
        assert!(r.register(Fixture::draft(helper.clone(),ProtectionMode::ProxyOnly)).is_err());
        assert!(r.register(Fixture::draft(main.clone(),ProtectionMode::ProxyOnly)).is_err());
        let other=f.exe("second.exe");let alias=f.0.join("alias.exe");fs::hard_link(&other,&alias).unwrap();
        assert!(r.register(Fixture::draft(other,ProtectionMode::ProxyOnly)).is_err());
        assert!(r.register(Fixture::draft(alias.to_str().unwrap().into(),ProtectionMode::ProxyOnly)).is_err());
        fs::remove_file(&alias).unwrap();
        // Replacement has a different file identity while retaining valid PE.
        fs::remove_file(&helper).unwrap();f.exe("helper.exe");
        assert!(r.resolve_custom(&id).is_err());assert!(r.protected_specs().is_err());assert!(validate_spec(&prior).is_err());
        assert!(validate_saved_spec_shape(&prior).is_ok());assert_eq!(r.policy_digest(),old);
        r.refresh_identity(&id).unwrap();assert_ne!(r.policy_digest(),old);assert!(r.protected_specs().is_ok());
        fs::remove_file(&helper).unwrap();assert!(r.protected_specs().is_err());assert!(validate_saved_spec_shape(&r.saved_protected_specs()[0]).is_ok());
    }
    #[test]fn malformed_paths_pe_ids_and_corrupt_registry_refused(){
        let f=Fixture::new();
        for path in [r"relative.exe",r"\\server\share\app.exe",r"\\?\C:\app.exe",r"C:\app.exe:alternate",r"C:\folder\..\app.exe",r"C:\Windows\cmd.exe",r"C:\test\xray.exe"]{assert!(validate_candidate(Path::new(path)).is_err());}
        let bad=f.0.join("broken.exe");fs::write(&bad,b"not an executable").unwrap();assert!(validate_candidate(&bad).is_err());assert!(icon_data_uri(&bad).is_none());
        for id in ["custom-ABC","custom-00000000000000000000000000000000","../app","ChatGPT","custom-f"]{assert!(AppId::parse(id).is_err());}
        fs::write(f.0.join(FILE),br#"{"schema":999,"custom":[],"placements":[]}"#).unwrap();
        assert!(AppRegistry::load(&f.0).is_err());
    }
    #[cfg(debug_assertions)]
    #[test]fn debug_fixture_hidden_id_is_not_reused_after_delete(){
        let mut r=AppRegistry::default();
        let a=r.register_fixture("Fixture".into(),ProtectionMode::ProxyOnly,ProxyStrategy::Environment,false).unwrap();
        r.set_mode_fixture(&a,ProtectionMode::Protected).unwrap();assert_eq!(r.custom(&a).unwrap().mode,ProtectionMode::Protected);
        r.remove(&a).unwrap();
        let b=r.register_fixture("Fixture".into(),ProtectionMode::ProxyOnly,ProxyStrategy::Environment,false).unwrap();
        assert_ne!(a,b);assert!(r.custom(&a).is_none());
    }    #[test]fn bounded_icon_resource_encoding(){
        let black=[0u8;32*32*4];let white=[255u8;32*32*4];
        let ico=native_icon::ico_from_images(&black,&white);
        assert_eq!(&ico[..6],&[0,0,1,0,1,0]);assert_eq!(ico[6],32);assert_eq!(ico[7],32);
        assert_eq!(ico.len(),22+40+32*32*4+32*4);
        assert!(ico[ico.len()-128..].iter().all(|b|*b==255));
    }
}
