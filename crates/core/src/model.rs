use crate::SafeResult;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Security::Cryptography::{CryptProtectData,CryptUnprotectData,CRYPT_INTEGER_BLOB,CRYPTPROTECT_UI_FORBIDDEN};
use windows_sys::Win32::Foundation::LocalFree;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all="camelCase", deny_unknown_fields)]
pub struct ProxyProfile {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
    #[serde(default)] pub has_password: bool,
    #[serde(default)] pub chrome_executable: String,
}
impl Default for ProxyProfile {
    fn default() -> Self {
        Self { scheme:"socks5".into(), host:String::new(), port:1080, username:String::new(), password:String::new(), has_password:false, chrome_executable:String::new() }
    }
}
impl ProxyProfile {
    pub fn validate(&self) -> SafeResult<()> {
        if self.scheme != "http" && self.scheme != "socks5" { return Err("Поддерживаются HTTP и SOCKS5.".into()); }
        if self.port == 0 { return Err("Порт должен быть от 1 до 65535.".into()); }
        let host = &self.host;
        if host.is_empty() || host.len() > 253 || host.trim() != host { return Err("Укажите адрес прокси без схемы и порта.".into()); }
        if host.parse::<IpAddr>().is_err() && !host.split('.').all(|label| !label.is_empty() && label.len()<=63 && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'-')) { return Err("Некорректный адрес прокси.".into()); }
        if self.username.len()>255 || self.password.len()>255 || self.username.chars().chain(self.password.chars()).any(|c|c.is_control()) || self.scheme=="http" && self.username.contains(':') || self.username.is_empty() && !self.password.is_empty() {
            return Err("Некорректные данные авторизации прокси.".into());
        }
        Ok(())
    }
    pub fn public_copy(&self)->Self {
        Self{scheme:self.scheme.clone(),host:self.host.clone(),port:self.port,username:self.username.clone(),password:String::new(),has_password:!self.password.is_empty(),chrome_executable:String::new()}
    }
    pub fn merge_password(mut self, previous:&Self)->SafeResult<Self> {
        self.scheme=self.scheme.to_ascii_lowercase();
        self.host=self.host.trim().to_owned();
        if self.password.is_empty() && self.has_password {
            if self.host!=previous.host || self.port!=previous.port || self.scheme!=previous.scheme || self.username!=previous.username {
                return Err("Адрес или логин изменён. Введите пароль заново.".into());
            }
            self.password=previous.password.clone();
        }
        self.has_password=!self.password.is_empty();
        self.chrome_executable.clear(); // only discovered installed Chrome; never an arbitrary executable
        self.validate()?;
        Ok(self)
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Target { Chatgpt, Antigravity, Chrome }
impl Target {
    pub fn parse(s:&str)->SafeResult<Self> { match s { "chatgpt"=>Ok(Self::Chatgpt),"antigravity"=>Ok(Self::Antigravity),"chrome"=>Ok(Self::Chrome),_=>Err("Неизвестное приложение.".into())} }
    pub fn key(self)->&'static str { match self {Self::Chatgpt=>"chatgpt",Self::Antigravity=>"antigravity",Self::Chrome=>"chrome"} }
    pub fn health_host(self)->&'static str { match self {Self::Chatgpt=>"chatgpt.com",Self::Antigravity=>"antigravity.google",Self::Chrome=>"www.google.com"} }
}
#[derive(Clone,Default,Serialize)]
#[serde(rename_all="camelCase")]
pub struct AppDetail{pub installed:bool,pub version:Option<String>,pub protected:bool,pub changed:bool}
#[derive(Clone,Default,Serialize)]
#[serde(rename_all="camelCase")]
pub struct AppProtection{pub chatgpt:AppDetail,pub antigravity:AppDetail,pub chrome:AppDetail}
#[derive(Clone,Default,Serialize)]
#[serde(rename_all="camelCase")]
pub struct LegacyMigration{pub present:bool,pub eligible:bool,pub checked:bool,pub reason:String,pub blockers:Vec<String>}
#[derive(Clone, Serialize)]
#[serde(rename_all="camelCase")]
pub struct ManagerState {
    pub language:crate::locale::Language,
    pub message:String, pub gateway:String, pub firewall:String,
    pub connected:bool, pub recovering:bool, pub busy:bool, pub can_launch:bool,
    pub protection_configured:bool, pub fixture:bool,
    pub protection_progress:Option<crate::platform::FirewallProgress>,
    pub protection_background:bool,
    pub protection_session_ready:bool,
    pub protection_checked_at:Option<u64>,
    pub protection_check_interval:crate::protection_cache::CheckInterval,
    pub protection_next_check_at:Option<u64>,
    pub protection_signal_checked_at:Option<u64>,
    pub protection_signal_available:bool,
    pub protection_cache_saved:bool,
    pub protection_diagnostic:Option<crate::platform::FirewallDiagnostic>,
    pub protection_verdict_stale:bool,
    pub connection_info:Option<crate::geo::ConnectionInfo>,pub connection_info_error:Option<String>,pub diagnostics:Diagnostics,pub chat_ready:bool,pub anti_ready:bool,pub app_availability:AppAvailability,pub autostart:bool,pub auto_connect:bool,pub comparison:Vec<ComparisonResult>,pub comparison_error:Option<String>,
    pub chrome_availability:String, pub can_launch_chrome:bool, pub has_error:bool,
    pub rules_may_remain:bool,pub blocker:Option<crate::platform::Blocker>,pub protection_issue:Option<&'static str>,
    pub error_code:Option<String>,pub help_topic:Option<String>,
    pub close_behavior:crate::preferences::CloseBehavior,pub close_prompt_pending:bool,
    pub autostart_mode:crate::preferences::StartupMode,pub history:Vec<crate::history::HistoryEntry>,
    pub app_protection:AppProtection,pub legacy_migration:LegacyMigration,
}
impl Default for ManagerState {
    fn default()->Self { Self {
        language:Default::default(),message:"Подключение выключено".into(),gateway:"Выключен".into(),
        firewall:"Защита не проверена".into(), connected:false,recovering:false,busy:false,can_launch:false,
        protection_configured:false,fixture:false,protection_progress:None,protection_background:false,protection_session_ready:false,protection_checked_at:None,protection_check_interval:Default::default(),protection_next_check_at:None,protection_signal_checked_at:None,protection_signal_available:false,protection_cache_saved:false,protection_diagnostic:None,protection_verdict_stale:false,connection_info:None,connection_info_error:None,diagnostics:Diagnostics::default(),chat_ready:false,anti_ready:false,app_availability:AppAvailability::default(),autostart:false,auto_connect:false,comparison:vec![],comparison_error:None,
        chrome_availability:"Отдельный профиль Chrome; системная блокировка не применяется.".into(),
        can_launch_chrome:false,has_error:false,rules_may_remain:false,blocker:None,protection_issue:None,error_code:None,help_topic:None,
        close_behavior:Default::default(),close_prompt_pending:false,autostart_mode:Default::default(),history:vec![],
        app_protection:Default::default(),legacy_migration:Default::default(),
    }}
}

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppMenuUpdate{pub id:String,pub visible:bool}
#[derive(Clone,Serialize)]
#[serde(rename_all="camelCase")]
pub struct AppMenuItem{pub running_state:crate::app_presence::RunningState,pub id:String,pub name:String,pub visible:bool,pub position:usize,pub selected_for_batch:bool}
#[derive(Clone,Serialize)]
#[serde(rename_all="camelCase")]
pub struct CustomAppRow{pub id:String,pub name:String,pub exe_name:String,pub mode:&'static str,pub strategy:&'static str,pub visible:bool,pub installed:bool,pub protection_state:&'static str,pub can_launch:bool,pub icon_data:Option<String>}
#[derive(Clone,Serialize)]
#[serde(rename_all="camelCase")]
pub struct Snapshot { pub status:ManagerState, pub profile:ProxyProfile,pub profiles:Vec<ProfileSummary>,pub selected_profile_id:String,pub app_menu:Vec<AppMenuItem>,pub custom_apps:Vec<CustomAppRow>,pub app_registry_valid:bool }

pub fn data_root()->SafeResult<PathBuf>{
    let base=std::env::var_os("LOCALAPPDATA").ok_or("Недоступен локальный профиль Windows.")?;
    Ok(PathBuf::from(base).join("ProxyManager-v1"))
}
fn safe_dir(path:&Path)->SafeResult<()> {
    fs::create_dir_all(path).map_err(|_|"Не удалось создать каталог настроек.".to_string())?;
    let m=fs::symlink_metadata(path).map_err(|_|"Каталог настроек недоступен.".to_string())?;
    if !m.is_dir() || m.file_attributes()&0x400!=0 { return Err("Каталог настроек является ссылкой; отказ.".into()); }
    Ok(())
}
fn dpapi(input:&[u8], protect:bool)->SafeResult<Vec<u8>> {
    let source=CRYPT_INTEGER_BLOB { cbData:input.len().try_into().map_err(|_|"Слишком большие настройки.")?, pbData:input.as_ptr() as *mut u8 };
    let mut output=CRYPT_INTEGER_BLOB{cbData:0,pbData:std::ptr::null_mut()};
    let result=unsafe {
        if protect { CryptProtectData(&source,std::ptr::null(),std::ptr::null(),std::ptr::null_mut(),std::ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut output) }
        else { CryptUnprotectData(&source,std::ptr::null_mut(),std::ptr::null(),std::ptr::null_mut(),std::ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut output) }
    };
    if result==0 || output.pbData.is_null(){return Err("Windows DPAPI не смог обработать настройки текущего пользователя.".into());}
    let bytes=unsafe{std::slice::from_raw_parts(output.pbData,output.cbData as usize).to_vec()};
    unsafe { if !protect { std::ptr::write_bytes(output.pbData,0,output.cbData as usize); } LocalFree(output.pbData.cast()); }
    Ok(bytes)
}
pub fn load_profile(root:&Path)->SafeResult<ProxyProfile> {
    let path=root.join("profile.dpapi");
    if let Ok(m)=fs::symlink_metadata(root){if !m.is_dir()||m.file_attributes()&0x400!=0{return Err("Каталог настроек является ссылкой.".into());}}
    if !path.exists() {return Ok(ProxyProfile::default());}
    let m=fs::symlink_metadata(&path).map_err(|_|"Настройки недоступны.")?;
    if !m.is_file() || m.file_attributes()&0x400!=0 || m.len()>16384 { return Err("Файл настроек недопустим.".into()); }
    let cipher=fs::read(path).map_err(|_|"Не удалось прочитать настройки.")?;
    let mut clear=dpapi(&cipher,false)?;
    let result=serde_json::from_slice::<ProxyProfile>(&clear).map_err(|_|"Настройки повреждены.".to_string());
    clear.fill(0);
    let p=result?;
    p.validate()?;
    Ok(p)
}
pub fn save_profile(root:&Path,p:&ProxyProfile)->SafeResult<()>{
    p.validate()?;
    safe_dir(root)?;
    let file=root.join("profile.dpapi");
    if let Ok(m)=fs::symlink_metadata(&file){ if !m.is_file()||m.file_attributes()&0x400!=0 {return Err("Файл настроек является ссылкой.".into());}}
    let mut clear=serde_json::to_vec(p).map_err(|_|"Не удалось подготовить настройки.")?;
    let result=dpapi(&clear,true);
    clear.fill(0);
    let cipher=result?;
    let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_|"Ошибка системного времени.")?.as_nanos();let tmp=root.join(format!("profile-{}-{stamp}-new.dpapi",std::process::id()));
    use std::io::Write;
    let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|_|"Не удалось создать временный файл настроек.")?;
    let result=f.write_all(&cipher).and_then(|_|f.sync_all()); drop(f);
    if result.is_err() {let _=fs::remove_file(&tmp);return Err("Не удалось сохранить настройки.".into());}
    if fs::rename(&tmp,&file).is_err(){let _=fs::remove_file(&tmp);return Err("Не удалось заменить настройки.".into());}
    Ok(())
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct ProfileEntry{pub id:String,pub name:String}
#[derive(Clone,Serialize,Deserialize)]
#[serde(rename_all="camelCase",deny_unknown_fields)]
pub struct Catalog{pub selected_id:String,pub entries:Vec<ProfileEntry>}
#[derive(Clone,Serialize)]
pub struct ProfileSummary{pub id:String,pub name:String,pub selected:bool}
impl Default for Catalog{
    fn default()->Self{Self{selected_id:"default".into(),entries:vec![ProfileEntry{id:"default".into(),name:"Основной".into()}]}}
}
fn valid_id(id:&str)->bool{id=="default" || id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
pub fn validate_name(name:&str)->SafeResult<String>{
    let s=name.trim();
    if s.is_empty()||s.chars().count()>48||s.chars().any(|c|c.is_control()){return Err("Название профиля: от 1 до 48 символов.".into());}Ok(s.into())
}
impl Catalog{
    pub fn validate(&self)->SafeResult<()>{
        if self.entries.is_empty()||self.entries.len()>40||!self.entries.iter().any(|e|e.id==self.selected_id){return Err("Список профилей повреждён.".into());}
        let mut ids=std::collections::HashSet::new();let mut names=std::collections::HashSet::new();
        for entry in &self.entries{if !valid_id(&entry.id)||!ids.insert(&entry.id)||!names.insert(entry.name.to_lowercase())||validate_name(&entry.name)?!=entry.name{return Err("Список профилей повреждён.".into());}}
        Ok(())
    }
    pub fn summaries(&self)->Vec<ProfileSummary>{self.entries.iter().map(|e|ProfileSummary{id:e.id.clone(),name:e.name.clone(),selected:e.id==self.selected_id}).collect()}
    pub fn new_id(&self)->String{
        let mut n=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()^((std::process::id() as u128)<<64);
        loop{let id=format!("{n:032x}");if !self.entries.iter().any(|p|p.id==id){return id;}n=n.wrapping_add(1);}
    }
}
pub fn profile_root(root:&Path,id:&str,create:bool)->SafeResult<PathBuf>{
    if !valid_id(id){return Err("Недопустимый идентификатор профиля.".into());}
    if create{safe_dir(root)?;}else if let Ok(m)=fs::symlink_metadata(root){if !m.is_dir()||m.file_attributes()&0x400!=0{return Err("Каталог профилей является ссылкой.".into());}}
    if id=="default"{return Ok(root.to_path_buf());}
    let parent=root.join("profiles");
    if create{safe_dir(&parent)?;}else if let Ok(m)=fs::symlink_metadata(&parent){if !m.is_dir()||m.file_attributes()&0x400!=0{return Err("Каталог профилей является ссылкой.".into());}}
    let dir=parent.join(id);
    if create{safe_dir(&dir)?;}else if let Ok(m)=fs::symlink_metadata(&dir){if !m.is_dir()||m.file_attributes()&0x400!=0{return Err("Каталог профиля является ссылкой.".into());}}
    Ok(dir)
}
pub fn load_catalog(root:&Path)->SafeResult<Catalog>{
    let _=profile_root(root,"default",false)?;
    let f=root.join("profiles.dpapi");if !f.exists(){return Ok(Catalog::default());}
    let m=fs::symlink_metadata(&f).map_err(|_|"Список профилей недоступен.")?;
    if !m.is_file()||m.file_attributes()&0x400!=0||m.len()>65536{return Err("Список профилей повреждён.".into());}
    let cipher=fs::read(f).map_err(|_|"Не удалось прочитать список профилей.")?;
    let mut clear=dpapi(&cipher,false)?;
    let result=serde_json::from_slice::<Catalog>(&clear).map_err(|_|"Список профилей повреждён.".to_string());clear.fill(0);
    let list=result?;list.validate()?;Ok(list)
}
pub fn save_catalog(root:&Path,cat:&Catalog)->SafeResult<()>{
    cat.validate()?;safe_dir(root)?;
    let path=root.join("profiles.dpapi");
    if let Ok(m)=fs::symlink_metadata(&path){if !m.is_file()||m.file_attributes()&0x400!=0{return Err("Список профилей является ссылкой.".into());}}
    let mut clear=serde_json::to_vec(cat).map_err(|_|"Ошибка сохранения списка профилей.")?;let result=dpapi(&clear,true);clear.fill(0);let cipher=result?;
    let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let tmp=root.join(format!("catalog-{}-{stamp}.dpapi",std::process::id()));
    use std::io::Write;
    let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|_|"Не удалось записать список профилей.")?;
    let written=f.write_all(&cipher).and_then(|_|f.sync_all());drop(f);
    if written.is_err()||fs::rename(&tmp,&path).is_err(){let _=fs::remove_file(&tmp);return Err("Не удалось сохранить список профилей.".into());}Ok(())
}
pub fn remove_profile(root:&Path,id:&str)->SafeResult<()>{
    let dir=profile_root(root,id,false)?;let path=dir.join("profile.dpapi");
    if !path.exists(){return Ok(());}
    let m=fs::symlink_metadata(&path).map_err(|_|"Профиль недоступен.")?;
    if !m.is_file()||m.file_attributes()&0x400!=0{return Err("Файл профиля является ссылкой.".into());}
    fs::remove_file(path).map_err(|_|"Не удалось удалить зашифрованный профиль.".into())
}
#[derive(Clone,Default,Serialize)]
#[serde(rename_all="camelCase")]
pub struct Diagnostics{pub latency_ms:Option<u64>,pub auth_status:Option<String>,pub message:Option<String>,pub speed_mbps:Option<f64>}
#[derive(Clone,Default,Serialize)]
pub struct AppAvailability{pub chatgpt:bool,pub antigravity:bool,pub chrome:bool}
#[derive(Clone,Serialize)]
#[serde(rename_all="camelCase")]
pub struct ComparisonResult{pub id:String,pub name:String,pub available:bool,pub latency_ms:Option<u64>,pub auth_status:Option<String>,pub message:String,pub speed_mbps:Option<f64>}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn passwords_never_public(){let mut p=ProxyProfile::default(); p.password="synthetic".into(); let q=p.public_copy();assert!(q.password.is_empty()&&q.has_password);}
    #[test] fn rejects_injection(){let mut p=ProxyProfile::default();p.host="test.com/path".into();assert!(p.validate().is_err());p.host="proxy.example".into();assert!(p.validate().is_ok());p.scheme="ftp".into();assert!(p.validate().is_err());}
    #[test] fn saved_secret_not_reused_for_another_host(){let mut p=ProxyProfile::default();p.host="proxy.example".into();p.username="user".into();p.password="test".into();let mut q=p.public_copy();q.host="other.example".into();assert!(q.merge_password(&p).is_err());}
    #[test] fn dpapi_roundtrip(){let original=b"synthetic-only";let cipher=dpapi(original,true).unwrap();assert_ne!(cipher,original);assert_eq!(dpapi(&cipher,false).unwrap(),original);}
}
