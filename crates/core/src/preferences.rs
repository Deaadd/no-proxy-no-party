use crate::{SafeResult,model::profile_root};
use serde::{Deserialize,Serialize,de::DeserializeOwned};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::os::windows::fs::MetadataExt;
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum CloseBehavior{#[default]Unset,Tray,Exit}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum StartupMode{#[default]Tray,Window}
impl CloseBehavior{pub fn parse(s:&str)->SafeResult<Self>{match s{"unset"=>Ok(Self::Unset),"tray"=>Ok(Self::Tray),"exit"=>Ok(Self::Exit),_=>Err("Недопустимый режим закрытия.".into())}}}
impl StartupMode{pub fn parse(s:&str)->SafeResult<Self>{match s{"tray"=>Ok(Self::Tray),"window"=>Ok(Self::Window),_=>Err("Недопустимый режим автозапуска.".into())}}}
#[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
struct Preference<T>{version:u32,value:T}
pub(crate) fn read_json<T:DeserializeOwned>(root:&Path,file:&str,max:u64)->SafeResult<Option<T>>{
    let dir=profile_root(root,"default",false)?;let path=dir.join(file);
    match fs::symlink_metadata(&path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(_)=>return Err("Настройки интерфейса недоступны.".into()),Ok(m)=>if !m.is_file()||m.file_attributes()&0x400!=0||m.len()>max{return Err("Настройки интерфейса повреждены или являются ссылкой.".into());}}
    let bytes=fs::read(path).map_err(|_|"Не удалось прочитать настройки интерфейса.")?;
    serde_json::from_slice(&bytes).map(Some).map_err(|_|"Настройки интерфейса повреждены.".into())
}
pub(crate) fn write_json<T:Serialize>(root:&Path,file:&str,value:&T)->SafeResult<()>{
    let dir=profile_root(root,"default",true)?;let path=dir.join(file);
    if let Ok(m)=fs::symlink_metadata(&path){if !m.is_file()||m.file_attributes()&0x400!=0{return Err("Настройки интерфейса являются ссылкой.".into());}}
    let data=serde_json::to_vec(value).map_err(|_|"Не удалось сформировать настройки интерфейса.")?;
    let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let tmp=dir.join(format!("prefs-{}-{stamp}.json",std::process::id()));
    let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&tmp).map_err(|_|"Не удалось записать настройки интерфейса.")?;
    let written=f.write_all(&data).and_then(|_|f.sync_all());drop(f);
    if written.is_err()||fs::rename(&tmp,&path).is_err(){let _=fs::remove_file(&tmp);return Err("Не удалось сохранить настройки интерфейса.".into());}Ok(())
}
pub fn load_close_preference(root:&Path)->SafeResult<CloseBehavior>{match read_json::<Preference<CloseBehavior>>(root,"close-preference.json",4096)?{Some(p) if p.version==1=>Ok(p.value),None=>Ok(CloseBehavior::Unset),_=>Err("Неподдерживаемая настройка режима закрытия.".into())}}
pub fn save_close_preference(root:&Path,v:CloseBehavior)->SafeResult<()>{write_json(root,"close-preference.json",&Preference{version:1,value:v})}
pub fn load_startup_mode(root:&Path)->SafeResult<StartupMode>{match read_json::<Preference<StartupMode>>(root,"startup-preference.json",4096)?{Some(p) if p.version==1=>Ok(p.value),None=>Ok(StartupMode::Tray),_=>Err("Неподдерживаемый режим автозапуска.".into())}}
pub fn save_startup_mode(root:&Path,v:StartupMode)->SafeResult<()>{write_json(root,"startup-preference.json",&Preference{version:1,value:v})}
/// Independent from the user's Windows Run entry: explicit opt-in for a future cold start only.
pub fn load_auto_connect(root:&Path)->SafeResult<bool>{
    match read_json::<Preference<bool>>(root,"auto-connect.json",256)?{
        None=>Ok(false),Some(p) if p.version==1=>Ok(p.value),_=>Err("Настройка автоподключения повреждена.".into())
    }
}
pub fn save_auto_connect(root:&Path,enabled:bool)->SafeResult<()>{write_json(root,"auto-connect.json",&Preference{version:1,value:enabled})}

// Native fallback only when the user requested X and the web UI did not acknowledge.
// It never persists a choice and never touches applications or network settings.
pub fn native_close_choice(parent:isize,language:crate::locale::Language)->Option<CloseBehavior>{
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW,MB_YESNOCANCEL,MB_ICONQUESTION,MB_DEFBUTTON3,IDYES,IDNO};
    let text:Vec<u16>=language.pick("Что сделать с менеджером?\n\nДа — свернуть в трей\nНет — выйти полностью\nОтмена — оставить окно открытым","What would you like to do?\n\nYes: minimize to the system tray\nNo: exit and disconnect\nCancel: keep the window open").encode_utf16().chain(Some(0)).collect();
    let title:Vec<u16>="No Proxy, No Party".encode_utf16().chain(Some(0)).collect();
    let result=unsafe{MessageBoxW(parent as _,text.as_ptr(),title.as_ptr(),MB_YESNOCANCEL|MB_ICONQUESTION|MB_DEFBUTTON3)};
    match result{IDYES=>Some(CloseBehavior::Tray),IDNO=>Some(CloseBehavior::Exit),_=>None}
}

pub fn load_language(root:&Path)->SafeResult<crate::locale::Language>{
    match read_json::<Preference<crate::locale::Language>>(root,"language.json",256)?{
        None=>Ok(Default::default()),Some(v) if v.version==1=>Ok(v.value),_=>Err("Языковая настройка интерфейса повреждена.".into())
    }
}
pub fn save_language(root:&Path,value:crate::locale::Language)->SafeResult<()>{write_json(root,"language.json",&Preference{version:1,value})}

#[test]
fn auto_connect_preference_is_independent_opt_in_and_rejects_bad_schema(){
    let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir=std::env::temp_dir().join(format!("npnp-autoconnect-test-{}-{stamp}",std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    assert!(!load_auto_connect(&dir).unwrap());
    save_auto_connect(&dir,true).unwrap();assert!(load_auto_connect(&dir).unwrap());
    save_auto_connect(&dir,false).unwrap();assert!(!load_auto_connect(&dir).unwrap());
    let file=dir.join("auto-connect.json");
    std::fs::write(&file,br#"{"version":2,"value":true}"#).unwrap();assert!(load_auto_connect(&dir).is_err());
    std::fs::write(&file,br#"{"version":1,"value":"yes"}"#).unwrap();assert!(load_auto_connect(&dir).is_err());
    std::fs::remove_file(file).unwrap();std::fs::remove_dir(dir).unwrap();
}
pub fn load_window_size(root:&Path)->SafeResult<String>{
    let size=read_json::<String>(root,"window-size.json",64)?.unwrap_or_else(||"normal".into());
    if !matches!(size.as_str(),"compact"|"normal"|"wide"){return Err("Размер окна не распознан.".into());}
    Ok(size)
}
pub fn save_window_size(root:&Path,size:&str)->SafeResult<()>{
    if !matches!(size,"compact"|"normal"|"wide"){return Err("Выберите доступный размер окна.".into());}
    write_json(root,"window-size.json",&size)
}
