use crate::{SafeResult,preferences::StartupMode};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS,ERROR_FILE_NOT_FOUND};
use windows_sys::Win32::System::Registry::*;
const RUN:&str="Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const NAME:&str="ProxyManager-v1-8c3eca73";
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
struct Key(usize);
impl Drop for Key{fn drop(&mut self){unsafe{RegCloseKey(self.0 as HKEY);}}}
pub fn command_for_mode(path:&str,mode:StartupMode)->SafeResult<String>{
    if path.is_empty()||path.contains('"')||path.chars().any(|c|c.is_control())||!std::path::Path::new(path).is_absolute(){return Err("Недопустимый путь программы.".into());}
    let arg=match mode{StartupMode::Tray=>"--tray",StartupMode::Window=>"--startup-window"};
    let cmd=format!("\"{path}\" {arg}");
    if cmd.encode_utf16().count()>259{return Err("Путь программы слишком длинный для автозапуска Windows.".into());}
    Ok(cmd)
}
pub fn classify_owned(value:Option<&str>,path:&str)->SafeResult<Option<StartupMode>>{
    match value{
        None=>Ok(None),
        Some(s) if s.eq_ignore_ascii_case(&command_for_mode(path,StartupMode::Tray)?)=>Ok(Some(StartupMode::Tray)),
        Some(s) if s.eq_ignore_ascii_case(&command_for_mode(path,StartupMode::Window)?)=>Ok(Some(StartupMode::Window)),
        Some(_)=>Err("Найдена другая запись автозапуска с именем Proxy Manager. Она не изменена.".into())
    }
}
fn exe_path()->SafeResult<String>{std::env::current_exe().map_err(|_|"Путь программы не определён.")?.into_os_string().into_string().map_err(|_|"Недопустимый путь программы.".into())}
fn key(write:bool,create:bool)->SafeResult<Option<Key>>{
    let name=wide(RUN);let mut h=std::ptr::null_mut();
    let access=KEY_QUERY_VALUE|if write{KEY_SET_VALUE}else{0};
    let status=if create{unsafe{RegCreateKeyExW(HKEY_CURRENT_USER,name.as_ptr(),0,std::ptr::null(),REG_OPTION_NON_VOLATILE,access,std::ptr::null(),&mut h,std::ptr::null_mut())}}
        else{unsafe{RegOpenKeyExW(HKEY_CURRENT_USER,name.as_ptr(),0,access,&mut h)}};
    if status==ERROR_FILE_NOT_FOUND{return Ok(None);}
    if status!=ERROR_SUCCESS||h.is_null(){return Err("Не удалось открыть автозапуск текущего пользователя.".into());}
    Ok(Some(Key(h as usize)))
}
fn read(k:&Key)->SafeResult<Option<String>>{
    let name=wide(NAME);let mut ty=0;let mut size=0;
    let r=unsafe{RegQueryValueExW(k.0 as HKEY,name.as_ptr(),std::ptr::null_mut(),&mut ty,std::ptr::null_mut(),&mut size)};
    if r==ERROR_FILE_NOT_FOUND{return Ok(None);}
    if r!=ERROR_SUCCESS||ty!=REG_SZ||size<2||size>4096||size%2!=0{return Err("Обнаружена неподтверждённая запись автозапуска.".into());}
    let mut buffer=vec![0u16;size as usize/2];
    let r=unsafe{RegQueryValueExW(k.0 as HKEY,name.as_ptr(),std::ptr::null_mut(),&mut ty,buffer.as_mut_ptr().cast(),&mut size)};
    if r!=ERROR_SUCCESS||ty!=REG_SZ||size<2||size%2!=0{return Err("Не удалось проверить автозапуск.".into());}
    buffer.truncate(size as usize/2);
    if buffer.last()!=Some(&0){return Err("Неподтверждённая запись автозапуска.".into());}
    buffer.pop();if buffer.contains(&0){return Err("Неподтверждённая запись автозапуска.".into());}
    Ok(Some(String::from_utf16(&buffer).map_err(|_|"Неподтверждённая запись автозапуска.")?))
}
pub fn current_mode()->SafeResult<Option<StartupMode>>{let Some(k)=key(false,false)?else{return Ok(None);};classify_owned(read(&k)?.as_deref(),&exe_path()?)}
pub fn enabled()->SafeResult<bool>{Ok(current_mode()?.is_some())}
pub fn set_with_mode(enable:bool,mode:StartupMode)->SafeResult<bool>{
    let path=exe_path()?;
    let Some(k)=key(true,enable)?else{return Ok(false);};
    let active=classify_owned(read(&k)?.as_deref(),&path)?;
    let wanted=if enable{Some(mode)}else{None};
    if active==wanted{return Ok(enable);}
    let n=wide(NAME);
    let status=if enable{let command=command_for_mode(&path,mode)?;let value=wide(&command);unsafe{RegSetValueExW(k.0 as HKEY,n.as_ptr(),0,REG_SZ,value.as_ptr().cast(),(value.len()*2) as u32)}}
        else{unsafe{RegDeleteValueW(k.0 as HKEY,n.as_ptr())}};
    if status!=ERROR_SUCCESS{return Err("Не удалось сохранить автозапуск.".into());}
    drop(k);
    if current_mode()?!=wanted{return Err("Автозапуск не подтверждён.".into());}Ok(enable)
}
pub fn set(enable:bool)->SafeResult<bool>{set_with_mode(enable,StartupMode::Tray)}
#[cfg(test)]mod tests{use super::*;#[test]fn ownership_only(){let path="C:\\Users\\Synthetic\\Proxy Manager.exe";assert_eq!(classify_owned(None,path).unwrap(),None);for mode in [StartupMode::Tray,StartupMode::Window]{let cmd=command_for_mode(path,mode).unwrap();assert_eq!(classify_owned(Some(&cmd),path).unwrap(),Some(mode));}assert!(classify_owned(Some("other --tray"),path).is_err());assert!(classify_owned(Some("\"C:\\Users\\Synthetic\\Proxy Manager.exe\" --tray --launch chatgpt"),path).is_err());}}
