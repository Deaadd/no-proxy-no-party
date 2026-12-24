use crate::{SafeResult,model::{ProxyProfile,validate_name}};
use serde::{Deserialize,Serialize};
use std::io::{Read,Write};
use std::{fs,path::{Path,PathBuf}};
use std::os::windows::fs::MetadataExt;
use windows_sys::Win32::UI::Controls::Dialogs::*;
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferProfile{pub name:String,pub scheme:String,pub host:String,pub port:u16}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferFile{version:u32,profiles:Vec<TransferProfile>}
impl TransferProfile{
    pub fn from_profile(name:String,p:&ProxyProfile)->SafeResult<Self>{let name=validate_name(&name)?;p.validate()?;Ok(Self{name,scheme:p.scheme.clone(),host:p.host.clone(),port:p.port})}
    pub fn blank_auth(&self)->SafeResult<ProxyProfile>{validate_name(&self.name)?;let p=ProxyProfile{scheme:self.scheme.clone(),host:self.host.clone(),port:self.port,..Default::default()};p.validate()?;Ok(p)}
}
pub fn encode_profiles(profiles:Vec<TransferProfile>)->SafeResult<Vec<u8>>{
    if profiles.is_empty()||profiles.len()>40{return Err("Нет сохранённых профилей для экспорта.".into());}
    for p in &profiles{p.blank_auth()?;}
    serde_json::to_vec_pretty(&TransferFile{version:1,profiles}).map_err(|_|"Не удалось сформировать экспорт.".into())
}
pub fn decode_profiles(bytes:&[u8])->SafeResult<Vec<TransferProfile>>{
    if bytes.len()>65536{return Err("Файл профилей больше 64 КиБ.".into());}
    let f:TransferFile=serde_json::from_slice(bytes).map_err(|_|"Неверный формат экспорта. Логины и пароли не допускаются.")?;
    if f.version!=1||f.profiles.is_empty()||f.profiles.len()>40{return Err("Неподдерживаемая версия или число профилей.".into());}
    for p in &f.profiles{p.blank_auth()?;}
    Ok(f.profiles)
}
pub fn read_file(path:&Path)->SafeResult<Vec<TransferProfile>>{
    let m=fs::symlink_metadata(path).map_err(|_|"Файл профилей недоступен.")?;
    if !m.is_file()||m.file_attributes()&0x400!=0||m.len()>65536{return Err("Допускается обычный JSON-файл до 64 КиБ.".into());}
    let mut bytes=Vec::new();fs::File::open(path).map_err(|_|"Не удалось открыть файл профилей.")?.take(65537).read_to_end(&mut bytes).map_err(|_|"Не удалось прочитать файл.")?;
    decode_profiles(&bytes)
}
pub fn write_file(path:&Path,entries:Vec<TransferProfile>)->SafeResult<()>{
    let bytes=encode_profiles(entries)?;
    let mut f=fs::OpenOptions::new().create_new(true).write(true).open(path).map_err(|_|"Выберите новый JSON-файл: существующий не перезаписывается.")?;
    if f.write_all(&bytes).and_then(|_|f.sync_all()).is_err(){drop(f);let _=fs::remove_file(path);return Err("Не удалось сохранить экспорт.".into());}Ok(())
}
pub fn choose_json(save:bool,language:crate::locale::Language)->SafeResult<Option<PathBuf>>{
    let mut file=vec![0u16;32768];
    let filter:Vec<u16>="JSON (*.json)\0*.json\0\0".encode_utf16().collect();
    let ext:Vec<u16>="json\0".encode_utf16().collect();
    let title:Vec<u16>=(if save{language.pick("Экспорт без логинов и паролей\0","Export profiles without credentials\0")}else{language.pick("Импорт профилей JSON\0","Import JSON profiles\0")}).encode_utf16().collect();
    let mut dialog:OPENFILENAMEW=unsafe{std::mem::zeroed()};
    dialog.lStructSize=std::mem::size_of_val(&dialog) as u32;
    dialog.lpstrFilter=filter.as_ptr();
    dialog.lpstrFile=file.as_mut_ptr();
    dialog.nMaxFile=file.len() as u32;
    dialog.lpstrDefExt=ext.as_ptr();dialog.lpstrTitle=title.as_ptr();
    dialog.Flags=OFN_EXPLORER|OFN_NOCHANGEDIR|OFN_PATHMUSTEXIST|if save{OFN_OVERWRITEPROMPT}else{OFN_FILEMUSTEXIST};
    let success=unsafe{if save{GetSaveFileNameW(&mut dialog)}else{GetOpenFileNameW(&mut dialog)}};
    if success==0{if unsafe{CommDlgExtendedError()}==0{return Ok(None);}return Err("Не удалось открыть диалог выбора файла.".into());}
    let n=file.iter().position(|v|*v==0).ok_or("Недопустимый путь файла.")?;
    use std::os::windows::ffi::OsStringExt;
    let path=PathBuf::from(std::ffi::OsString::from_wide(&file[..n]));
    if path.extension().and_then(|e|e.to_str()).map(|e|e.eq_ignore_ascii_case("json"))!=Some(true){return Err("Выберите JSON-файл.".into());}
    Ok(Some(path))
}
