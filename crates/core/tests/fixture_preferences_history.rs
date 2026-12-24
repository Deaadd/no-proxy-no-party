#![cfg(windows)]
// 1.0.1 independent synthetic-only preferences and bounded history tests.
// No real HKCU, startup, desktop, profile, logs or credentials accessed.
use proxy_manager_core::{preferences::{CloseBehavior,StartupMode,load_close_preference,save_close_preference,load_startup_mode,save_startup_mode},
  startup::{command_for_mode,classify_owned},history::{HistoryEntry,HistoryKind,load_history,save_history,push_history}};
use std::{fs,path::PathBuf,time::{SystemTime,UNIX_EPOCH}};
use std::os::windows::fs::MetadataExt;
struct Temp(PathBuf);
impl Temp{
  fn new()->Self{
    let base=std::env::temp_dir().canonicalize().unwrap();
    static SEQ:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0); let n=format!("{}-{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),SEQ.fetch_add(1,std::sync::atomic::Ordering::Relaxed));
    let p=base.join(format!("pm-pref-fixture-{}-{n}",std::process::id()));
    fs::create_dir(&p).unwrap();let p=p.canonicalize().unwrap();assert_eq!(p.parent(),Some(base.as_path()));Self(p)
  }
}
impl Drop for Temp{
  fn drop(&mut self){
    if !fs::symlink_metadata(&self.0).map(|m|m.is_dir()&&m.file_attributes()&0x400==0).unwrap_or(false){return}
    for name in ["close-preference.json","startup-preference.json","test-history.json"]{
      let p=self.0.join(name);
      if let Ok(m)=fs::symlink_metadata(&p){if m.file_attributes()&0x400==0{
        if m.is_file(){let _=fs::remove_file(p);}else if m.is_dir(){let _=fs::remove_dir(p);}
      }}
    }
    let _=fs::remove_dir(&self.0);
  }
}
#[test]
fn close_preference_default_ask_and_roundtrip_modes(){
    let t=Temp::new();
    assert_eq!(load_close_preference(&t.0).unwrap(),CloseBehavior::Unset);
    assert!(!t.0.join("close-preference.json").exists());
    for mode in [CloseBehavior::Tray,CloseBehavior::Exit,CloseBehavior::Unset]{
        save_close_preference(&t.0,mode).unwrap();assert_eq!(load_close_preference(&t.0).unwrap(),mode);
    }
    assert_eq!(fs::read_dir(&t.0).unwrap().count(),1,"temporary write not cleaned");
    assert_eq!(CloseBehavior::parse("unset").unwrap(),CloseBehavior::Unset);
    assert!(CloseBehavior::parse("cancel").is_err());
}
#[test]
fn invalid_close_preference_not_accepted_or_rewritten(){
    let t=Temp::new();let path=t.0.join("close-preference.json");
    for raw in [r#"{"version":1,"value":"quit-now"}"#,r#"{"version":2,"value":"exit"}"#,r#"{"version":1,"value":"tray","autostart":true}"#,"not-json"]{
        fs::write(&path,raw).unwrap();assert!(load_close_preference(&t.0).is_err());assert_eq!(fs::read_to_string(&path).unwrap(),raw);
    }
    fs::write(&path,vec![b'a';4097]).unwrap();assert!(load_close_preference(&t.0).is_err());
}
#[test]
fn startup_preferred_mode_independent_from_close_and_off_registry_state(){
    let t=Temp::new();assert_eq!(load_startup_mode(&t.0).unwrap(),StartupMode::Tray);
    save_close_preference(&t.0,CloseBehavior::Exit).unwrap();
    save_startup_mode(&t.0,StartupMode::Window).unwrap();
    assert_eq!(load_startup_mode(&t.0).unwrap(),StartupMode::Window);
    assert_eq!(load_close_preference(&t.0).unwrap(),CloseBehavior::Exit);
    save_close_preference(&t.0,CloseBehavior::Unset).unwrap();
    assert_eq!(load_startup_mode(&t.0).unwrap(),StartupMode::Window);
    assert_eq!(fs::read_dir(&t.0).unwrap().count(),2);
    assert!(StartupMode::parse("off").is_err()); // off is entry absent, not a launch command
}
#[test]
fn startup_exact_commands_and_foreign_entry_refusal(){
    let path=r"C:\Fixture Only\Proxy Manager.exe";
    let tray=command_for_mode(path,StartupMode::Tray).unwrap();
    let window=command_for_mode(path,StartupMode::Window).unwrap();
    assert_eq!(tray,r#""C:\Fixture Only\Proxy Manager.exe" --tray"#);
    assert_eq!(window,r#""C:\Fixture Only\Proxy Manager.exe" --startup-window"#);
    assert_eq!(classify_owned(None,path).unwrap(),None);
    assert_eq!(classify_owned(Some(&tray),path).unwrap(),Some(StartupMode::Tray));
    assert_eq!(classify_owned(Some(&window),path).unwrap(),Some(StartupMode::Window));
    assert_eq!(classify_owned(Some(&tray.to_ascii_lowercase()),path).unwrap(),Some(StartupMode::Tray));
    for raw in [
      r#""C:\Fixture Only\Other.exe" --tray"#,
      r#""C:\Fixture Only\Proxy Manager.exe" --tray --launch chatgpt"#,
      r#""C:\Fixture Only\Proxy Manager.exe" --connect"#,
      r#"C:\Fixture Only\Proxy Manager.exe --tray"#,
      r#""C:\Fixture Only\Proxy Manager.exe""#,
    ]{assert!(classify_owned(Some(raw),path).is_err(),"unexpected foreign startup ownership: {raw}");}
    for bad in ["","relative.exe","C:\\Fixture\"bad.exe","C:\\Fixture\nbad.exe"]{
        assert!(command_for_mode(bad,StartupMode::Window).is_err());
    }
    assert!(command_for_mode(&("C:\\".to_owned()+&"x".repeat(300)+".exe"),StartupMode::Window).is_err());
}
#[test]
fn history_bounded_most_recent_and_no_sensitive_fields(){
    let t=Temp::new();assert!(load_history(&t.0).unwrap().is_empty());
    let mut list=Vec::new();
    for i in 0..55{
        push_history(&mut list,HistoryEntry::new(HistoryKind::Diagnostic,true,Some(i),Some(18.4),Some("proxy_unreachable")));
    }
    assert_eq!(list.len(),50);assert_eq!(list[0].latency_ms,Some(54));assert_eq!(list[49].latency_ms,Some(5));
    save_history(&t.0,&list).unwrap();
    let loaded=load_history(&t.0).unwrap();assert_eq!(loaded.len(),50);assert_eq!(loaded[0].latency_ms,Some(54));
    let raw=fs::read_to_string(t.0.join("test-history.json")).unwrap();
    for field in ["username","password","token","host","ip","url","profile","message","log"]{
        assert!(!raw.contains(&format!("\"{field}\":")),"unexpected sensitive history field {field}");
    }
    save_history(&t.0,&[]).unwrap();assert!(load_history(&t.0).unwrap().is_empty());
}
#[test]
fn history_allowlisted_codes_and_numeric_bounds(){
    let e=HistoryEntry::new(HistoryKind::Geo,false,Some(300001),Some(f64::NAN),Some("raw-secret-token-should-never-persist"));
    assert!(e.code.is_none()&&e.latency_ms.is_none()&&e.speed_mbps.is_none());
    let e=HistoryEntry::new(HistoryKind::Speed,true,Some(42),Some(18.4),Some("proxy_unreachable"));
    assert_eq!(e.latency_ms,Some(42));assert_eq!(e.speed_mbps,Some(18.4));assert_eq!(e.code.as_deref(),Some("proxy_unreachable"));
    let t=Temp::new();save_history(&t.0,&[e]).unwrap();
    let path=t.0.join("test-history.json");let previous=fs::read(&path).unwrap();
    let mut bad=HistoryEntry::new(HistoryKind::Geo,false,None,None,None);bad.code=Some("https://fixture.invalid/?token=synthetic-secret".into());
    assert!(save_history(&t.0,&[bad]).is_err());assert_eq!(fs::read(&path).unwrap(),previous);
    let oversize=vec![HistoryEntry::new(HistoryKind::Compare,true,None,None,None);51];
    assert!(save_history(&t.0,&oversize).is_err());assert_eq!(fs::read(&path).unwrap(),previous);
}
#[test]
fn history_strict_schema_corruption_and_private_fields_rejected(){
    let t=Temp::new();let path=t.0.join("test-history.json");
    for raw in [
        r#"{"version":1,"entries":[{"kind":"geo","checkedAt":1,"ok":true,"latencyMs":null,"speedMbps":null,"code":null,"ip":"203.0.113.42"}]}"#,
        r#"{"version":1,"entries":[{"kind":"diagnostic","checkedAt":1,"ok":false,"latencyMs":null,"speedMbps":null,"code":"raw-auth-token"}]}"#,
        r#"{"version":1,"entries":[{"kind":"speed","checkedAt":1,"ok":true,"latencyMs":null,"speedMbps":1000001.0,"code":null}]}"#,
        r#"{"version":2,"entries":[]}"#,
        "bad-json"
    ]{fs::write(&path,raw).unwrap();assert!(load_history(&t.0).is_err());assert_eq!(fs::read_to_string(&path).unwrap(),raw);}
    fs::write(&path,vec![b' ';65537]).unwrap();assert!(load_history(&t.0).is_err());
}
#[test]
fn preference_path_conflict_not_overwritten(){
    let t=Temp::new();let path=t.0.join("close-preference.json");fs::create_dir(&path).unwrap();
    assert!(load_close_preference(&t.0).is_err());assert!(save_close_preference(&t.0,CloseBehavior::Tray).is_err());assert!(path.is_dir());
}



#[test]
fn preset_roundtrip_and_rejection(){
    use proxy_manager_core::preferences::{load_window_size,save_window_size};
    let t=Temp::new();
    assert_eq!(load_window_size(&t.0).unwrap(),"normal");
    for size in ["compact","normal","wide"]{
        save_window_size(&t.0,size).unwrap();
        assert_eq!(load_window_size(&t.0).unwrap(),size);
    }
    assert!(save_window_size(&t.0,"999x999").is_err());
    assert_eq!(load_window_size(&t.0).unwrap(),"wide");
}
