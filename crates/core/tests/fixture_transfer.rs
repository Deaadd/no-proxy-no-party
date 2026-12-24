#![cfg(windows)]
// Pure safe-transfer schema, explicitly synthetic temporary files, and
// debug in-memory comparison/import/export checks. No file picker, live
// network, real credentials, actual Registry or firewall.
use proxy_manager_core::{transfer::{TransferProfile, encode_profiles,decode_profiles,read_file,write_file},model::ProxyProfile};
use std::{fs,path::PathBuf,time::{SystemTime,UNIX_EPOCH}};
use std::os::windows::fs::MetadataExt;

struct Temp(PathBuf);
impl Temp{
    fn new()->Self{
        let base=std::env::temp_dir().canonicalize().unwrap();
        static SEQ:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0); let n=format!("{}-{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),SEQ.fetch_add(1,std::sync::atomic::Ordering::Relaxed));
        let p=base.join(format!("pm-transfer-fixture-{}-{n}",std::process::id()));
        fs::create_dir(&p).unwrap();let p=p.canonicalize().unwrap();assert_eq!(p.parent(),Some(base.as_path()));Self(p)
    }
}
impl Drop for Temp{
    fn drop(&mut self){
        if !fs::symlink_metadata(&self.0).map(|m|m.is_dir()&&m.file_attributes()&0x400==0).unwrap_or(false){return}
        for name in ["export.json","oversized.json","bad.json"]{let p=self.0.join(name);
            if fs::symlink_metadata(&p).map(|m|m.is_file()&&m.file_attributes()&0x400==0).unwrap_or(false){let _=fs::remove_file(p);}}
        let _=fs::remove_dir(&self.0);
    }
}
fn profile()->ProxyProfile{
    ProxyProfile{scheme:"socks5".into(),host:"fixture.invalid".into(),port:12345,
        username:"synthetic-login-never-export".into(),password:"synthetic-password-never-export".into(),
        has_password:true,chrome_executable:String::new()}
}
fn transfer()->TransferProfile{TransferProfile::from_profile("Fixture".into(),&profile()).unwrap()}

#[test]
fn export_exact_schema_never_contains_login_or_password(){
    let p=profile();let encoded=encode_profiles(vec![TransferProfile::from_profile(" Fixture ".into(),&p).unwrap()]).unwrap();
    let raw=String::from_utf8(encoded.clone()).unwrap();
    for forbidden in [p.username.as_str(),p.password.as_str(),"username","password","hasPassword","chromeExecutable","--proxy-server"]{
        assert!(!raw.contains(forbidden),"secret/config key in safe profile export");
    }
    let j:serde_json::Value=serde_json::from_slice(&encoded).unwrap();
    assert_eq!(j["version"],1);assert_eq!(j["profiles"][0]["name"],"Fixture");
    assert_eq!(j["profiles"][0].as_object().unwrap().len(),4);
    let list=decode_profiles(&encoded).unwrap();let imported=list[0].blank_auth().unwrap();
    assert!(imported.username.is_empty()&&imported.password.is_empty()&&!imported.has_password);
    assert_eq!(imported.host,p.host);assert_eq!(imported.port,p.port);
}
#[test]
fn invalid_schema_secret_fields_and_unsupported_version_denied(){
    for raw in [
      r#"{"version":2,"profiles":[{"name":"Fixture","scheme":"socks5","host":"fixture.invalid","port":8000}]}"#,
      r#"{"version":1,"profiles":[]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"socks5","host":"fixture.invalid","port":8000,"username":"forbidden"}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"socks5","host":"fixture.invalid","port":8000,"password":"forbidden"}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"socks5","host":"fixture.invalid","port":8000,"hasPassword":false}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"socks5","host":"fixture.invalid","port":8000}],"autostart":true}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"ftp","host":"fixture.invalid","port":8000}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"http","host":"socks5://demo@fixture.invalid:8000","port":8000}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"http","host":"demo@fixture.invalid","port":8000}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"http","host":"fixture.invalid","port":0}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"http","host":"fixture.invalid","port":65536}]}"#,
      r#"{"version":1,"profiles":[{"name":"\n","scheme":"http","host":"fixture.invalid","port":8000}]}"#,
      r#"{"version":1,"profiles":[{"name":"Fixture","scheme":"http","host":"fixture.invalid","port":"8000"}]}"#,
    ]{let err=decode_profiles(raw.as_bytes()).err().expect("invalid import accepted");assert!(!err.contains("forbidden"));}
}
#[test]
fn transfer_size_and_count_limits(){
    assert!(encode_profiles(vec![]).is_err());
    assert!(encode_profiles(vec![transfer();41]).is_err());
    let forty=encode_profiles(vec![transfer();40]).unwrap();assert_eq!(decode_profiles(&forty).unwrap().len(),40);
    let j=serde_json::json!({"version":1,"profiles":vec![transfer();41]});
    assert!(decode_profiles(&serde_json::to_vec(&j).unwrap()).is_err());
    assert!(decode_profiles(&vec![b' ';65537]).is_err());
}
#[test]
fn file_roundtrip_no_overwrite_and_oversize_denied(){
    let t=Temp::new();let path=t.0.join("export.json");
    write_file(&path,vec![transfer()]).unwrap();let before=fs::read(&path).unwrap();
    let got=read_file(&path).unwrap();assert_eq!(got.len(),1);assert_eq!(got[0].host,"fixture.invalid");
    assert!(write_file(&path,vec![transfer()]).is_err());assert_eq!(fs::read(&path).unwrap(),before);
    fs::write(t.0.join("oversized.json"),vec![b' ';65537]).unwrap();
    assert!(read_file(&t.0.join("oversized.json")).is_err());
    fs::write(t.0.join("bad.json"),b"{invalid").unwrap();assert!(read_file(&t.0.join("bad.json")).is_err());
    assert!(read_file(&t.0).is_err());
}
#[cfg(debug_assertions)]
#[test]
fn fixture_import_appends_unique_names_and_never_switches_or_copies_secret(){
    use proxy_manager_core::controller::Controller;
    let mut c=Controller::fixture();let p=profile();c.save(p.clone()).unwrap();
    assert_eq!(c.snapshot().selected_profile_id,"default");
    c.import_profiles().unwrap();assert_eq!(c.snapshot().profiles.len(),2);
    c.import_profiles().unwrap();let snap=c.snapshot();assert_eq!(snap.profiles.len(),3);
    assert_eq!(snap.selected_profile_id,"default");assert_eq!(c.profile.password,p.password);
    let imported_names:Vec<_>=snap.profiles.iter().filter(|x|x.id!="default").map(|x|x.name.clone()).collect();
    assert_ne!(imported_names[0],imported_names[1]);
    let other=snap.profiles.iter().find(|x|x.id!="default").unwrap().id.clone();
    c.select_profile(other).unwrap();assert!(c.profile.username.is_empty()&&c.profile.password.is_empty());
    assert!(!c.snapshot().profile.has_password&&!c.snapshot().status.connected);
    c.select_profile("default".into()).unwrap();assert_eq!(c.profile.password,p.password);
    c.export_profiles().unwrap();assert!(!c.snapshot().status.connected);
    c.connect().unwrap();assert!(c.import_profiles().is_err()&&c.export_profiles().is_err());
    assert_eq!(c.snapshot().profiles.len(),3);assert!(c.snapshot().status.connected);
}
#[cfg(debug_assertions)]
#[test]
fn fixture_comparison_bounded_no_secret_no_selection_no_connected_interference(){
    use proxy_manager_core::controller::Controller;
    use std::sync::atomic::{AtomicBool,Ordering};
    let mut c=Controller::fixture();let p=profile();c.save(p.clone()).unwrap();
    c.import_profiles().unwrap();let id=c.snapshot().selected_profile_id;
    let cancel=AtomicBool::new(false);
    c.compare_profiles(true,&cancel).unwrap();
    let snap=c.snapshot();assert_eq!(snap.selected_profile_id,id);assert!(!snap.status.connected);assert_eq!(c.profile.password,p.password);
    assert_eq!(snap.status.comparison.len(),2);
    assert!(snap.status.comparison.iter().all(|r|r.available&&r.speed_mbps.is_some()));
    let results=serde_json::to_string(&snap.status.comparison).unwrap();
    assert!(!results.contains(&p.username)&&!results.contains(&p.password));
    cancel.store(true,Ordering::Release);c.compare_profiles(false,&cancel).unwrap();
    let snap=c.snapshot();assert!(snap.status.comparison.is_empty()&&snap.status.comparison_error.is_some());
    cancel.store(false,Ordering::Release);c.connect().unwrap();
    assert!(c.compare_profiles(true,&cancel).is_err());
    assert_eq!(c.snapshot().selected_profile_id,id);assert!(c.snapshot().status.connected);
    c.disconnect().unwrap();assert!(c.snapshot().status.comparison.is_empty());
}
#[cfg(debug_assertions)]
#[test]
fn fixture_rule_verification_reports_status_without_changing_protection(){
    use proxy_manager_core::controller::Controller;
    let mut c=Controller::fixture();c.save(profile()).unwrap();
    c.verify_protection().unwrap();assert!(!c.snapshot().status.protection_configured);
    c.setup().unwrap();c.verify_protection().unwrap();assert!(c.snapshot().status.protection_configured);
    c.connect().unwrap();c.verify_protection().unwrap();let s=c.snapshot().status;
    assert!(s.protection_configured&&s.connected);c.disconnect().unwrap();
    assert!(c.snapshot().status.protection_configured&&!c.snapshot().status.connected);
}


