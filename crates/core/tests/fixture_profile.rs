#![cfg(windows)]
// Independent synthetic-root regression tests. No real manager profile or
// firewall, browser, proxy, shortcuts, or user credentials are accessed.
use proxy_manager_core::{gateway, model::{load_profile, save_profile, ProxyProfile, ManagerState, Snapshot}};
use serde_json::json;
use std::{fs, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};
use std::os::windows::fs::MetadataExt;

struct TempRoot(PathBuf);
impl TempRoot {
    fn new() -> Self {
        let base=std::env::temp_dir().canonicalize().unwrap();
        static SEQ:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0); let now=format!("{}-{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),SEQ.fetch_add(1,std::sync::atomic::Ordering::Relaxed));
        let path=base.join(format!("pm-profile-fixture-{}-{now}",std::process::id()));
        fs::create_dir(&path).unwrap();
        let path=path.canonicalize().unwrap();
        assert_eq!(path.parent(),Some(base.as_path()));
        assert!(path.file_name().unwrap().to_string_lossy().starts_with("pm-profile-fixture-"));
        Self(path)
    }
    fn root(&self)->&Path { &self.0 }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        // Only our actual synthetic directory and exact known profile path.
        // Never recursive deletion, even on failure.
        if fs::symlink_metadata(&self.0).map(|m|m.is_dir()&&m.file_attributes()&0x400==0).unwrap_or(false) {
            let p=self.0.join("profile.dpapi");
            if let Ok(m)=fs::symlink_metadata(&p) {
                if m.file_attributes()&0x400==0 {
                    if m.is_file(){let _=fs::remove_file(p);}
                    else if m.is_dir(){let _=fs::remove_dir(p);}
                }
            }
            let _=fs::remove_dir(&self.0);
        }
    }
}

fn profile() -> ProxyProfile {
    ProxyProfile{scheme:"socks5".into(),host:"fixture.invalid".into(),port:12345,
        username:"synthetic-profile-user-3b4fe19a".into(),
        password:"synthetic-profile-secret-9a01d81e".into(),
        has_password:true,chrome_executable:String::new()}
}

#[test]
fn malformed_profile_inputs_are_denied() {
    for host in ["", "http://host", "host/path", "user@host", "host:80", "host?x", 
                 "-foo", "foo-", "foo..bar", " foo", "foo ", "foo\r\nx"] {
        let mut p=profile(); p.host=host.into(); assert!(p.validate().is_err(),"host accepted: {host:?}");
    }
    let mut p=profile();p.port=0;assert!(p.validate().is_err());
    let mut p=profile();p.scheme="ftp".into();assert!(p.validate().is_err());
    let mut p=profile();p.username.clear();assert!(p.validate().is_err());
    let mut p=profile();p.password.clear();assert!(p.validate().is_ok());let b=gateway::configuration(&p,19876).unwrap();let cfg:serde_json::Value=serde_json::from_slice(&b).unwrap();assert_eq!(cfg["outbounds"][0]["settings"]["user"],p.username);assert_eq!(cfg["outbounds"][0]["settings"]["pass"],"");
    let mut p=profile();p.username="user\r\n".into();assert!(p.validate().is_err());
    let mut p=profile();p.password="bad\0pwd".into();assert!(p.validate().is_err());
    let mut p=profile();p.scheme="http".into();p.username="user:colon".into();assert!(p.validate().is_err());
    let mut p=profile();p.password="\u{00e9}".repeat(128);assert!(p.validate().is_err());
    let mut p=profile();p.username.clear();p.password.clear();assert!(p.validate().is_ok());
    let mut p=profile();p.host="2001:db8::1".into();assert!(p.validate().is_ok());
}

#[test]
fn malformed_ipc_json_is_rejected_by_backend_types() {
    let v=serde_json::to_value(profile()).unwrap();
    for port in [json!(-1),json!(65536),json!("1234"),json!(1.5)] {
        let mut broken=v.clone();broken["port"]=port;
        assert!(serde_json::from_value::<ProxyProfile>(broken).is_err());
    }
    let mut broken=v;broken["command"]=json!("arbitrary");
    assert!(serde_json::from_value::<ProxyProfile>(broken).is_err());
}

#[test]
fn public_snapshot_and_credential_scope() {
    let p=profile();
    let snap=Snapshot{status:ManagerState::default(),profile:p.public_copy(),profiles:vec![],selected_profile_id:"default".into(),app_menu:vec![],custom_apps:vec![],app_registry_valid:true};
    let raw=serde_json::to_string(&snap).unwrap();
    assert!(!raw.contains(&p.password));
    assert!(snap.profile.password.is_empty() && snap.profile.has_password);
    let unchanged=p.public_copy().merge_password(&p).unwrap();
    assert_eq!(unchanged.password,p.password);
    for changed in 0..4 {
        let mut q=p.public_copy();
        match changed {0=>q.host="other.invalid".into(),1=>q.port=12346,2=>q.scheme="http".into(),_=>q.username="other".into()}
        assert!(q.merge_password(&p).is_err());
    }
    let mut q=p.public_copy();q.has_password=false;q.username.clear();
    let cleared=q.merge_password(&p).unwrap();
    assert!(cleared.password.is_empty()&&!cleared.has_password);
}

#[test]
fn dpapi_file_roundtrip_and_atomic_replace() {
    let temp=TempRoot::new();
    let file=temp.root().join("profile.dpapi");
    assert!(load_profile(temp.root()).unwrap().host.is_empty());
    let p=profile();save_profile(temp.root(),&p).unwrap();
    let cipher=fs::read(&file).unwrap();
    assert!(!cipher.windows(p.password.len()).any(|x|x==p.password.as_bytes()));
    assert!(!cipher.windows(p.username.len()).any(|x|x==p.username.as_bytes()));
    let got=load_profile(temp.root()).unwrap();
    assert_eq!(got.password,p.password);assert_eq!(got.host,p.host);
    let mut updated=p.clone();updated.password.push_str("-updated");
    save_profile(temp.root(),&updated).unwrap();
    let after=load_profile(temp.root()).unwrap();
    assert_eq!(after.password,updated.password);assert_ne!(fs::read(&file).unwrap(),cipher);
    assert_eq!(fs::read_dir(temp.root()).unwrap().count(),1,"temporary write not cleaned after replacement");
}

#[test]
fn dpapi_corrupt_file_fails_closed() {
    let temp=TempRoot::new();
    let p=profile();save_profile(temp.root(),&p).unwrap();
    let file=temp.root().join("profile.dpapi");
    fs::write(&file,b"synthetic deliberately corrupted dpapi file").unwrap();
    assert!(load_profile(temp.root()).is_err());
}

#[test]
fn unexpected_profile_path_not_overwritten() {
    let temp=TempRoot::new();
    fs::create_dir(temp.root().join("profile.dpapi")).unwrap();
    assert!(save_profile(temp.root(),&profile()).is_err());
    assert!(load_profile(temp.root()).is_err());
    assert!(temp.root().join("profile.dpapi").is_dir());
}

#[test]
fn generated_gateway_config_has_no_fallback_and_rejects_recursion() {
    let mut p=profile();p.host="127.0.0.1".into();
    let cfg=gateway::configuration(&p,19876).unwrap();
    let v:serde_json::Value=serde_json::from_slice(&cfg).unwrap();
    assert_eq!(v["inbounds"][0]["listen"],"127.0.0.1");
    assert_eq!(v["outbounds"].as_array().unwrap().len(),1);
    assert_eq!(v["outbounds"][0]["protocol"],"socks");
    assert_eq!(v["outbounds"][0]["settings"]["address"],"127.0.0.1");
    assert_eq!(v["outbounds"][0]["targetStrategy"],"AsIs");
    assert_eq!(v["routing"]["domainStrategy"],"AsIs");
    for host in ["localhost","LOCALHOST","127.0.0.1","127.0.0.2","::1","0.0.0.0","::"] {
        p.host=host.into();p.port=19876;assert!(gateway::configuration(&p,19876).is_err(),"recursion allowed: {host}");
    }
}



