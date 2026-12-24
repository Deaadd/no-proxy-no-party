#![cfg(windows)]
// Independent multi-profile regressions: entirely synthetic temporary roots
// and debug in-memory controller. Never reads the user's profile/credentials.
use proxy_manager_core::model::{Catalog,ProfileEntry,ProxyProfile,validate_name,profile_root,
    load_catalog,save_catalog,load_profile,save_profile,remove_profile};
use std::{fs,path::{Path,PathBuf},time::{SystemTime,UNIX_EPOCH}};
use std::os::windows::fs::MetadataExt;

struct TempProfiles { root:PathBuf, ids:Vec<String> }
impl TempProfiles{
    fn new()->Self{
        let base=std::env::temp_dir().canonicalize().unwrap();
        static SEQ:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0); let now=format!("{}-{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),SEQ.fetch_add(1,std::sync::atomic::Ordering::Relaxed));
        let root=base.join(format!("pm-catalog-fixture-{}-{now}",std::process::id()));
        fs::create_dir(&root).unwrap();let root=root.canonicalize().unwrap();
        assert_eq!(root.parent(),Some(base.as_path()));
        Self{root,ids:vec![]}
    }
    fn root(&self)->&Path{&self.root}
    fn new_id(&mut self,cat:&Catalog)->String{let id=cat.new_id();self.ids.push(id.clone());id}
}
impl Drop for TempProfiles{
    fn drop(&mut self){
        if !fs::symlink_metadata(&self.root).map(|m|m.is_dir()&&m.file_attributes()&0x400==0).unwrap_or(false){return}
        // Exact known synthetic file paths only, no recursive deletion.
        for id in &self.ids{
            if let Ok(dir)=profile_root(&self.root,id,false){
                let file=dir.join("profile.dpapi");
                if fs::symlink_metadata(&file).map(|m|m.is_file()&&m.file_attributes()&0x400==0).unwrap_or(false){let _=fs::remove_file(file);}
                let _=fs::remove_dir(dir);
            }
        }
        let _=fs::remove_dir(self.root.join("profiles"));
        for name in ["profile.dpapi","profiles.dpapi"]{
            let file=self.root.join(name);
            if fs::symlink_metadata(&file).map(|m|m.is_file()&&m.file_attributes()&0x400==0).unwrap_or(false){let _=fs::remove_file(file);}
        }
        let _=fs::remove_dir(&self.root);
    }
}
fn p(secret:&str)->ProxyProfile{ProxyProfile{scheme:"socks5".into(),host:"fixture.invalid".into(),port:12345,
  username:"synthetic-profile-user".into(),password:secret.into(),has_password:!secret.is_empty(),chrome_executable:String::new()}}

#[test]
fn catalog_roundtrip_keeps_legacy_default_and_other_secrets_isolated(){
    let mut temp=TempProfiles::new();let root=temp.root().to_path_buf();
    let default=p("fixture-secret-A");
    save_profile(&root,&default).unwrap(); // equivalent legacy default file
    let mut cat=load_catalog(&root).unwrap();assert_eq!(cat.selected_id,"default");
    let id=temp.new_id(&cat);cat.entries.push(ProfileEntry{id:id.clone(),name:"Second fixture".into()});
    cat.selected_id=id.clone();save_catalog(&root,&cat).unwrap();
    let second=p("fixture-secret-B");
    let dir=profile_root(&root,&id,true).unwrap();save_profile(&dir,&second).unwrap();
    assert_eq!(load_profile(&root).unwrap().password,default.password);
    assert_eq!(load_profile(&dir).unwrap().password,second.password);
    let list=load_catalog(&root).unwrap();assert_eq!(list.selected_id,id);
    let public=serde_json::to_string(&list.summaries()).unwrap();
    assert!(!public.contains("fixture-secret-A")&&!public.contains("fixture-secret-B")&&!public.contains("synthetic-profile-user"));
    for (file,secret) in [(root.join("profile.dpapi"),default.password),(dir.join("profile.dpapi"),second.password)]{
        let cipher=fs::read(file).unwrap();assert!(!cipher.windows(secret.len()).any(|x|x==secret.as_bytes()));
    }
    let catalog_cipher=fs::read(root.join("profiles.dpapi")).unwrap();
    assert!(!catalog_cipher.windows(b"Second fixture".len()).any(|x|x==b"Second fixture"));
    remove_profile(&root,&id).unwrap();assert!(!dir.join("profile.dpapi").exists());
    assert_eq!(load_profile(&root).unwrap().password,"fixture-secret-A");
}
#[test]
fn catalog_validation_and_path_traversal_denied(){
    assert_eq!(validate_name("  Example  ").unwrap(),"Example");
    for name in ["", "  ", "x\nx", "x\u{0}x"]{assert!(validate_name(name).is_err());}
    assert!(validate_name(&"a".repeat(49)).is_err());
    let mut cat=Catalog::default(); cat.selected_id="missing".into();assert!(cat.validate().is_err());
    let mut cat=Catalog::default();cat.entries.clear();assert!(cat.validate().is_err());
    for id in ["../other","C:\\other", "ABCDEF0123456789ABCDEF0123456789","abc",""]{
        let t=TempProfiles::new();assert!(profile_root(t.root(),id,true).is_err());
        let mut cat=Catalog::default();cat.entries.push(ProfileEntry{id:id.into(),name:"X".into()});assert!(cat.validate().is_err());
    }
    let mut cat=Catalog::default();cat.entries.push(ProfileEntry{id:"default".into(),name:"Duplicate".into()});assert!(cat.validate().is_err());
}
#[test]
fn corrupt_catalog_is_refused_without_rewriting(){
    let t=TempProfiles::new();save_catalog(t.root(),&Catalog::default()).unwrap();
    let path=t.root().join("profiles.dpapi");let bad=b"synthetic deliberately corrupted catalog";
    fs::write(&path,bad).unwrap();assert!(load_catalog(t.root()).is_err());
    assert_eq!(fs::read(path).unwrap(),bad);
}
#[test]
fn profile_paths_distinct_and_lookup_does_not_create(){
    let mut t=TempProfiles::new();let cat=Catalog::default();let id=t.new_id(&cat);
    let other=profile_root(t.root(),&id,false).unwrap();
    assert!(!other.exists());assert_eq!(profile_root(t.root(),"default",false).unwrap(),t.root());
    let created=profile_root(t.root(),&id,true).unwrap();assert_eq!(created,other);assert!(created.is_dir());
}
#[cfg(debug_assertions)]
#[test]
fn controller_profile_switch_does_not_reuse_password_or_measurements(){
    use proxy_manager_core::controller::Controller;
    let mut c=Controller::fixture();
    c.save(p("fixture-secret-A")).unwrap();assert_eq!(c.snapshot().selected_profile_id,"default");
    c.create_profile("Second fixture".into()).unwrap();
    let id=c.snapshot().selected_profile_id;assert_ne!(id,"default");
    assert!(c.snapshot().profile.password.is_empty()&&!c.snapshot().profile.has_password);
    c.save(p("")).unwrap();assert!(c.profile.password.is_empty());assert!(!c.snapshot().profile.has_password);
    c.connect().unwrap();c.check_connection_info().unwrap();
    assert!(c.snapshot().status.connected&&c.snapshot().status.connection_info.is_some());
    assert!(c.select_profile("default".into()).is_err());assert!(c.create_profile("Invalid while online".into()).is_err());
    assert!(c.delete_profile(id.clone()).is_err());assert_eq!(c.snapshot().selected_profile_id,id);
    c.disconnect().unwrap();c.select_profile("default".into()).unwrap();
    assert_eq!(c.profile.password,"fixture-secret-A");
    assert!(c.snapshot().profile.password.is_empty()&&c.snapshot().profile.has_password);
    assert!(!c.snapshot().status.connected&&c.snapshot().status.connection_info.is_none());
    c.select_profile(id.clone()).unwrap();assert!(c.profile.password.is_empty()&&!c.snapshot().profile.has_password);
    c.rename_profile(id.clone(),"Renamed".into()).unwrap();
    assert!(c.snapshot().profiles.iter().any(|e|e.id==id&&e.name=="Renamed"));
    c.delete_profile(id).unwrap();assert_eq!(c.snapshot().selected_profile_id,"default");
    assert_eq!(c.profile.password,"fixture-secret-A");
    assert!(c.delete_profile("default".into()).is_err());
    assert!(c.select_profile("missing".into()).is_err());
}

#[cfg(debug_assertions)]
#[test]
fn fixture_autostart_default_off_and_toggle_never_connects(){
    use proxy_manager_core::controller::Controller;
    let mut c=Controller::fixture();
    assert!(!c.snapshot().status.autostart&&!c.snapshot().status.connected);
    c.set_autostart(true).unwrap();
    assert!(c.snapshot().status.autostart&&!c.snapshot().status.connected);
    c.set_autostart(true).unwrap();
    c.set_autostart(false).unwrap();
    assert!(!c.snapshot().status.autostart&&!c.snapshot().status.connected);
}
