//! Test-only ManagerCore close state machine. No Tauri window, no MessageBox,
//! no live profile, gateway, registry or Windows Firewall. Temp prefs only.
use super::{ManagerCore,CloseBehavior,Ordering,preferences};
use std::{fs,path::PathBuf,sync::atomic::AtomicU64,time::{SystemTime,UNIX_EPOCH}};
use std::os::windows::fs::MetadataExt;

struct Temp(PathBuf);
impl Temp{
    fn new()->Self{
        static SEQ:AtomicU64=AtomicU64::new(0);
        let base=std::env::temp_dir().canonicalize().unwrap();
        let n=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p=base.join(format!("pm-close-v102-fixture-{}-{n}-{}",std::process::id(),SEQ.fetch_add(1,Ordering::Relaxed)));
        fs::create_dir(&p).unwrap();let p=p.canonicalize().unwrap();
        assert_eq!(p.parent(),Some(base.as_path()));Self(p)
    }
    fn controller(&self)->ManagerCore{
        let mut c=ManagerCore::new(true).unwrap();c.prefs_root=Some(self.0.clone());c
    }
    fn pref(&self)->PathBuf{self.0.join("close-preference.json")}
}
impl Drop for Temp{
    fn drop(&mut self){
        if !fs::symlink_metadata(&self.0).map(|m|m.is_dir()&&m.file_attributes()&0x400==0).unwrap_or(false){return}
        let p=self.pref();
        if let Ok(m)=fs::symlink_metadata(&p){if m.file_attributes()&0x400==0{
            if m.is_file(){let _=fs::remove_file(&p);}else if m.is_dir(){let _=fs::remove_dir(&p);}
        }}
        let _=fs::remove_dir(&self.0);
    }
}
#[test]
fn ask_repeated_native_x_ack_and_cancel_no_persistence(){
    let t=Temp::new();let c=t.controller();
    let (b,id)=c.begin_close();let id=id.unwrap();assert_eq!(b,CloseBehavior::Unset);
    assert_eq!(c.begin_close(),(CloseBehavior::Unset,None));
    assert!(c.get().unwrap().status.close_prompt_pending);
    assert!(!c.claim_fallback(id.wrapping_add(1)));
    assert!(c.ack_close().unwrap().status.close_prompt_pending);
    assert!(!c.claim_fallback(id),"renderer acknowledged, so fallback must not duplicate prompt");
    assert_eq!(c.choose_close("cancel",true).unwrap(),None);
    let s=c.get().unwrap().status;
    assert!(!s.close_prompt_pending&&!c.closing.load(Ordering::Acquire));
    assert_eq!(s.close_behavior,CloseBehavior::Unset);
    assert!(!t.pref().exists());
}
#[test]
fn one_time_tray_and_exit_never_save_and_require_fresh_prompt(){
    let t=Temp::new();let c=t.controller();
    let (_,first)=c.begin_close();assert!(first.is_some());
    assert_eq!(c.choose_close("tray",false).unwrap(),Some(CloseBehavior::Tray));
    assert_eq!(c.get().unwrap().status.close_behavior,CloseBehavior::Unset);
    assert!(!c.get().unwrap().status.close_prompt_pending&&!t.pref().exists());
    assert!(c.choose_close("exit",false).is_err(),"no stale or unsolicited close allowed");
    let (_,second)=c.begin_close();assert_ne!(first,second);
    assert_eq!(c.choose_close("exit",false).unwrap(),Some(CloseBehavior::Exit));
    // The test returns only the user's decision; never invokes request_exit or actual disconnect.
    assert!(!c.closing.load(Ordering::Acquire));
    assert_eq!(preferences::load_close_preference(&t.0).unwrap(),CloseBehavior::Unset);
    assert!(!t.pref().exists());
}
#[test]
fn explicit_remember_writes_exact_temp_preference_and_later_x_uses_it(){
    let t=Temp::new();let c=t.controller();c.begin_close();
    assert_eq!(c.choose_close("tray",true).unwrap(),Some(CloseBehavior::Tray));
    assert!(t.pref().is_file());
    assert_eq!(preferences::load_close_preference(&t.0).unwrap(),CloseBehavior::Tray);
    assert_eq!(c.get().unwrap().status.close_behavior,CloseBehavior::Tray);
    assert_eq!(c.begin_close(),(CloseBehavior::Tray,None));
    assert!(!c.get().unwrap().status.close_prompt_pending);
    c.change_close(CloseBehavior::Unset).unwrap();
    assert_eq!(preferences::load_close_preference(&t.0).unwrap(),CloseBehavior::Unset);
    c.begin_close();assert_eq!(c.choose_close("exit",true).unwrap(),Some(CloseBehavior::Exit));
    assert_eq!(preferences::load_close_preference(&t.0).unwrap(),CloseBehavior::Exit);
    assert_eq!(c.begin_close(),(CloseBehavior::Exit,None));
}
#[test]
fn fallback_generation_claim_is_one_time_and_cancel_clears_without_save(){
    let t=Temp::new();let c=t.controller();
    let (_,first)=c.begin_close();let first=first.unwrap();
    c.choose_close("cancel",false).unwrap();
    let (_,second)=c.begin_close();let second=second.unwrap();assert_ne!(first,second);
    assert!(!c.claim_fallback(first));
    assert!(!c.finish_fallback(first));
    assert!(c.claim_fallback(second));assert!(!c.claim_fallback(second));
    assert!(!c.get().unwrap().status.close_prompt_pending,"native fallback owns the visible prompt");
    assert!(c.choose_close("exit",true).is_err(),"renderer cannot race native fallback");
    assert!(c.change_close(CloseBehavior::Exit).is_err());
    assert!(!c.finish_fallback(first));
    assert!(c.finish_fallback(second));
    assert!(!c.finish_fallback(second));
    assert!(!c.get().unwrap().status.close_prompt_pending);
    assert_eq!(c.get().unwrap().status.close_behavior,CloseBehavior::Unset);
    assert!(!t.pref().exists()&&!c.closing.load(Ordering::Acquire));
}
#[test]
fn failed_persistence_never_acts_or_clears_pending_ask(){
    let t=Temp::new();let c=t.controller();fs::create_dir(t.pref()).unwrap();
    let (_,request)=c.begin_close();assert!(request.is_some());
    assert!(c.choose_close("exit",true).is_err());
    let s=c.get().unwrap().status;assert!(s.close_prompt_pending);
    assert_eq!(s.close_behavior,CloseBehavior::Unset);
    assert!(!c.closing.load(Ordering::Acquire)&&t.pref().is_dir());
    // User can cancel despite a corrupted preference path.
    assert_eq!(c.choose_close("cancel",true).unwrap(),None);
    assert!(!c.get().unwrap().status.close_prompt_pending);
    assert!(t.pref().is_dir());
}
