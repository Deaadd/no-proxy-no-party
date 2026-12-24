//! Durable, user-scoped receipt of a successful complete policy inspection.
//! A receipt is only a candidate: the caller must freshly compare the fast
//! policy signal, then durably record the observed clock before using it.
//! DPAPI detects corruption/wrong user; it is not a boundary against a hostile
//! same-user program or administrator.
use crate::{model::profile_root,platform::Inspection,preferences,SafeResult};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::fs;
use std::io::{Read,Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path,PathBuf};
use std::time::{SystemTime,UNIX_EPOCH};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{CryptProtectData,CryptUnprotectData,CRYPT_INTEGER_BLOB,CRYPTPROTECT_UI_FORBIDDEN};

const FILE:&str="protection-proof-v1.dpapi";
const PREF:&str="protection-check-interval-v1.json";
const SCHEMA:u32=1;
const MAX_CIPHER:usize=16*1024;
const MAX_CLEAR:usize=4096;
const ENTROPY:&[u8]=b"NoProxyNoParty.protection-proof.v1";
const RECEIPT_ERROR:&str="Не удалось безопасно сохранить сведения проверки защиты.";
const INVALIDATE_ERROR:&str="Не удалось отозвать сохранённую проверку защиты.";
const CHECK_INTERVAL_ERROR:&str="Некорректный период полной проверки защиты.";

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum CheckInterval{Startup,Daily,#[default]Weekly}
impl CheckInterval {
    pub fn parse(s:&str)->SafeResult<Self>{match s{"startup"=>Ok(Self::Startup),"daily"=>Ok(Self::Daily),"weekly"=>Ok(Self::Weekly),_=>Err(CHECK_INTERVAL_ERROR.into())}}
    pub fn seconds(self)->Option<u64>{match self{Self::Startup=>None,Self::Daily=>Some(86_400),Self::Weekly=>Some(604_800)}}
    pub fn next_full_at(self,checked_at:u64)->Option<u64>{checked_at.checked_add(self.seconds()?)}
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct IntervalPreference{version:u32,value:CheckInterval}
pub fn load_interval(root:&Path)->SafeResult<CheckInterval>{
    match preferences::read_json::<IntervalPreference>(root,PREF,128)?{
        None=>Ok(CheckInterval::Weekly),Some(p) if p.version==1=>Ok(p.value),_=>Err(CHECK_INTERVAL_ERROR.into())
    }
}
pub fn save_interval(root:&Path,interval:CheckInterval)->SafeResult<()>{
    preferences::write_json(root,PREF,&IntervalPreference{version:1,value:interval})
}
pub(crate) fn now()->Option<u64>{Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())}

// The embedded script and Rust verifier both participate in determining what
// counts as complete; changing either, or the release/engine, voids old proof.
fn engine_binding()->String {
    let mut sha=Sha256::new();
    for piece in [b"NoProxyNoParty.protection-proof.v1".as_slice(),
        env!("CARGO_PKG_VERSION").as_bytes(),crate::ENGINE_SHA256.as_bytes(),
        include_str!("platform.ps1").as_bytes(),include_str!("platform_targeted.ps1").as_bytes(),include_str!("platform.rs").as_bytes()]{
        sha.update((piece.len() as u64).to_le_bytes());sha.update(piece);
    }
    format!("{:x}",sha.finalize())
}
fn digest(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn version(s:&str)->bool{
    // Same narrow version alphabet as platform.ps1's Version-Text. No free
    // text, executable names, paths, package paths, or exception text.
    let (main,suffix)=match s.find(['-','+']){Some(i)=>(&s[..i],Some(&s[i+1..])),None=>(s,None)};
    let fields=main.split('.').collect::<Vec<_>>();
    (2..=6).contains(&fields.len())&&fields.iter().all(|f|!f.is_empty()&&f.bytes().all(|b|b.is_ascii_digit()))
        &&s.len()<=96&&suffix.is_none_or(|f|(1..=20).contains(&f.len())&&f.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)))
}
fn installed_version(installed:bool,v:&Option<String>)->bool{v.as_deref().is_none_or(|s|installed&&version(s))}
fn valid_at(interval:CheckInterval,checked:u64,observed:u64,at:u64)->bool{
    // Equality with the expiration instant is expired, not still fresh.
    checked>0&&observed>=checked&&at>=observed&&interval.next_full_at(checked).is_some_and(|end|at<end)
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofData {
    schema:u32, engine:String, checked_at:u64, observed_at:u64,
    parallel_allowed:bool, parallel:bool, policy_signal:String, policy_stamp:String, targeted_key:Option<String>,
    chat_installed:bool, anti_installed:bool, chrome_installed:bool,
    chat_version:Option<String>, anti_version:Option<String>, chrome_version:Option<String>,
    chat_identity:String, anti_identity:String, chrome_identity:String,
}
impl ProofData {
    fn from_inspection(i:&Inspection,signal:&str,checked_at:u64,parallel_allowed:bool)->Option<Self>{
        // Only a successful full inspection with every installed protected
        // target confirmed may produce a receipt. Older successful platform
        // inspections use code 12 on the complete-success branch; neither a
        // partially ready target nor a provider error is cacheable.
        if !i.configured||i.legacy||(!i.chat_installed&&!i.anti_installed)
            ||i.chat_installed!=i.chat_ready||i.anti_installed!=i.anti_ready
            ||!matches!(i.verification_code,0|12)
            ||i.verification_diagnostic().is_some()
            ||i.policy_signal.as_deref()!=Some(signal){return None;}
        let d=Self{schema:SCHEMA,engine:engine_binding(),checked_at,observed_at:checked_at,
            parallel_allowed,parallel:i.parallel,policy_signal:signal.to_owned(),policy_stamp:i.policy_stamp.clone()?,targeted_key:i.targeted_key.clone(),
            chat_installed:i.chat_installed,anti_installed:i.anti_installed,chrome_installed:i.chrome_installed,
            chat_version:i.chat_version.clone(),anti_version:i.anti_version.clone(),chrome_version:i.chrome_version.clone(),
            chat_identity:i.chat_identity.clone()?,anti_identity:i.anti_identity.clone()?,chrome_identity:i.chrome_identity.clone()?};
        d.valid_shape(parallel_allowed).then_some(d)
    }
    fn valid_shape(&self,parallel_allowed:bool)->bool{
        self.schema==SCHEMA&&self.engine==engine_binding()&&self.checked_at>0&&self.observed_at>=self.checked_at
            &&self.parallel_allowed==parallel_allowed&&(!self.parallel||parallel_allowed)
            &&(self.chat_installed||self.anti_installed)
            &&self.targeted_key.as_deref().is_none_or(digest)&&digest(&self.policy_signal)&&digest(&self.policy_stamp)&&digest(&self.chat_identity)&&digest(&self.anti_identity)&&digest(&self.chrome_identity)
            &&installed_version(self.chat_installed,&self.chat_version)
            &&installed_version(self.anti_installed,&self.anti_version)
            &&installed_version(self.chrome_installed,&self.chrome_version)
    }
    fn inspection(&self)->Inspection {
        Inspection {
            verification_code:0, configured:true, chat_ready:self.chat_installed, anti_ready:self.anti_installed,
            chat_installed:self.chat_installed, anti_installed:self.anti_installed, chrome_installed:self.chrome_installed,
            legacy:false, parallel:self.parallel,
            chat_version:self.chat_version.clone(), anti_version:self.anti_version.clone(), chrome_version:self.chrome_version.clone(),
            chat_identity:Some(self.chat_identity.clone()), anti_identity:Some(self.anti_identity.clone()), chrome_identity:Some(self.chrome_identity.clone()),
            policy_signal:Some(self.policy_signal.clone()),policy_stamp:Some(self.policy_stamp.clone()),targeted_key:self.targeted_key.clone(),..Inspection::default()
        }
    }
}

#[derive(Clone)]
pub(crate) struct Proof {
    pub(crate) checked_at:u64,
    pub(crate) inspection:Inspection,
    pub(crate) policy_signal:String,
    #[cfg(test)] pub(crate) policy_stamp:String,
    data:ProofData,
    interval:CheckInterval,
}
impl Proof{
    pub(crate) fn matches_signal(&self,signal:&str)->bool{digest(signal)&&self.policy_signal==signal&&self.data.policy_signal==signal}
    #[cfg(test)] pub(crate) fn matches_stamp(&self,stamp:&str)->bool{digest(stamp)&&self.policy_stamp==stamp&&self.data.policy_stamp==stamp}
    pub(crate) fn next_full_at(&self,interval:CheckInterval)->Option<u64>{interval.next_full_at(self.checked_at)}
}

fn dpapi(input:&[u8],protect:bool)->SafeResult<Vec<u8>>{
    if input.is_empty()||input.len()>if protect{MAX_CLEAR}else{MAX_CIPHER}{return Err(RECEIPT_ERROR.into());}
    let source=CRYPT_INTEGER_BLOB{cbData:input.len() as u32,pbData:input.as_ptr() as *mut u8};
    let domain=CRYPT_INTEGER_BLOB{cbData:ENTROPY.len() as u32,pbData:ENTROPY.as_ptr() as *mut u8};
    let mut out=CRYPT_INTEGER_BLOB{cbData:0,pbData:std::ptr::null_mut()};
    let result=unsafe{
        if protect{CryptProtectData(&source,std::ptr::null(),&domain,std::ptr::null_mut(),std::ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)}
        else{CryptUnprotectData(&source,std::ptr::null_mut(),&domain,std::ptr::null_mut(),std::ptr::null(),CRYPTPROTECT_UI_FORBIDDEN,&mut out)}
    };
    if result==0||out.pbData.is_null(){if !out.pbData.is_null(){unsafe{LocalFree(out.pbData.cast());}}return Err(RECEIPT_ERROR.into());}
    let len=out.cbData as usize;
    let valid=len>0&&len<=if protect{MAX_CIPHER}else{MAX_CLEAR};
    let bytes=valid.then(||unsafe{std::slice::from_raw_parts(out.pbData,len).to_vec()});
    unsafe{if !protect{std::ptr::write_bytes(out.pbData,0,len);}LocalFree(out.pbData.cast());}
    bytes.ok_or_else(||RECEIPT_ERROR.into())
}
fn path_in(root:&Path,create:bool)->SafeResult<PathBuf>{
    Ok(profile_root(root,"default",create)?.join(FILE))
}
fn regular(path:&Path)->SafeResult<bool>{
    match fs::symlink_metadata(path){
        Ok(m) if m.is_file()&&m.file_attributes()&0x400==0=>Ok(true),
        Ok(_)=>Err(RECEIPT_ERROR.into()),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(_)=>Err(RECEIPT_ERROR.into()),
    }
}
fn read_data(root:&Path)->SafeResult<Option<ProofData>>{
    let path=path_in(root,false)?;
    if !regular(&path)?{return Ok(None);}
    let f=fs::File::open(&path).map_err(|_|RECEIPT_ERROR)?;
    if f.metadata().map_err(|_|RECEIPT_ERROR)?.len()>MAX_CIPHER as u64{return Err(RECEIPT_ERROR.into());}
    let mut cipher=Vec::new();
    f.take((MAX_CIPHER+1) as u64).read_to_end(&mut cipher).map_err(|_|RECEIPT_ERROR)?;
    let mut clear=dpapi(&cipher,false)?;
    let data=serde_json::from_slice::<ProofData>(&clear).map_err(|_|RECEIPT_ERROR.into());
    clear.fill(0);
    data.map(Some)
}
fn atomic_replace(root:&Path,bytes:&[u8])->SafeResult<()>{
    let path=path_in(root,true)?;
    let _=regular(&path)?;
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|RECEIPT_ERROR)?.as_nanos();
    let tmp=root.join(format!("protection-proof-{}-{stamp}.tmp",std::process::id()));
    let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&tmp).map_err(|_|RECEIPT_ERROR)?;
    let written=f.write_all(bytes).and_then(|_|f.sync_all());drop(f);
    if written.is_err()||fs::rename(&tmp,&path).is_err(){let _=fs::remove_file(&tmp);return Err(RECEIPT_ERROR.into());}
    Ok(())
}
fn write_data(root:&Path,data:&ProofData)->SafeResult<()>{
    let mut clear=serde_json::to_vec(data).map_err(|_|RECEIPT_ERROR)?;
    let out=dpapi(&clear,true);clear.fill(0);atomic_replace(root,&out?)
}
pub(crate) fn load(root:&Path,interval:CheckInterval,at:u64,parallel_allowed:bool)->Option<Proof>{
    interval.seconds()?;
    let data=read_data(root).ok()??;
    if !data.valid_shape(parallel_allowed)||!valid_at(interval,data.checked_at,data.observed_at,at){return None;}
    Some(Proof{checked_at:data.checked_at,inspection:data.inspection(),policy_signal:data.policy_signal.clone(),#[cfg(test)] policy_stamp:data.policy_stamp.clone(),data,interval})
}
pub(crate) fn save(root:&Path,i:&Inspection,signal:&str,checked_at:u64,parallel_allowed:bool)->SafeResult<()>{
    if now().is_none_or(|n|n<checked_at){return Err(RECEIPT_ERROR.into());}
    let data=ProofData::from_inspection(i,signal,checked_at,parallel_allowed).ok_or(RECEIPT_ERROR)?;
    // The full-check caller must invalidate before commencing verification.
    // Rewriting an existing receipt could accidentally lower its observed
    // high-water clock or turn a cached inspection into a new full proof.
    if matches!(read_data(root),Ok(Some(_))){return Err(RECEIPT_ERROR.into());}
    write_data(root,&data)
}
// Called only *after* comparing the freshly observed signal. The full-check
// timestamp is immutable. Updating the high-water observed time on every
// cache hit detects clock rollback relative to any previously accepted hit.
// It must succeed before the controller accepts the candidate.
pub(crate) fn record_observed(root:&Path,proof:&Proof,at:u64)->SafeResult<()>{
    let data=&proof.data;
    if !data.valid_shape(data.parallel_allowed)||!valid_at(proof.interval,data.checked_at,data.observed_at,at)||now().is_none_or(|n|n<at){
        return Err(RECEIPT_ERROR.into());
    }
    // Never resurrect a file that has since been invalidated/replaced.
    if read_data(root)?.as_ref()!=Some(data){return Err(RECEIPT_ERROR.into());}
    let mut updated=data.clone();updated.observed_at=at;
    write_data(root,&updated)
}
// Rebase only the broad digest and its observation time. Never manufacture a
// new full proof or extend its original expiry. A stale/revoked receipt loses.
pub(crate) fn record_rebased(root:&Path,proof:&Proof,current:&Inspection,at:u64)->SafeResult<()>{
    let old=&proof.data;
    let key=old.targeted_key.as_deref().filter(|v|digest(v)).ok_or(RECEIPT_ERROR)?;
    if current.targeted_key.as_deref()!=Some(key)||current.chat_identity.as_ref()!=Some(&old.chat_identity)
        ||current.anti_identity.as_ref()!=Some(&old.anti_identity)||current.chrome_identity.as_ref()!=Some(&old.chrome_identity)
        ||!old.valid_shape(old.parallel_allowed)||!valid_at(proof.interval,old.checked_at,old.observed_at,at)
        ||now().is_none_or(|n|n<at){return Err(RECEIPT_ERROR.into());}
    let signal=current.policy_signal.as_deref().filter(|s|digest(s)).ok_or(RECEIPT_ERROR)?;
    let stamp=current.policy_stamp.as_deref().filter(|s|digest(s)).ok_or(RECEIPT_ERROR)?;
    if read_data(root)?.as_ref()!=Some(old){return Err(RECEIPT_ERROR.into());}
    let mut revised=old.clone();revised.policy_signal=signal.into();revised.policy_stamp=stamp.into();revised.observed_at=at;
    write_data(root,&revised)
}
// Invalidate before any policy mutation or new full check. Do not proceed if
// neither removal nor atomic replacement with an unusable tombstone works.
pub fn invalidate(root:&Path)->SafeResult<()>{
    let path=path_in(root,false).map_err(|_|INVALIDATE_ERROR)?;
    if !regular(&path).map_err(|_|INVALIDATE_ERROR)?{return Ok(());}
    match fs::remove_file(&path){
        Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(_)=>atomic_replace(root,b"PM-PROTECTION-PROOF-REVOKED\n").map_err(|_|INVALIDATE_ERROR.into())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn inspection()->Inspection{
        Inspection{configured:true,chat_ready:true,anti_ready:true,chat_installed:true,anti_installed:true,
            chrome_installed:true,verification_code:12,
            chat_version:Some("1.2.3.4".into()),anti_version:Some("2.0.1-beta.1".into()),chrome_version:Some("130.1.1.2".into()),
            chat_identity:Some("a".repeat(64)),anti_identity:Some("b".repeat(64)),chrome_identity:Some("c".repeat(64)),
            policy_signal:Some("d".repeat(64)),policy_stamp:Some("e".repeat(64)),..Inspection::default()}
    }
    #[test]fn rebase_changes_only_broad_baseline_and_observed_time(){
        let f=Fixture::new();let end=now().unwrap();let start=end-20;
        let mut initial=inspection();initial.targeted_key=Some("f".repeat(64));
        save(&f.0,&initial,initial.policy_signal.as_deref().unwrap(),start,false).unwrap();
        let p=load(&f.0,CheckInterval::Weekly,start,false).unwrap();let mut current=initial.clone();
        current.policy_signal=Some("1".repeat(64));current.policy_stamp=Some("2".repeat(64));
        record_rebased(&f.0,&p,&current,end).unwrap();
        let fresh=load(&f.0,CheckInterval::Weekly,end,false).unwrap();
        assert_eq!(fresh.checked_at,start);assert_eq!(fresh.data.observed_at,end);
        assert!(fresh.matches_signal(current.policy_signal.as_deref().unwrap()));assert!(fresh.matches_stamp(current.policy_stamp.as_deref().unwrap()));
        assert!(load(&f.0,CheckInterval::Weekly,start+604800,false).is_none());assert!(load(&f.0,CheckInterval::Weekly,end-1,false).is_none());
        assert!(record_rebased(&f.0,&p,&current,end).is_err());current.targeted_key=None;
        assert!(record_rebased(&f.0,&fresh,&current,end).is_err());
        invalidate(&f.0).unwrap();current.targeted_key=initial.targeted_key.clone();
        assert!(record_rebased(&f.0,&fresh,&current,end).is_err());
    }
    struct Fixture(PathBuf);
    impl Fixture{fn new()->Self{
        static N:std::sync::atomic::AtomicU32=std::sync::atomic::AtomicU32::new(0);
        let x=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p=std::env::temp_dir().join(format!("proxy-proof-fixture-{}-{x}-{}",std::process::id(),N.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir(&p).unwrap();Self(p)
    }}
    impl Drop for Fixture{
        fn drop(&mut self){
            // Exact known fixture files only. Do not recursively remove paths.
            let _=fs::remove_file(self.0.join(FILE));let _=fs::remove_file(self.0.join(PREF));let _=fs::remove_dir(&self.0);
        }
    }
    #[test]fn interval_expiry_and_rollback(){
        assert_eq!(CheckInterval::default(),CheckInterval::Weekly);
        let t=1_000_000;
        for (i,delta) in [(CheckInterval::Daily,86_400),(CheckInterval::Weekly,604_800)]{
            assert!(valid_at(i,t,t,t));assert!(valid_at(i,t,t+7,t+delta-1));
            assert!(!valid_at(i,t,t,t+delta));assert!(!valid_at(i,t,t,t-1));
            assert!(!valid_at(i,t,t+100,t+99));assert!(!valid_at(i,t,t-1,t+1));
            assert!(i.next_full_at(u64::MAX).is_none());
        }
        assert!(!valid_at(CheckInterval::Startup,t,t,t));
        assert!(CheckInterval::parse("weekly").is_ok());assert!(CheckInterval::parse("malformed").is_err());
    }
    #[test]fn only_complete_full_proof_with_signal(){
        let mut i=inspection();
        let signal="d".repeat(64);
        assert!(ProofData::from_inspection(&i,&signal,1000,false).is_some());
        i.anti_ready=false;assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
        i.anti_ready=true;i.verification_code=29;assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
        i.verification_code=0;i.legacy=true;assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
        i.legacy=false;i.parallel=true;assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
        assert!(ProofData::from_inspection(&i,&signal,1000,true).is_some());
        i.parallel=false;i.chat_identity=Some("A".repeat(64));assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
        i.chat_identity=Some("a".repeat(64));i.policy_signal=None;assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
        i.policy_signal=Some(signal.clone());i.policy_stamp=None;assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
        i.policy_stamp=Some("e".repeat(64));i.chat_version=Some("C:\\Private\\x".into());assert!(ProofData::from_inspection(&i,&signal,1000,false).is_none());
    }
    #[test]fn dpapi_durable_proof_fast_observation_and_invalidation(){
        let f=Fixture::new();let i=inspection();let s="d".repeat(64);let t=now().unwrap()-1000;
        save(&f.0,&i,&s,t,false).unwrap();
        let proof=load(&f.0,CheckInterval::Weekly,t+20,false).unwrap();
        assert_eq!(proof.checked_at,t);assert!(proof.matches_signal(&s));assert!(!proof.matches_signal(&"e".repeat(64)));
        assert!(proof.inspection.chat_ready&&proof.inspection.anti_ready);assert!(proof.matches_stamp(&"e".repeat(64)));assert!(!proof.matches_stamp(&"f".repeat(64)));
        assert_eq!(proof.next_full_at(CheckInterval::Weekly),Some(t+604800));
        assert!(load(&f.0,CheckInterval::Weekly,t+20,true).is_none());
        assert!(load(&f.0,CheckInterval::Startup,t+20,false).is_none());
        record_observed(&f.0,&proof,t+200).unwrap();
        assert!(load(&f.0,CheckInterval::Weekly,t+199,false).is_none());
        assert!(save(&f.0,&i,&s,t,false).is_err());assert!(load(&f.0,CheckInterval::Weekly,t+199,false).is_none());
        assert_eq!(load(&f.0,CheckInterval::Weekly,t+200,false).unwrap().checked_at,t);
        assert!(record_observed(&f.0,&proof,t+201).is_err()); // stale file revision
        assert!(load(&f.0,CheckInterval::Daily,t+86400,false).is_none());
        let current=load(&f.0,CheckInterval::Weekly,t+201,false).unwrap();
        invalidate(&f.0).unwrap();
        assert!(load(&f.0,CheckInterval::Weekly,t+201,false).is_none());
        assert!(record_observed(&f.0,&current,t+202).is_err()); // cannot resurrect
    }
    #[test]fn corrupted_and_wrong_schema_proofs_fail_closed(){
        let f=Fixture::new();let i=inspection();let s="d".repeat(64);let t=now().unwrap()-100;
        save(&f.0,&i,&s,t,false).unwrap();
        let mut bad=fs::read(f.0.join(FILE)).unwrap();let last=bad.len()-1;bad[last]^=1;
        atomic_replace(&f.0,&bad).unwrap();assert!(load(&f.0,CheckInterval::Weekly,t+2,false).is_none());
        let mut data=ProofData::from_inspection(&i,&s,t,false).unwrap();data.schema+=1;
        write_data(&f.0,&data).unwrap();assert!(load(&f.0,CheckInterval::Weekly,t+2,false).is_none());
        data.schema=SCHEMA;data.engine="f".repeat(64);write_data(&f.0,&data).unwrap();assert!(load(&f.0,CheckInterval::Weekly,t+2,false).is_none());
        atomic_replace(&f.0,b"revoked").unwrap();assert!(load(&f.0,CheckInterval::Weekly,t+2,false).is_none());
        invalidate(&f.0).unwrap();assert!(load(&f.0,CheckInterval::Weekly,t+2,false).is_none());
    }
    #[test]fn fast_receipt_io_timing_synthetic_only(){
        let f=Fixture::new();let i=inspection();let s="d".repeat(64);let t=now().unwrap()-1000;
        save(&f.0,&i,&s,t,false).unwrap();
        let mut elapsed=Vec::new();
        for n in 1..=7 {
            let start=std::time::Instant::now();
            let p=load(&f.0,CheckInterval::Weekly,t+n,false).unwrap();
            assert!(p.matches_signal(&s));
            record_observed(&f.0,&p,t+n).unwrap();
            elapsed.push(start.elapsed().as_micros());
        }
        elapsed.sort_unstable();
        println!("SYNTHETIC_PROOF_FAST_IO_MEDIAN_US={} trials=7 no_policy_calls=true",elapsed[3]);
    }
    #[test]fn refuse_nonfile_cache_and_never_remove_directory(){
        let f=Fixture::new();let p=f.0.join(FILE);fs::create_dir(&p).unwrap();
        let t=now().unwrap()-100;
        assert!(load(&f.0,CheckInterval::Weekly,t,false).is_none());
        assert!(invalidate(&f.0).is_err());assert!(p.is_dir());
        fs::remove_dir(&p).unwrap();
    }
    #[test]fn interval_pref_defaults_and_rejects_bad_values(){
        let f=Fixture::new();assert_eq!(load_interval(&f.0).unwrap(),CheckInterval::Weekly);
        save_interval(&f.0,CheckInterval::Daily).unwrap();assert_eq!(load_interval(&f.0).unwrap(),CheckInterval::Daily);
        save_interval(&f.0,CheckInterval::Startup).unwrap();assert_eq!(load_interval(&f.0).unwrap(),CheckInterval::Startup);
        fs::write(f.0.join(PREF),b"{\"version\":1,\"value\":\"invalid\"}").unwrap();assert!(load_interval(&f.0).is_err());
    }
}
