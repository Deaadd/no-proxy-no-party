//! Volatile display information only. Never a protection or proxy-route permit.
//! Read only exact candidate image paths in the current Windows session. One
//! native Toolhelp snapshot serves all rows. No script/WMI, command lines,
//! process memory, firewall, network requests or persisted process IDs.
use std::{collections::HashMap, ffi::{OsStr,OsString}, os::windows::ffi::{OsStrExt,OsStringExt}, path::{Path,PathBuf}, time::{Duration,Instant}};
use windows_sys::Win32::{
    Foundation::{CloseHandle,GetLastError,ERROR_NO_MORE_FILES,HANDLE,INVALID_HANDLE_VALUE},
    Globalization::CompareStringOrdinal,
    Storage::Packaging::Appx::{GetPackageFamilyName,GetStagedPackagePathByFullName},
    System::{Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,Process32FirstW,Process32NextW,PROCESSENTRY32W,TH32CS_SNAPPROCESS},RemoteDesktop::ProcessIdToSessionId,Threading::{GetCurrentProcessId,OpenProcess,QueryFullProcessImageNameW,PROCESS_QUERY_LIMITED_INFORMATION}},
    UI::WindowsAndMessaging::{FindWindowExW,GetWindowThreadProcessId,HWND_MESSAGE}
};
use crate::custom_apps::AppRegistry;

#[derive(Clone,Copy,Debug,Eq,PartialEq,serde::Serialize,Default)]
#[serde(rename_all="lowercase")]
pub enum RunningState{Running,Stopped,#[default] Unknown}

#[derive(Clone)]
enum Match { Image(PathBuf),Chat,Chrome{paths:Vec<PathBuf>,profile:PathBuf},Unavailable }
#[derive(Clone)]
struct Candidate{ id:String, image:OsString, kind:Match }
pub struct PresenceJob{revision:u64,targets:Vec<Candidate>}
pub struct Observation{revision:u64,rows:HashMap<String,RunningState>,at:Instant}
#[derive(Default)]
pub(crate) struct PresenceCache{
    pub revision:u64,
    rows:HashMap<String,RunningState>,
    seen:HashMap<String,Instant>,
    // A very recent accepted OS start may not have published a process/profile
    // window yet. Coalesce only duplicates of that launch; never call it Running
    // on that basis (including if it exited immediately).
    recent:HashMap<String,Instant>,
}
impl PresenceCache{
    pub fn catalog_changed(&mut self,registry:&AppRegistry,_fixture:bool){
        self.revision=self.revision.wrapping_add(1);
        let includes=|id:&str|registry.placements().iter().any(|r|r.id.as_str()==id);
        self.rows.retain(|id,_|includes(id));self.seen.retain(|id,_|includes(id));self.recent.retain(|id,_|includes(id));
    }
    pub fn observe_one(&mut self,id:&str,state:RunningState){
        // A foreground click may have raced an older off-lock sample.
        self.revision=self.revision.wrapping_add(1);
        if state==RunningState::Running{self.recent.remove(id);}
        self.rows.insert(id.into(),state);
        self.seen.insert(id.into(),Instant::now());
    }
    pub fn state(&self,id:&str,fixture:bool)->RunningState{
        if fixture{return self.rows.get(id).copied().unwrap_or(RunningState::Stopped);}
        if self.seen.get(id).is_none_or(|t|t.elapsed()>Duration::from_secs(8)){return RunningState::Unknown}
        self.rows.get(id).copied().unwrap_or_default()
    }
    pub fn started(&mut self,id:&str,fixture:bool){
        self.revision=self.revision.wrapping_add(1);
        self.recent.insert(id.into(),Instant::now());self.seen.insert(id.into(),Instant::now());
        self.rows.insert(id.into(),if fixture{RunningState::Running}else{RunningState::Unknown});
    }
    pub fn recent(&self,id:&str)->bool{self.recent.get(id).is_some_and(|t|t.elapsed()<Duration::from_secs(3))}
    pub fn accept(&mut self,obs:Observation)->bool{
        if obs.revision!=self.revision{return false}
        let changed=self.rows!=obs.rows || obs.rows.keys().any(|id|self.seen.get(id).is_none_or(|t|t.elapsed()>Duration::from_secs(8)));
        self.seen=obs.rows.keys().map(|id|(id.clone(),obs.at)).collect();self.rows=obs.rows;
        self.recent.retain(|id,t|self.rows.get(id)!=Some(&RunningState::Running)&&t.elapsed()<Duration::from_secs(3));changed
    }
}
fn wide(s:&OsStr)->Vec<u16>{s.encode_wide().chain(Some(0)).collect()}
fn equal(a:&OsStr,b:&OsStr)->bool{
    let a:Vec<_>=a.encode_wide().collect();let b:Vec<_>=b.encode_wide().collect();
    a.len()==b.len()&&(a.is_empty()||unsafe{CompareStringOrdinal(a.as_ptr(),a.len() as i32,b.as_ptr(),b.len() as i32,1)}==2)
}
fn norm(path:&Path)->OsString{
    let raw=path.as_os_str().encode_wide().collect::<Vec<_>>();
    let raw=raw.strip_prefix(&[92,92,63,92]).unwrap_or(&raw);
    OsString::from_wide(raw)
}
fn same_path(a:&Path,b:&Path)->bool{equal(&norm(a),&norm(b))}
fn local_dir()->Option<PathBuf>{std::env::var_os("LOCALAPPDATA").map(PathBuf::from).filter(|p|p.is_absolute())}
impl PresenceJob{
    pub(crate) fn new(revision:u64,apps:&AppRegistry,one:Option<&str>)->Self{
        let mut targets=Vec::new();
        for row in apps.placements(){
            let id=row.id.as_str();
            if one.is_some_and(|v|v!=id){continue;}
            let (image,kind)=match id{
                "chatgpt"=>(OsString::from("ChatGPT.exe"),Match::Chat),
                "antigravity"=>(OsString::from("Antigravity.exe"),local_dir().map(|d|Match::Image(d.join(r"Programs\Antigravity\Antigravity.exe"))).unwrap_or(Match::Unavailable)),
                "chrome"=>{
                    let paths=["ProgramW6432","ProgramFiles","ProgramFiles(x86)","LOCALAPPDATA"].iter().filter_map(std::env::var_os).map(PathBuf::from).filter(|d|d.is_absolute()).map(|d|d.join(r"Google\Chrome\Application\chrome.exe")).collect::<Vec<_>>();
                    (OsString::from("chrome.exe"),local_dir().filter(|_|!paths.is_empty()).map(|d|Match::Chrome{paths,profile:d.join(r"ProxyManager-v1\ChromeProxy")}).unwrap_or(Match::Unavailable))
                },
                _=>{let Some(app)=apps.custom(&row.id)else{continue};let path=PathBuf::from(&app.exe.path);let Some(name)=path.file_name()else{continue};(name.to_owned(),Match::Image(path))}
            };
            targets.push(Candidate{id:id.into(),image,kind});
        }
        Self{revision,targets}
    }
    pub fn run(self)->Observation{let rows=observe(&self.targets);Observation{revision:self.revision,rows,at:Instant::now()}}
    pub(crate) fn single(self,id:&str)->RunningState{self.run().rows.remove(id).unwrap_or_default()}
}
struct Owned(HANDLE);
impl Drop for Owned{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
fn session(pid:u32)->Option<u32>{let mut id=0;(unsafe{ProcessIdToSessionId(pid,&mut id)}!=0).then_some(id)}
fn process(pid:u32)->Option<Owned>{
    let h=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid)};(!h.is_null()).then(||Owned(h))
}
fn image_path(h:HANDLE)->Option<PathBuf>{
    let mut buffer=vec![0u16;32768];let mut len=buffer.len() as u32;
    if unsafe{QueryFullProcessImageNameW(h,0,buffer.as_mut_ptr(),&mut len)}==0 || len==0 || len as usize>buffer.len(){return None}
    Some(PathBuf::from(OsString::from_wide(&buffer[..len as usize])))
}
// Full-trust package EXEs may run without package identity on their process.
// In that case the OS's registered package location must match the exact EXE.
fn chat_image(h:HANDLE,path:&Path)->RunningState{
    let Some(app_dir)=path.parent()else{return RunningState::Unknown};
    if !app_dir.file_name().is_some_and(|s|equal(s,OsStr::new("app"))){return RunningState::Stopped}
    let mut family=[0u16;128];let mut n=family.len() as u32;
    if unsafe{GetPackageFamilyName(h,&mut n,family.as_mut_ptr())}==0 && n>0 && n as usize<=family.len(){
        return if equal(&OsString::from_wide(&family[..n as usize-1]),OsStr::new("OpenAI.Codex_2p2nqsd0c76g0")){RunningState::Running}else{RunningState::Stopped}
    }
    let Some(dir)=app_dir.parent() else{return RunningState::Unknown};
    let Some(full)=dir.file_name() else{return RunningState::Unknown};
    let name=full.to_string_lossy().to_ascii_lowercase();
    if !name.starts_with("openai.codex_")||!name.ends_with("__2p2nqsd0c76g0"){return RunningState::Stopped}
    let full=wide(full);let mut out=vec![0u16;32768];let mut size=out.len() as u32;
    if unsafe{GetStagedPackagePathByFullName(full.as_ptr(),&mut size,out.as_mut_ptr())}!=0||size==0||size as usize>out.len(){return RunningState::Unknown}
    let expected=PathBuf::from(OsString::from_wide(&out[..size as usize-1])).join(r"app\ChatGPT.exe");
    if same_path(path,&expected){RunningState::Running}else{RunningState::Stopped}
}
fn chrome_owner(profile:&Path)->Option<u32>{
    // Chromium's process singleton uses a message-only Chrome_MessageWindow
    // titled with the full user data directory. Never inspect browser URLs,
    // command lines, titles of ordinary windows, or another profile.
    let class=wide(OsStr::new("Chrome_MessageWindow"));let title=wide(profile.as_os_str());let mut pid=0;
    let hwnd=unsafe{FindWindowExW(HWND_MESSAGE,std::ptr::null_mut(),class.as_ptr(),title.as_ptr())};
    if hwnd.is_null(){return None}
    let tid=unsafe{GetWindowThreadProcessId(hwnd,&mut pid)};
    if tid==0||pid==0{Some(0)}else{Some(pid)}
}
fn fold(old:RunningState,next:RunningState)->RunningState{
    if old==RunningState::Running||next==RunningState::Running{RunningState::Running}
    else if old==RunningState::Unknown||next==RunningState::Unknown{RunningState::Unknown}else{RunningState::Stopped}
}
fn observe(targets:&[Candidate])->HashMap<String,RunningState>{
    let mut rows:HashMap<_,_>=targets.iter().map(|s|(s.id.clone(),RunningState::Stopped)).collect();
    let unknown=||targets.iter().map(|s|(s.id.clone(),RunningState::Unknown)).collect();
    if targets.is_empty(){return rows}
    let Some(ours)=session(unsafe{GetCurrentProcessId()})else{return unknown()};
    // Profile-specific lookup avoids opening every Chrome renderer.
    let chrome_pid=targets.iter().find_map(|s|match &s.kind{Match::Chrome{profile,..}=>Some(chrome_owner(profile)),_=>None}).flatten();
    for t in targets{if matches!(t.kind,Match::Unavailable)||matches!(t.kind,Match::Chrome{..})&&chrome_pid.is_some(){rows.insert(t.id.clone(),RunningState::Unknown);}}
    let snap=unsafe{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};
    if snap==INVALID_HANDLE_VALUE{return unknown()}
    let snap=Owned(snap);let mut entry=PROCESSENTRY32W::default();entry.dwSize=std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok=unsafe{Process32FirstW(snap.0,&mut entry)};
    let mut terminal=if ok==0{unsafe{GetLastError()}}else{0};
    // ASCII-normalized names are only a cheap prefilter; final image paths use
    // the OS ordinal comparison. Non-ASCII names use that comparison here too.
    let mut by_name:HashMap<String,Vec<&Candidate>>=HashMap::new();let mut unicode=Vec::new();
    for t in targets{let name=t.image.to_string_lossy();if name.is_ascii(){by_name.entry(name.to_ascii_lowercase()).or_default().push(t);}else{unicode.push(t);}}
    while ok!=0{
        let name=OsString::from_wide(&entry.szExeFile[..entry.szExeFile.iter().position(|v|*v==0).unwrap_or(entry.szExeFile.len())]);
        let name_str=name.to_string_lossy();
        let ascii=by_name.get(&name_str.to_ascii_lowercase()).into_iter().flatten().copied();
        let possible=ascii.chain(unicode.iter().copied().filter(|t|equal(&t.image,&name)))
            .filter(|t|rows.get(&t.id)!=Some(&RunningState::Running)&&!matches!(t.kind,Match::Unavailable)&&(!matches!(t.kind,Match::Chrome{..})||Some(entry.th32ProcessID)==chrome_pid)).collect::<Vec<_>>();
        if !possible.is_empty(){
            let own_session=session(entry.th32ProcessID);
            if own_session.is_none()||own_session==Some(ours){
                let proc=if own_session==Some(ours){process(entry.th32ProcessID)}else{None};
                let path=proc.as_ref().and_then(|h|image_path(h.0));
                for t in possible{
                    let res=match (&t.kind,&path,&proc){
                        (Match::Image(p),Some(actual),_)=>if same_path(p,actual){RunningState::Running}else{RunningState::Stopped},
                        (Match::Chat,Some(actual),Some(h))=>if actual.file_name().is_some_and(|n|equal(n,&t.image)){chat_image(h.0,actual)}else{RunningState::Unknown},
                        (Match::Chrome{paths,profile},Some(actual),_)=>if paths.iter().any(|p|same_path(p,actual)) && chrome_owner(profile)==Some(entry.th32ProcessID){RunningState::Running}else{RunningState::Unknown},
                        _=>RunningState::Unknown
                    };
                    if let Some(slot)=rows.get_mut(&t.id){*slot=fold(*slot,res);}
                }
            }
        }
        ok=unsafe{Process32NextW(snap.0,&mut entry)};
        if ok==0{terminal=unsafe{GetLastError()};}
    }
    if terminal!=ERROR_NO_MORE_FILES{for v in rows.values_mut(){if *v!=RunningState::Running{*v=RunningState::Unknown}}}
    rows
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn owned_test_child(){
        let Some(token)=std::env::var_os("PM_PRESENCE_CHILD_TOKEN")else{return};
        let until=Instant::now()+Duration::from_secs(12);let token=PathBuf::from(token);
        while Instant::now()<until&&!token.exists(){std::thread::sleep(Duration::from_millis(25));}
    }
    #[test]fn native_self_owned_child_same_leaf_elsewhere_and_exit(){
        // Only a copy of this test binary gets launched. The production reader
        // receives just its unique basename; no installed target is queried.
        let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let name=format!("npnp-presence-test-{}-{nonce}.exe",std::process::id());
        let dir=std::env::temp_dir().join(format!("npnp-presence-test-{nonce}"));std::fs::create_dir(&dir).unwrap();
        let exe=dir.join(&name);let other=dir.join("other").join(&name);let done=dir.join("finish");
        std::fs::copy(std::env::current_exe().unwrap(),&exe).unwrap();
        let targets=[Candidate{id:"a".into(),image:OsString::from(&name),kind:Match::Image(exe.clone())},
                     Candidate{id:"b".into(),image:OsString::from(&name),kind:Match::Image(other)}];
        let before=observe(&targets);assert_eq!(before["a"],RunningState::Stopped);
        let mut child=std::process::Command::new(&exe).args(["--exact","app_presence::tests::owned_test_child"])
            .env("PM_PRESENCE_CHILD_TOKEN",&done).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let sampled=observe(&targets);
        std::fs::write(&done,b"ok").unwrap();let success=child.wait().unwrap().success();
        let ended=observe(&targets);
        std::fs::remove_file(&exe).unwrap();std::fs::remove_file(&done).unwrap();std::fs::remove_dir(&dir).unwrap();
        assert!(success);assert_eq!(sampled["a"],RunningState::Running);assert_eq!(sampled["b"],RunningState::Stopped);
        assert_eq!(ended["a"],RunningState::Stopped);
    }
    #[test]fn chrome_profile_window_must_match_owner_exe_and_only_its_profile(){
        use windows_sys::Win32::UI::WindowsAndMessaging::{RegisterClassW,UnregisterClassW,CreateWindowExW,DestroyWindow,DefWindowProcW, WNDCLASSW};
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let h=unsafe{GetModuleHandleW(std::ptr::null())};let class=wide(OsStr::new("Chrome_MessageWindow"));
        let wc=WNDCLASSW{lpfnWndProc:Some(DefWindowProcW),hInstance:h,lpszClassName:class.as_ptr(),..Default::default()};
        let atom=unsafe{RegisterClassW(&wc)};assert_ne!(atom,0);
        let profile=std::env::temp_dir().join(format!("npnp-synthetic-chrome-{}",std::process::id()));
        let title=wide(profile.as_os_str());
        let w=unsafe{CreateWindowExW(0,class.as_ptr(),title.as_ptr(),0,0,0,0,0,HWND_MESSAGE,std::ptr::null_mut(),h,std::ptr::null())};
        assert!(!w.is_null());
        let exe=std::env::current_exe().unwrap();let name=exe.file_name().unwrap().to_owned();
        let candidates=[Candidate{id:"a".into(),image:name.clone(),kind:Match::Chrome{paths:vec![exe.clone()],profile:profile.clone()}},
                        Candidate{id:"b".into(),image:name.clone(),kind:Match::Chrome{paths:vec![exe.clone()],profile:profile.join("ordinary")}},
                        Candidate{id:"c".into(),image:name,kind:Match::Chrome{paths:vec![profile.join("fake.exe")],profile:profile.clone()}}];
        // Real jobs have exactly one Chrome row.
        let observed=candidates.iter().map(|t|observe(std::slice::from_ref(t))[&t.id]).collect::<Vec<_>>();
        unsafe{DestroyWindow(w);UnregisterClassW(class.as_ptr(),h);}
        assert_eq!(observed,vec![RunningState::Running,RunningState::Stopped,RunningState::Unknown]);
        assert_eq!(observe(&candidates[..1])["a"],RunningState::Stopped);
    }
    #[test]fn exact_windows_paths_not_just_filenames(){
        assert!(same_path(Path::new(r"\\?\C:\Apps\Ядро.exe"),Path::new(r"c:\apps\ядро.EXE")));
        assert!(!same_path(Path::new(r"D:\Other\A.exe"),Path::new(r"C:\Apps\A.exe")));
    }
    #[test]fn mixed_inaccessible_hidden_processes_do_not_prove_absence(){
        assert_eq!(fold(RunningState::Unknown,RunningState::Stopped),RunningState::Unknown);
        assert_eq!(fold(RunningState::Unknown,RunningState::Running),RunningState::Running);
    }
    #[test]fn old_observation_cannot_undo_launch_or_persist_between_sessions(){
        let mut c=PresenceCache::default();
        c.started("chrome",true);assert_eq!(c.state("chrome",true),RunningState::Running);
        assert!(!c.accept(Observation{revision:0,at:Instant::now(),rows:HashMap::new()}));
        assert!(c.accept(Observation{revision:1,at:Instant::now(),rows:HashMap::from([("chrome".into(),RunningState::Stopped)])}));
        assert_eq!(c.state("chrome",false),RunningState::Stopped);
        c.seen.insert("chrome".into(),Instant::now()-Duration::from_secs(10));assert_eq!(c.state("chrome",false),RunningState::Unknown);
    }
}
