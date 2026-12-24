#![cfg_attr(not(debug_assertions),windows_subsystem = "windows")]
use proxy_manager_core::{controller::Controller,model::{Snapshot,ProxyProfile,Target},platform,gateway,SafeResult,protection_cache::{self,CheckInterval}};
use std::sync::{Arc,Mutex,atomic::{AtomicBool,AtomicU64,Ordering}};
use proxy_manager_core::{custom_apps::AppId,preferences::{self,CloseBehavior,StartupMode},history::HistoryKind,help,help_en,locale::Language};
use tauri::{Manager,AppHandle,State,WebviewUrl,WebviewWindowBuilder,WindowEvent};
#[derive(Clone)]
struct ManagerCore {
    core:Arc<Mutex<Controller>>, snapshot:Arc<Mutex<Snapshot>>,
    closing:Arc<AtomicBool>,pending_disconnect:Arc<AtomicU64>,cancel_measurement:Arc<AtomicBool>,
    language:Arc<Mutex<Language>>,
    prefs_root:Option<std::path::PathBuf>,window_size:Arc<Mutex<String>>,close_behavior:Arc<Mutex<CloseBehavior>>,close_prompt_pending:Arc<AtomicBool>,close_prompt_ack:Arc<AtomicBool>,close_prompt_id:Arc<AtomicU64>,close_fallback_active:Arc<AtomicBool>,
}
impl ManagerCore {
    fn new(fixture:bool)->SafeResult<Self>{
        #[cfg(debug_assertions)] let c=if fixture{Controller::fixture()}else{Controller::new()?};
        #[cfg(not(debug_assertions))] let c={let _=fixture;Controller::new()?};
        let mut c=c;let prefs_root=if fixture{None}else{Some(proxy_manager_core::model::data_root()?)};
        let close=match prefs_root.as_ref().map(|p|preferences::load_close_preference(p)).transpose(){Ok(v)=>v.unwrap_or_default(),Err(e)=>{if !c.state.has_error{c.fail(&e);}CloseBehavior::Unset}};
        let window_size=match prefs_root.as_ref().map(|p|preferences::load_window_size(p)).transpose(){
            Ok(s)=>s.unwrap_or_else(||"normal".into()),
            Err(e)=>{if !c.state.has_error{c.fail(&e);}"normal".into()}
        };
        let language=match prefs_root.as_ref().map(|p|preferences::load_language(p)).transpose(){
            Ok(v)=>v.unwrap_or_default(),Err(_)=>Language::Ru
        };
        c.state.language=language;
        let mut s=c.snapshot();
        if !fixture{s.status.busy=true;} // prevent a browser click from racing the initial inspection
        Ok(Self{language:Arc::new(Mutex::new(language)),core:Arc::new(Mutex::new(c)),snapshot:Arc::new(Mutex::new(s)),closing:Arc::new(AtomicBool::new(false)),pending_disconnect:Arc::new(AtomicU64::new(0)),cancel_measurement:Arc::new(AtomicBool::new(false)),prefs_root,window_size:Arc::new(Mutex::new(window_size)),close_behavior:Arc::new(Mutex::new(close)),close_prompt_pending:Arc::new(AtomicBool::new(false)),close_prompt_ack:Arc::new(AtomicBool::new(false)),close_prompt_id:Arc::new(AtomicU64::new(0)),close_fallback_active:Arc::new(AtomicBool::new(false))})
    }
    fn language(&self)->Language{*self.language.lock().unwrap_or_else(|e|e.into_inner())}
    fn persist_language(&self,language:Language)->SafeResult<()>{
        let mut pref=self.language.lock().map_err(|_|"Настройка языка недоступна.".to_owned())?;
        if let Some(root)=&self.prefs_root{preferences::save_language(root,language)?;}
        *pref=language;Ok(())
    }
    fn get(&self)->SafeResult<Snapshot>{
        let mut s=self.snapshot.lock().map(|s|s.clone()).map_err(|_|"Состояние недоступно.".to_string())?;
        // During an operation the Controller mutex stays locked. Read only the verifier's
        // small live progress record; never refresh Windows rules from a UI status poll.
        // This progress belongs to startup or an explicitly requested operation.
        // Nothing here persists a busy flag or starts a policy check.
        s.status.protection_progress=platform::firewall_progress();
        s.status.protection_background=false;
        s.status.busy |= s.status.protection_progress.is_some();
        s.status.close_behavior=*self.close_behavior.lock().map_err(|_|"Настройка закрытия недоступна.".to_string())?;
        s.status.close_prompt_pending=self.close_prompt_pending.load(Ordering::Acquire)&&!self.close_fallback_active.load(Ordering::Acquire);self.language().apply(&mut s);Ok(s)
    }
    fn persist_close(&self,behavior:CloseBehavior)->SafeResult<()>{
        if let Some(root)=&self.prefs_root{preferences::save_close_preference(root,behavior)?;}Ok(())
    }
    fn clear_close_request(&self){
        self.close_prompt_pending.store(false,Ordering::Release);self.close_prompt_ack.store(false,Ordering::Release);
        self.close_fallback_active.store(false,Ordering::Release);
    }
    fn change_close(&self,behavior:CloseBehavior)->SafeResult<Snapshot>{
        if self.closing.load(Ordering::Acquire){return Err("Программа закрывается.".into());}
        {let mut mode=self.close_behavior.lock().map_err(|_|"Настройка закрытия недоступна.")?;
        if self.close_fallback_active.load(Ordering::Acquire){return Err("Дождитесь завершения текущей операции.".into());}
        self.persist_close(behavior)?;*mode=behavior;self.clear_close_request();}
        self.get()
    }
    fn begin_close(&self)->(CloseBehavior,Option<u64>){
        let guard=self.close_behavior.lock().unwrap_or_else(|e|e.into_inner());let mode=*guard;
        if self.closing.load(Ordering::Acquire){return (CloseBehavior::Unset,None);}
        if mode!=CloseBehavior::Unset{return (mode,None);}
        if self.close_prompt_pending.swap(true,Ordering::AcqRel){return (mode,None);}
        self.close_prompt_ack.store(false,Ordering::Release);
        self.close_fallback_active.store(false,Ordering::Release);
        let id=self.close_prompt_id.fetch_add(1,Ordering::AcqRel).wrapping_add(1);(mode,Some(id))
    }
    fn ack_close(&self)->SafeResult<Snapshot>{
        {let _mode=self.close_behavior.lock().map_err(|_|"Настройка закрытия недоступна.")?;
        if self.close_prompt_pending.load(Ordering::Acquire)&&!self.close_fallback_active.load(Ordering::Acquire){self.close_prompt_ack.store(true,Ordering::Release);}}
        self.get()
    }
    fn claim_fallback(&self,id:u64)->bool{
        let Ok(_mode)=self.close_behavior.lock()else{return false;};
        if self.closing.load(Ordering::Acquire)||!self.close_prompt_pending.load(Ordering::Acquire)||self.close_prompt_ack.load(Ordering::Acquire)||self.close_prompt_id.load(Ordering::Acquire)!=id{return false;}
        !self.close_fallback_active.swap(true,Ordering::AcqRel)
    }
    fn finish_fallback(&self,id:u64)->bool{
        let Ok(_mode)=self.close_behavior.lock()else{return false;};
        if self.closing.load(Ordering::Acquire)||!self.close_prompt_pending.load(Ordering::Acquire)||!self.close_fallback_active.load(Ordering::Acquire)||self.close_prompt_id.load(Ordering::Acquire)!=id{return false;}
        self.clear_close_request();true
    }
    fn choose_close(&self,action:&str,remember:bool)->SafeResult<Option<CloseBehavior>>{
        let mut mode=self.close_behavior.lock().map_err(|_|"Настройка закрытия недоступна.")?;
        if self.closing.load(Ordering::Acquire)||!self.close_prompt_pending.load(Ordering::Acquire)||self.close_fallback_active.load(Ordering::Acquire){return Err("Запрос закрытия больше не активен.".into());}
        if action=="cancel"{self.clear_close_request();return Ok(None);}
        let selected=CloseBehavior::parse(action)?;
        if selected==CloseBehavior::Unset{return Err("Недопустимый режим закрытия.".into());}
        // One-time actions never overwrite Ask. Save before acting; a failed write cannot quit.
        if remember{self.persist_close(selected)?;*mode=selected;}
        self.clear_close_request();Ok(Some(selected))
    }
    fn update(&self,s:Snapshot){if let Ok(mut view)=self.snapshot.lock(){*view=s;}}
    fn run<F>(&self,f:F)->SafeResult<Snapshot> where F:FnOnce(&mut Controller)->SafeResult<()> {
        if self.closing.load(Ordering::Acquire){return Err("Программа закрывается.".into());}
        let c=self.core.try_lock().map_err(|_|"Подождите завершения текущей операции.".to_string())?;
        if self.pending_disconnect.load(Ordering::Acquire)!=0{return Err("Прокси отключается.".into());}
        self.run_locked(c,f)
    }
    fn run_wait<F>(&self,f:F)->SafeResult<Snapshot> where F:FnOnce(&mut Controller)->SafeResult<()> {
        let c=self.core.lock().map_err(|_|"Состояние недоступно.".to_string())?;
        if self.pending_disconnect.load(Ordering::Acquire)!=0{return Err("Прокси отключается.".into());}
        self.run_locked(c,f)
    }
    fn run_locked<F>(&self,mut c:std::sync::MutexGuard<'_,Controller>,f:F)->SafeResult<Snapshot> where F:FnOnce(&mut Controller)->SafeResult<()> {
        if self.closing.load(Ordering::Acquire){return Err("Программа закрывается.".into());}
        c.state.language=self.language();c.state.busy=true;self.update(c.snapshot());
        let result=f(&mut c);
        c.state.busy=false;if let Err(ref e)=result{c.fail(e);}
        let s=c.snapshot();self.update(s);result.and_then(|_|self.get())
    }
    fn stop_blocking(&self){self.closing.store(true,Ordering::Release);self.close_prompt_pending.store(false,Ordering::Release);self.cancel_measurement.store(true,Ordering::Release);if let Ok(mut c)=self.core.lock(){let _=c.disconnect();self.update(c.snapshot());}}
    fn finish_disconnect(&self)->SafeResult<Snapshot>{
        let result=(||{let mut c=self.core.lock().map_err(|_|"Состояние недоступно.".to_string())?;
            c.disconnect()?;self.update(c.snapshot());self.get()})();
        self.pending_disconnect.fetch_sub(1,Ordering::AcqRel);result
    }
    fn monitor(&self,app:AppHandle){
        let core=self.clone();let present_app=app.clone();
        std::thread::spawn(move||{
            while !core.closing.load(Ordering::Acquire){
                // One lightweight current-session process snapshot while the
                // application menu is visible. No PowerShell or firewall reads.
                if present_app.get_webview_window("main").and_then(|w|w.is_visible().ok())==Some(true){
                    let plan=core.core.try_lock().ok().and_then(|c|c.plan_app_presence());
                    if let Some(plan)=plan{
                        let observation=plan.run();
                        if let Ok(mut c)=core.core.try_lock(){if c.accept_app_presence(observation){core.update(c.snapshot());}}
                    }
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        });
        // Only one probe worker. Its socket/TLS calls do not hold Controller or
        // the scheduler: cancellation, ownership checks and the absolute recovery deadline
        // still run when a peer is slow. The ticket never owns the engine or its job.
        let (send,recv)=std::sync::mpsc::sync_channel::<proxy_manager_core::controller::HealthJob>(1);
        let occupied=Arc::new(AtomicBool::new(false));
        let running=occupied.clone();let worker=self.clone();
        std::thread::spawn(move||{
            for job in recv{
                if worker.closing.load(Ordering::Acquire){break;}
                if worker.pending_disconnect.load(Ordering::Acquire)==0{
                    let (key,result)=job.run();
                    if let Ok(mut c)=worker.core.lock(){
                        if worker.pending_disconnect.load(Ordering::Acquire)==0 && !worker.closing.load(Ordering::Acquire){
                            c.accept_gateway_health(key,result);worker.update(c.snapshot());
                        }
                    }
                }
                running.store(false,Ordering::Release);
            }
        });
        let health=self.clone();
        std::thread::spawn(move||{
            while !health.closing.load(Ordering::Acquire){
                std::thread::sleep(std::time::Duration::from_secs(1));
                if health.pending_disconnect.load(Ordering::Acquire)!=0 || health.closing.load(Ordering::Acquire){continue;}
                let job=if let Ok(mut c)=health.core.try_lock(){
                    let job=c.plan_gateway_health_if(!occupied.load(Ordering::Acquire));health.update(c.snapshot());job
                }else{None};
                if let Some(job)=job{
                    occupied.store(true,Ordering::Release);
                    if send.send(job).is_err(){break;}
                }
            }
        });
        let core=self.clone();
        std::thread::spawn(move||{
            // Tray tooltip only. No policy scheduler or inventory task.
            let mut last=String::new();
            while !core.closing.load(Ordering::Acquire){
                std::thread::sleep(std::time::Duration::from_secs(2));
                if let Ok(s)=core.get(){
                    let lang=s.status.language;let label=if s.status.fixture{"No Proxy, No Party · fixture"}else if s.status.recovering{lang.pick("No Proxy, No Party · восстановление","No Proxy, No Party · reconnecting")}else if s.status.has_error{lang.pick("No Proxy, No Party · ошибка","No Proxy, No Party · error")}else if s.status.connected{lang.pick("No Proxy, No Party · подключен","No Proxy, No Party · connected")}else{lang.pick("No Proxy, No Party · выключен","No Proxy, No Party · off")};
                    if label!=last{if let Some(tray)=app.tray_by_id("proxy-manager-tray"){let _=tray.set_tooltip(Some(label));}last=label.into();}
                }
            }
        });
    }
}
fn initialize_and_launch(c:&mut Controller,initial:Option<AppId>)->SafeResult<()>{
    let protection=c.initialize_protection();
    c.initialize_custom_apps();
    protection?;
    if let Some(t)=initial{c.launch_app_id(&t)?;}
    Ok(())
}
fn ordinary_primary_launch(args:&[String])->bool{args.is_empty() || args==["--tray"] || args==["--startup-window"]}
fn start_primary(c:&mut Controller,initial:Option<AppId>,normal_start:bool,may_connect:impl FnOnce()->bool)->SafeResult<()>{
    let shortcut=initial.is_some();
    initialize_and_launch(c,initial)?;
    if normal_start && !shortcut && may_connect(){c.auto_connect_on_startup_once()?;}
    Ok(())
}
#[cfg(all(test,debug_assertions))]
#[test]
fn startup_auto_connect_is_opt_in_once_and_only_for_ordinary_primary(){
    fn profile()->ProxyProfile{ProxyProfile{host:"proxy.example.test".into(),port:8080,..ProxyProfile::default()}}
    fn prepared()->Controller{let mut c=Controller::fixture();c.profile=profile();c}
    assert!(ordinary_primary_launch(&[]));
    for args in [vec!["--tray"],vec!["--startup-window"]]{assert!(ordinary_primary_launch(&args.into_iter().map(String::from).collect::<Vec<_>>()));}
    for args in [vec!["--launch","chatgpt"],vec!["--tray","--whatever"],vec!["--cleanup"],vec!["--fixture-ui"]]{assert!(!ordinary_primary_launch(&args.into_iter().map(String::from).collect::<Vec<_>>()));}
    let mut normal=prepared();assert!(!normal.state.auto_connect && !normal.state.autostart);
    start_primary(&mut normal,None,true,||true).unwrap();assert!(!normal.state.connected);
    normal.set_auto_connect(true).unwrap();assert!(!normal.state.connected && !normal.state.autostart);
    normal.auto_connect_on_startup_once().unwrap();assert!(!normal.state.connected);
    let mut yes=prepared();yes.set_auto_connect(true).unwrap();
    start_primary(&mut yes,None,true,||true).unwrap();assert!(yes.state.connected && !yes.state.autostart);
    yes.set_auto_connect(false).unwrap();assert!(yes.state.connected);
    yes.disconnect().unwrap();yes.set_auto_connect(true).unwrap();yes.auto_connect_on_startup_once().unwrap();assert!(!yes.state.connected);
    let mut closing=prepared();closing.set_auto_connect(true).unwrap();start_primary(&mut closing,None,true,||false).unwrap();assert!(!closing.state.connected);
    let mut special=prepared();special.set_auto_connect(true).unwrap();start_primary(&mut special,None,false,||true).unwrap();assert!(!special.state.connected);
    let mut early=prepared();early.set_auto_connect(true).unwrap();assert!(early.auto_connect_on_startup_once().is_err());assert!(!early.state.connected);
    let mut bad=Controller::fixture();bad.set_auto_connect(true).unwrap();assert!(start_primary(&mut bad,None,true,||true).is_err());assert!(!bad.state.connected);
    bad.profile=profile();bad.auto_connect_on_startup_once().unwrap();assert!(!bad.state.connected);
}
#[cfg(all(test,debug_assertions))]
#[test]
fn startup_normal_and_shortcut_use_same_guard(){
    let core=ManagerCore::new(true).unwrap();
    let normal=core.run_wait(|c|initialize_and_launch(c,None)).unwrap();
    assert!(normal.status.protection_checked_at.is_some());
    let refused=core.run_wait(|c|initialize_and_launch(c,Some(AppId::from_builtin(Target::Chatgpt))));
    assert!(refused.is_err());
    let ready=core.run_wait(|c|{
        c.setup()?;
        c.save(ProxyProfile{host:"proxy.example.test".into(),port:8080,..ProxyProfile::default()})?;
        initialize_and_launch(c,Some(AppId::from_builtin(Target::Chatgpt)))
    }).unwrap();
    assert!(ready.status.connected && ready.status.protection_session_ready);
}
#[cfg(all(test,debug_assertions))]
#[test]
fn requested_disconnect_is_not_rejected_as_busy_and_cancels_the_session(){
    let core=ManagerCore::new(true).unwrap();
    core.run_wait(|c|{
        c.setup()?;
        c.save(ProxyProfile{host:"proxy.example.test".into(),port:8080,..ProxyProfile::default()})?;
        c.connect()
    }).unwrap();
    let guard=core.core.lock().unwrap();
    core.pending_disconnect.fetch_add(1,Ordering::AcqRel);
    let queued=core.clone();let join=std::thread::spawn(move||queued.finish_disconnect());
    drop(guard);
    let state=join.join().unwrap().unwrap().status;
    assert!(!state.connected && !state.recovering);
    assert_eq!(core.pending_disconnect.load(Ordering::Acquire),0);
}


#[cfg(all(test,debug_assertions))]
#[test]
fn custom_shortcut_dispatch_uses_stable_id_and_ignores_visibility(){
    let core=ManagerCore::new(true).unwrap();
    core.run_wait(|c|{
        c.setup()?;
        c.save(ProxyProfile{host:"proxy.example.test".into(),port:8080,..ProxyProfile::default()})?;
        c.register_custom_app("proxy".into(),false,None,0)
    }).unwrap();
    let snap=core.get().unwrap();let row=&snap.custom_apps[0];
    assert!(!row.visible && row.protection_state=="unprotected");
    let id=row.id.clone();
    let arg=launch_arg(&["--launch".into(),id.clone()]).unwrap();
    assert!(launch_arg(&["--launch".into(),"C:\\bad.exe".into()]).is_none());
    let after=core.run_wait(|c|initialize_and_launch(c,Some(arg))).unwrap();
    assert!(after.status.connected);
    core.run_wait(|c|{c.disconnect()?;c.remove_custom_app(id.clone(),0)}).unwrap();
    let arg=launch_arg(&["--launch".into(),id]).unwrap();
    assert!(core.run_wait(|c|initialize_and_launch(c,Some(arg))).is_err());
}

fn present<T>(language:Language,result:SafeResult<T>)->SafeResult<T>{result.map_err(|e|language.public_error(&e).to_owned())}
async fn task<F>(state:ManagerCore,f:F)->SafeResult<Snapshot> where F:FnOnce(&mut Controller)->SafeResult<()>+Send+'static{
    let language=state.language();present(language,tauri::async_runtime::spawn_blocking(move||state.run(f)).await.map_err(|_|"Операция прервана.".to_string()).and_then(|r|r))
}
#[tauri::command] fn get_state(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{present(state.language(),state.get())}
#[tauri::command] async fn save_profile(state:State<'_,ManagerCore>,profile:ProxyProfile)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.save(profile)).await}
#[tauri::command] async fn connect(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),Controller::connect).await}
#[tauri::command] async fn disconnect(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{
    let manager=state.inner().clone();manager.pending_disconnect.fetch_add(1,Ordering::AcqRel);
    present(state.language(),tauri::async_runtime::spawn_blocking(move||manager.finish_disconnect()).await.map_err(|_|"Операция прервана.".to_string()).and_then(|r|r))
}
#[tauri::command] async fn test_proxy(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),|c|{let r=c.test();c.record_history(HistoryKind::Diagnostic,&r);r}).await}
#[tauri::command] async fn check_connection_info(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),|c|{let r=c.check_connection_info();c.record_history(HistoryKind::Geo,&r);r}).await}
#[tauri::command] async fn create_profile(state:State<'_,ManagerCore>,name:String)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.create_profile(name)).await}
#[tauri::command] async fn select_profile(state:State<'_,ManagerCore>,id:String)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.select_profile(id)).await}
#[tauri::command] async fn rename_profile(state:State<'_,ManagerCore>,id:String,name:String)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.rename_profile(id,name)).await}
#[tauri::command] async fn delete_profile(state:State<'_,ManagerCore>,id:String)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.delete_profile(id)).await}
#[tauri::command] async fn set_auto_connect(state:State<'_,ManagerCore>,enabled:bool)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.set_auto_connect(enabled)).await}
#[tauri::command] async fn set_autostart(state:State<'_,ManagerCore>,enabled:bool)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.set_autostart(enabled)).await}
#[tauri::command] async fn speed_test(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{let cancel=state.cancel_measurement.clone();task(state.inner().clone(),move|c|{cancel.store(false,Ordering::Release);let r=c.speed_test(&cancel);c.record_history(HistoryKind::Speed,&r);r}).await}
#[tauri::command] fn cancel_speed_test(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{state.cancel_measurement.store(true,Ordering::Release);present(state.language(),state.get())}
#[tauri::command] async fn compare_profiles(state:State<'_,ManagerCore>,include_speed:bool)->SafeResult<Snapshot>{let cancel=state.cancel_measurement.clone();task(state.inner().clone(),move|c|{cancel.store(false,Ordering::Release);let r=c.compare_profiles(include_speed,&cancel);c.record_history(HistoryKind::Compare,&r);r}).await}
#[tauri::command] async fn verify_protection(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),|c|{let r=c.verify_protection();c.record_history(HistoryKind::Protection,&r);r}).await}
#[tauri::command] async fn export_profiles(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),Controller::export_profiles).await}
#[tauri::command] async fn import_profiles(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),Controller::import_profiles).await}
#[tauri::command] async fn setup_protection(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),Controller::setup).await}
#[tauri::command] async fn launch_app(state:State<'_,ManagerCore>,target:String)->SafeResult<Snapshot>{let t=present(state.language(),Target::parse(&target))?;task(state.inner().clone(),move|c|c.launch(t)).await}
#[tauri::command] async fn create_shortcut(window:tauri::WebviewWindow,state:State<'_,ManagerCore>,target:String)->SafeResult<Snapshot>{
    let t=present(state.language(),Target::parse(&target))?;
    let parent=window.hwnd().map_err(|_|state.language().pick("Окно приложения недоступно.","The application window is unavailable.").to_string())?.0 as isize;
    task(state.inner().clone(),move|c|c.shortcut_with_parent(t,parent)).await
}

#[tauri::command] async fn set_app_visibility(state:State<'_,ManagerCore>,id:String,visible:bool)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.set_app_visibility(id,visible)).await}
#[tauri::command] async fn move_app(state:State<'_,ManagerCore>,id:String,direction:String)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.move_app(id,direction)).await}
#[tauri::command] async fn register_custom_app(window:tauri::WebviewWindow,state:State<'_,ManagerCore>,mode:String,visible:bool,action:Option<String>)->SafeResult<Snapshot>{
    let parent=window.hwnd().map_err(|_|state.language().pick("Окно приложения недоступно.","The application window is unavailable.").to_string())?.0 as isize;
    task(state.inner().clone(),move|c|c.register_custom_app(mode,visible,action,parent)).await
}
#[tauri::command] async fn set_custom_app_mode(window:tauri::WebviewWindow,state:State<'_,ManagerCore>,id:String,mode:String)->SafeResult<Snapshot>{
    let parent=window.hwnd().map_err(|_|state.language().pick("Окно приложения недоступно.","The application window is unavailable.").to_string())?.0 as isize;
    task(state.inner().clone(),move|c|c.set_custom_app_mode(id,mode,parent)).await
}
#[tauri::command] async fn configure_custom_app(window:tauri::WebviewWindow,state:State<'_,ManagerCore>,id:String)->SafeResult<Snapshot>{
    let parent=window.hwnd().map_err(|_|state.language().pick("Окно приложения недоступно.","The application window is unavailable.").to_string())?.0 as isize;
    task(state.inner().clone(),move|c|c.configure_custom_app(id,parent)).await
}
#[tauri::command] async fn rebind_custom_app(state:State<'_,ManagerCore>,id:String,confirmed:bool)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.rebind_custom_app(id,confirmed)).await}
#[tauri::command] async fn verify_custom_app(state:State<'_,ManagerCore>,id:String)->SafeResult<Snapshot>{task(state.inner().clone(),move|c|c.verify_custom_app(id)).await}
#[tauri::command] async fn remove_custom_app(window:tauri::WebviewWindow,state:State<'_,ManagerCore>,id:String)->SafeResult<Snapshot>{
    let parent=window.hwnd().map_err(|_|state.language().pick("Окно приложения недоступно.","The application window is unavailable.").to_string())?.0 as isize;
    task(state.inner().clone(),move|c|c.remove_custom_app(id,parent)).await
}
#[tauri::command] async fn launch_custom_app(state:State<'_,ManagerCore>,id:String)->SafeResult<Snapshot>{
    let id=present(state.language(),AppId::parse(&id))?;
    if !id.is_custom(){return Err(state.language().pick("Недопустимый идентификатор приложения.","Invalid app ID.").into());}
    task(state.inner().clone(),move|c|c.launch_app_id(&id)).await
}
#[tauri::command] async fn create_custom_app_shortcut(window:tauri::WebviewWindow,state:State<'_,ManagerCore>,id:String)->SafeResult<Snapshot>{
    let app=present(state.language(),AppId::parse(&id))?;
    if !app.is_custom(){return Err(state.language().pick("Недопустимый идентификатор приложения.","Invalid app ID.").into());}
    let parent=window.hwnd().map_err(|_|state.language().pick("Окно приложения недоступно.","The application window is unavailable.").to_string())?.0 as isize;
    task(state.inner().clone(),move|c|c.custom_shortcut_with_parent(id,parent)).await
}
#[tauri::command] fn get_help(state:State<'_,ManagerCore>)->Vec<help::HelpArticle>{if state.language()==Language::En{help_en::articles()}else{help::articles()}}
#[tauri::command] fn set_language(app:AppHandle,state:State<'_,ManagerCore>,language:String)->SafeResult<Snapshot>{
    let old=state.language();
    let new=Language::parse(&language).map_err(|_|old.pick("Выберите русский или английский язык.","Choose Russian or English.").to_owned())?;
    if let Some(items)=app.try_state::<TrayLabels>(){items.apply(new).map_err(|_|old.pick("Не удалось обновить меню трея.","Could not update the tray menu.").to_owned())?;}
    if let Err(e)=state.persist_language(new){
        if let Some(items)=app.try_state::<TrayLabels>(){let _=items.apply(old);}
        return Err(old.public_error(&e).into());
    }
    state.get().map_err(|e|new.public_error(&e).to_owned())
}
#[tauri::command] async fn adopt_protection(window:tauri::WebviewWindow,state:State<'_,ManagerCore>,profile_id:String)->SafeResult<Snapshot>{
    let parent=window.hwnd().map_err(|_|state.language().pick("Окно приложения недоступно.","The application window is unavailable.").to_string())?.0 as isize;
    task(state.inner().clone(),move |c|c.adopt_from_window(&profile_id,parent)).await
}
#[tauri::command] async fn check_legacy_migration(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),Controller::check_legacy_migration).await}
#[tauri::command] async fn clear_history(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{task(state.inner().clone(),Controller::clear_history).await}
#[tauri::command] async fn set_protection_check_interval(state:State<'_,ManagerCore>,interval:String)->SafeResult<Snapshot>{let interval=present(state.language(),CheckInterval::parse(&interval))?;task(state.inner().clone(),move|c|c.set_protection_check_interval(interval)).await}
#[tauri::command] async fn set_autostart_mode(state:State<'_,ManagerCore>,mode:String)->SafeResult<Snapshot>{let mode=present(state.language(),StartupMode::parse(&mode))?;task(state.inner().clone(),move|c|c.set_autostart_mode(mode)).await}
#[tauri::command] fn set_close_behavior(state:State<'_,ManagerCore>,behavior:String)->SafeResult<Snapshot>{present(state.language(),state.change_close(present(state.language(),CloseBehavior::parse(&behavior))?))}
#[tauri::command] fn ack_close_prompt(state:State<'_,ManagerCore>)->SafeResult<Snapshot>{present(state.language(),state.ack_close())}
fn window_dimensions(size:&str,monitor:Option<tauri::Monitor>)->(f64,f64){
    let (w,h):(f64,f64)=match size{"compact"=>(440.,600.),"wide"=>(900.,540.),_=>(560.,720.)};
    let Some(m)=monitor else{return (w,h)};
    let area=m.work_area().size;
    (w.min((area.width as f64/m.scale_factor()-4.).max(1.)),h.min((area.height as f64/m.scale_factor()-42.).max(1.)))
}
#[tauri::command] fn get_window_size(state:State<'_,ManagerCore>)->SafeResult<String>{state.window_size.lock().map(|s|s.clone()).map_err(|_|state.language().pick("Размер окна недоступен.","Window size is unavailable.").into())}
#[tauri::command] fn set_window_size(app:AppHandle,state:State<'_,ManagerCore>,size:String)->SafeResult<String>{
    if !["compact","normal","wide"].contains(&size.as_str()){return Err(state.language().pick("Выберите доступный размер окна.","Choose an available window size.").into());}
    let mut previous=state.window_size.lock().map_err(|_|state.language().pick("Размер окна недоступен.","Window size is unavailable."))?;
    let window=app.get_webview_window("main").ok_or(state.language().pick("Окно недоступно.","The window is unavailable."))?;
    let monitor=window.current_monitor().map_err(|_|state.language().pick("Монитор недоступен.","The display is unavailable."))?;
    let apply=|name:&str|->SafeResult<()>{
        let (w,h)=window_dimensions(name,monitor.clone());
        window.set_size(tauri::LogicalSize::new(w,h)).map_err(|_|state.language().pick("Не удалось изменить размер окна.","Could not resize the window."))?;
        window.center().map_err(|_|state.language().pick("Не удалось разместить окно.","Could not position the window.").into())
    };
    if let Err(e)=apply(&size).and_then(|_|match &state.prefs_root{
        Some(root)=>preferences::save_window_size(root,&size),None=>Ok(())
    }){let _=apply(&previous);return Err(state.language().pick(&e,"Could not save or apply this window size.").to_string());}
    *previous=size.clone();
    Ok(size)
}
#[tauri::command] fn resolve_close(app:AppHandle,state:State<'_,ManagerCore>,action:String,remember:Option<bool>)->SafeResult<Snapshot>{
    match present(state.language(),state.choose_close(&action,remember.unwrap_or(false)))?{Some(CloseBehavior::Tray)=>{if let Some(w)=app.get_webview_window("main"){present(state.language(),w.hide().map_err(|_|"Не удалось скрыть окно.".to_string()))?;}},Some(CloseBehavior::Exit)=>request_exit(&app),_=>{}}
    present(state.language(),state.get())
}
#[tauri::command] async fn exit_app(app:AppHandle,state:State<'_,ManagerCore>)->SafeResult<Snapshot>{
    let core=state.inner().clone();let s=tauri::async_runtime::spawn_blocking(move||{core.stop_blocking();core.get()}).await.map_err(|_|"Операция прервана.".to_string())??;
    app.exit(0);Ok(s)
}
fn launch_arg(args:&[String])->Option<AppId>{if args.len()==2&&args[0]=="--launch"{AppId::parse(&args[1]).ok()}else{None}}
fn dispatch(app:&AppHandle,t:Option<AppId>){
    if let Some(window)=app.get_webview_window("main"){let _=window.show();let _=window.unminimize();let _=window.set_focus();}
    if let Some(t)=t{
        if let Some(state)=app.try_state::<ManagerCore>(){
            let core=state.inner().clone();tauri::async_runtime::spawn_blocking(move||{let _=core.run_wait(|c|initialize_and_launch(c,Some(t)));});
        }
    }
}
fn request_exit(app:&AppHandle){
    let state=app.try_state::<ManagerCore>().map(|s|s.inner().clone());
    let handle=app.clone();
    if let Some(c)=state{if c.closing.swap(true,Ordering::AcqRel){return;}c.close_prompt_pending.store(false,Ordering::Release);c.cancel_measurement.store(true,Ordering::Release);tauri::async_runtime::spawn_blocking(move||{c.stop_blocking();handle.exit(0);});}else{handle.exit(0);}
}
fn schedule_native_close_fallback(app:&AppHandle,core:ManagerCore,id:u64){
    let handle=app.clone();
    std::thread::spawn(move||{
        std::thread::sleep(std::time::Duration::from_secs(3));
        if core.closing.load(Ordering::Acquire)||!core.close_prompt_pending.load(Ordering::Acquire)||core.close_prompt_ack.load(Ordering::Acquire){return;}
        let main_handle=handle.clone();
        let _=handle.run_on_main_thread(move||{
            if !core.claim_fallback(id){return;}
            let parent=main_handle.get_webview_window("main").and_then(|w|w.hwnd().ok()).map(|h|h.0 as isize).unwrap_or(0);
            let result=preferences::native_close_choice(parent,core.language());
            if !core.finish_fallback(id){return;}
            match result{Some(CloseBehavior::Tray)=>{if let Some(w)=main_handle.get_webview_window("main"){let _=w.hide();}},Some(CloseBehavior::Exit)=>request_exit(&main_handle),_=>{}}
        });
    });
}
struct TrayLabels{items:Vec<(tauri::menu::MenuItem<tauri::Wry>,&'static str,&'static str)>}
impl TrayLabels{fn apply(&self,lang:Language)->tauri::Result<()>{for (item,ru,en) in &self.items{item.set_text(lang.pick(ru,en))?;}Ok(())}}
fn make_tray(app:&tauri::App)->tauri::Result<()>{
    use tauri::menu::{Menu,MenuItem,PredefinedMenuItem};
    use tauri::tray::{TrayIconBuilder,TrayIconEvent,MouseButton,MouseButtonState};
    let show=MenuItem::with_id(app,"tray-show","Открыть No Proxy, No Party",true,None::<&str>)?;
    let chat=MenuItem::with_id(app,"tray-chatgpt","Открыть ChatGPT",true,None::<&str>)?;
    let anti=MenuItem::with_id(app,"tray-antigravity","Открыть Antigravity",true,None::<&str>)?;
    let chrome=MenuItem::with_id(app,"tray-chrome","Открыть Chrome Proxy",true,None::<&str>)?;
    let separator=PredefinedMenuItem::separator(app)?;
    let exit=MenuItem::with_id(app,"tray-exit","Выход",true,None::<&str>)?;
    let lang=app.state::<ManagerCore>().language();
    let labels=TrayLabels{items:vec![(show.clone(),"Открыть No Proxy, No Party","Open No Proxy, No Party"),(chat.clone(),"Открыть ChatGPT","Open ChatGPT"),(anti.clone(),"Открыть Antigravity","Open Antigravity"),(chrome.clone(),"Открыть Chrome Proxy","Open Chrome Proxy"),(exit.clone(),"Выход","Exit")]};
    labels.apply(lang)?;
    let menu=Menu::with_items(app,&[&show,&chat,&anti,&chrome,&separator,&exit])?;
    app.manage(labels);
    let builder=TrayIconBuilder::with_id("proxy-manager-tray").tooltip(lang.pick("No Proxy, No Party · выключен","No Proxy, No Party · off")).menu(&menu).show_menu_on_left_click(false);
    let builder=if let Some(icon)=app.default_window_icon().cloned(){builder.icon(icon)}else{builder};
    builder.on_menu_event(|app,event|match event.id().as_ref(){
        "tray-show"=>dispatch(app,None),"tray-chatgpt"=>dispatch(app,Some(AppId::from_builtin(Target::Chatgpt))),"tray-antigravity"=>dispatch(app,Some(AppId::from_builtin(Target::Antigravity))),"tray-chrome"=>dispatch(app,Some(AppId::from_builtin(Target::Chrome))),
        "tray-exit"=>request_exit(app),_=>{}
    }).on_tray_icon_event(|tray,event|if matches!(event,TrayIconEvent::Click{button:MouseButton::Left,button_state:MouseButtonState::Up,..}){dispatch(tray.app_handle(),None);}).build(app)?;
    Ok(())
}
fn main(){
    let args:Vec<String>=std::env::args().skip(1).collect();
    if args.first().is_some_and(|s|s.starts_with("--self-test-gateway")){
        std::process::exit(if gateway::fixture_cli(&args).is_ok(){0}else{1});
    }
    if args.as_slice()==["--remove-own-protection"]{
        // Refuse cleanup while any manager holds a process-local permit; hold the same
        // guard throughout cleanup so startup and removal cannot interleave.
        let _guard=match proxy_manager_core::controller::acquire_protection_process_lock(){Ok(g)=>g,Err(_)=>std::process::exit(1)};
        let root=match proxy_manager_core::model::data_root(){Ok(r)=>r,Err(_)=>std::process::exit(1)};
        if protection_cache::invalidate(&root).is_err(){std::process::exit(1);}
        // The registry contains exact owned per-app rule scopes, never arbitrary rule names.
        // Leave registry and remaining rules in place if removal is refused/cancelled.
        let registry=match proxy_manager_core::custom_apps::AppRegistry::load(&root){Ok(r)=>r,Err(_)=>std::process::exit(1)};
        if platform::cleanup_custom_registry(&registry.saved_protected_specs()).is_err(){std::process::exit(1);}
        std::process::exit(if platform::cleanup().is_ok(){0}else{1});
    }
    #[cfg(not(debug_assertions))] if args.iter().any(|a|a=="--fixture-ui"){std::process::exit(2);}
    let initial=launch_arg(&args);let tray_start=args.as_slice()==["--tray"];
    let normal_start=ordinary_primary_launch(&args);
    #[cfg(debug_assertions)] let fixture=args.as_slice()==["--fixture-ui"];
    #[cfg(not(debug_assertions))] let fixture=false;
    let builder=tauri::Builder::default();
    let builder=if fixture{builder}else{builder.plugin(tauri_plugin_single_instance::init(|app,args,_cwd|{dispatch(app,launch_arg(args.get(1..).unwrap_or_default()));}))};
    let result=builder.setup(move|app|{
            if !fixture{
                // Only the primary's setup runs; the single-instance plugin can still forward
                // secondary shortcuts before setup. A manager cannot start during own cleanup.
                let guard=proxy_manager_core::controller::acquire_protection_process_lock().map_err(std::io::Error::other)?;
                app.manage(guard);
            }
            let state=ManagerCore::new(fixture).map_err(std::io::Error::other)?;
            app.manage(state.clone());
            let size=state.window_size.lock().unwrap().clone();
            let (width,height)=window_dimensions(&size,app.primary_monitor()?);
            let window=WebviewWindowBuilder::new(app,"main",WebviewUrl::App("index.html".into()))
                .title(if fixture{"No Proxy, No Party - fixture"}else{"No Proxy, No Party"}).visible(false).inner_size(width,height).resizable(false).maximizable(false).center()
                .on_navigation(|url|{
                    (matches!(url.scheme(),"http"|"https")&&url.host_str()==Some("tauri.localhost")&&url.port().is_none()&&url.username().is_empty()&&url.password().is_none())||
                    (url.scheme()=="tauri"&&url.host_str()==Some("localhost")&&url.port().is_none())
                }).on_new_window(|_url,_features|tauri::webview::NewWindowResponse::Deny);
            let window=if fixture{window.data_directory(std::env::temp_dir().join(format!("ProxyManagerFixture-{}",std::process::id())))}else{window};
            // The window cannot receive a user X before this native listener is installed.
            let window=window.build()?;
            let close_window=window.clone();let close_core=state.clone();
            window.on_window_event(move|event|{if let WindowEvent::CloseRequested{api,..}=event{
                api.prevent_close();
                if close_core.closing.load(Ordering::Acquire){return;}
                let (behavior,request)=close_core.begin_close();
                match behavior{CloseBehavior::Tray=>{let _=close_window.hide();},CloseBehavior::Exit=>request_exit(close_window.app_handle()),CloseBehavior::Unset=>{
                    if let Some(id)=request{schedule_native_close_fallback(close_window.app_handle(),close_core.clone(),id);}
                }}
            }});
            make_tray(app)?;if !tray_start{window.show()?;}
            // A raw Win32 ShowWindow cannot update the Tauri visibility state.
            // Reopen via the real tray dispatch path in the isolated native UI test.
            #[cfg(debug_assertions)]
            if fixture && std::env::var("PM_FIXTURE_RESTORE").as_deref()==Ok("1"){
                let test_window=window.clone();
                std::thread::spawn(move||{
                    while let Ok(visible)=test_window.is_visible(){
                        std::thread::sleep(std::time::Duration::from_millis(650));
                        if !visible && matches!(test_window.is_visible(),Ok(false)){
                            dispatch(test_window.app_handle(),None);
                        }
                    }
                });
            }
            let handle=app.handle().clone();
            // Normal, tray/autostart and cold shortcut use exactly the same locked startup path.
            // The one automatic attempt is never silently repeated after a failure.
            let c=state.clone();
            tauri::async_runtime::spawn_blocking(move||{
                let _=c.run_wait(|controller|start_primary(controller,initial,normal_start,||!c.closing.load(Ordering::Acquire)&&c.pending_disconnect.load(Ordering::Acquire)==0));
                c.monitor(handle);
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![get_state,save_profile,connect,disconnect,test_proxy,check_connection_info,create_profile,select_profile,rename_profile,delete_profile,set_autostart,set_auto_connect,speed_test,cancel_speed_test,compare_profiles,verify_protection,set_protection_check_interval,export_profiles,import_profiles,setup_protection,launch_app,create_shortcut,exit_app,get_help,check_legacy_migration,adopt_protection,clear_history,set_autostart_mode,set_close_behavior,resolve_close,ack_close_prompt,get_window_size,set_window_size,set_language,set_app_visibility,move_app,register_custom_app,set_custom_app_mode,configure_custom_app,rebind_custom_app,verify_custom_app,remove_custom_app,launch_custom_app,create_custom_app_shortcut])
        .build(tauri::generate_context!());
    match result{Ok(app)=>app.run(|handle,event|{if let tauri::RunEvent::ExitRequested{code:None,api,..}=event{if handle.try_state::<ManagerCore>().is_some_and(|s|!s.closing.load(Ordering::Acquire))&&handle.get_webview_window("main").is_some(){api.prevent_exit();}}}),Err(_)=>std::process::exit(1)}
}

#[cfg(test)] mod close_fixture_tests;
