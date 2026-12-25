use crate::{model::ProxyProfile, SafeResult, ENGINE_SHA256};
use serde_json::json;
use sha2::{Digest,Sha256};
use std::io::{self,Read,Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, TcpListener};
use std::os::windows::{process::CommandExt,io::{AsRawHandle,FromRawHandle,OwnedHandle}};
use std::sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}};
use std::path::{Path,PathBuf};
use std::process::{Child,Command,Stdio};
use std::thread;
use std::time::{Duration,Instant};
use windows_sys::Win32::Foundation::{CloseHandle,DuplicateHandle,HANDLE,ERROR_INSUFFICIENT_BUFFER,WAIT_OBJECT_0,WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{GetCurrentProcess,WaitForSingleObject,PROCESS_SYNCHRONIZE};
use windows_sys::Win32::System::JobObjects::{CreateJobObjectW,AssignProcessToJobObject,SetInformationJobObject,JobObjectExtendedLimitInformation,JOBOBJECT_EXTENDED_LIMIT_INFORMATION,JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable,TCP_TABLE_OWNER_PID_LISTENER,MIB_TCPROW_OWNER_PID,MIB_TCP_STATE_LISTEN,NotifyRouteChange2,CancelMibChangeNotify2,MIB_IPFORWARD_ROW2,MIB_NOTIFICATION_TYPE,MibInitialNotification};
use windows_sys::Win32::Networking::WinSock::{AF_INET,AF_UNSPEC};
const NO_WINDOW:u32=0x08000000;
const IO_TIMEOUT:Duration=Duration::from_secs(8);

struct Job(usize);
impl Job {
    fn new()->SafeResult<Self>{
        let h=unsafe{CreateJobObjectW(std::ptr::null(),std::ptr::null())};
        if h.is_null(){return Err("Не удалось создать группу процессов шлюза.".into());}
        let mut info:JOBOBJECT_EXTENDED_LIMIT_INFORMATION=unsafe{std::mem::zeroed()};
        info.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok=unsafe{SetInformationJobObject(h,JobObjectExtendedLimitInformation,(&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),std::mem::size_of_val(&info) as u32)};
        if ok==0{unsafe{CloseHandle(h)};return Err("Не удалось включить аварийное завершение шлюза.".into());}
        Ok(Self(h as usize))
    }
    fn assign(&self,child:&Child)->SafeResult<()>{
        if unsafe{AssignProcessToJobObject(self.0 as HANDLE,child.as_raw_handle() as HANDLE)}==0 {
            return Err("Не удалось изолировать процесс шлюза; запуск отменён.".into());
        }
        Ok(())
    }
}
impl Drop for Job {fn drop(&mut self){unsafe{CloseHandle(self.0 as HANDLE);}}}

fn verify_engine(path:&Path)->SafeResult<()>{
    let mut f=std::fs::File::open(path).map_err(|_|"Проверенный Xray не найден рядом с программой.")?;
    let mut sha=Sha256::new();
    let mut b=[0u8;65536];
    loop{let n=f.read(&mut b).map_err(|_|"Не удалось проверить Xray.")?;if n==0{break}sha.update(&b[..n]);}
    if format!("{:x}",sha.finalize())!=ENGINE_SHA256 {return Err("Контрольная сумма Xray не совпадает. Запуск запрещён.".into());}
    Ok(())
}
pub fn find_engine()->SafeResult<PathBuf>{
    let exe=std::env::current_exe().map_err(|_|"Путь программы не определён.")?;
    let parent=exe.parent().ok_or("Путь программы не определён.")?;
    for p in [parent.join("runtime").join("xray.exe"),PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("vendor").join("xray").join("xray.exe")] {
        if p.is_file() && (p==parent.join("runtime").join("xray.exe") || cfg!(debug_assertions)){verify_engine(&p)?;return Ok(p);}
    }
    Err("Проверенный Xray отсутствует в поставке.".into())
}
fn server_addr(port:u16)->SocketAddrV4{SocketAddrV4::new(Ipv4Addr::LOCALHOST,port)}
// An unavailable/racing table is not evidence that the listener changed owners.
// Still never authorize a new request or launch while ownership is uncertain.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum GatewayLiveness{Owned,Unknown,Missing,Conflict,Exited}
const MAX_TCP_TABLE:u32=16_000_000;
const TABLE_ATTEMPTS:usize=4;
fn classify_listener(rows:&[MIB_TCPROW_OWNER_PID],port:u16,pid:u32)->GatewayLiveness{
    let relevant:Vec<_>=rows.iter().filter(|r|u16::from_be(r.dwLocalPort as u16)==port).collect();
    if relevant.is_empty(){return GatewayLiveness::Missing;}
    // LISTENER class should only contain LISTEN. A racing/inconsistent state
    // is not proof of ownership and cannot be accepted.
    if relevant.iter().any(|r|r.dwState!=MIB_TCP_STATE_LISTEN as u32){return GatewayLiveness::Unknown;}
    if relevant.len()==1 && relevant[0].dwLocalAddr.to_ne_bytes()==[127,0,0,1] && relevant[0].dwOwningPid==pid{
        GatewayLiveness::Owned
    }else{GatewayLiveness::Conflict}
}
fn listener_state_with(port:u16,pid:u32,mut query:impl FnMut(*mut std::ffi::c_void,&mut u32)->u32)->GatewayLiveness{
    let mut bytes=0u32;
    if query(std::ptr::null_mut(),&mut bytes)!=ERROR_INSUFFICIENT_BUFFER{return GatewayLiveness::Unknown;}
    for _ in 0..TABLE_ATTEMPTS {
        if !(4..=MAX_TCP_TABLE).contains(&bytes){return GatewayLiveness::Unknown;}
        let mut buf=vec![0u32;(bytes as usize+3)/4];
        let capacity=buf.len()*4;
        let result=query(buf.as_mut_ptr().cast(),&mut bytes);
        // The table can grow between sizing and collection on network churn.
        if result==ERROR_INSUFFICIENT_BUFFER {continue;}
        if result!=0||bytes<4||bytes as usize>capacity{return GatewayLiveness::Unknown;}
        let count=buf[0] as usize;
        let row_size=std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        if count>(bytes as usize-4)/row_size{return GatewayLiveness::Unknown;}
        let rows=unsafe{std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(),count)};
        return classify_listener(rows,port,pid);
    }
    GatewayLiveness::Unknown
}
fn listener_state(port:u16,pid:u32)->GatewayLiveness{
    listener_state_with(port,pid,|buf,bytes|unsafe{GetExtendedTcpTable(buf,bytes,0,AF_INET as u32,TCP_TABLE_OWNER_PID_LISTENER,0)})
}
pub fn owns_listener(port:u16,pid:u32)->bool{listener_state(port,pid)==GatewayLiveness::Owned}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ProbeFailureKind{Transient,Authentication,TlsPolicy,OwnershipUnknown,OwnershipLost,Protocol,Internal}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ProbeFailure{pub kind:ProbeFailureKind,pub message:&'static str}
impl ProbeFailure{
    fn new(kind:ProbeFailureKind,message:&'static str)->Self{Self{kind,message}}
    fn ownership(state:GatewayLiveness)->Option<Self>{
        match state{
            GatewayLiveness::Owned=>None,
            GatewayLiveness::Unknown=>Some(Self::new(ProbeFailureKind::OwnershipUnknown,"Не удалось подтвердить владельца локального порта шлюза.")),
            _=>Some(Self::new(ProbeFailureKind::OwnershipLost,"Локальный шлюз недоступен или порт сменил владельца.")),
        }
    }
    pub fn retryable(&self)->bool{matches!(self.kind,ProbeFailureKind::Transient|ProbeFailureKind::OwnershipUnknown)}
}
// An uncertain post-check cannot turn a known hard security/protocol failure
// into a retryable condition. But it must never authorize a successful probe.
fn finish_probe(result:Result<(),ProbeFailure>,state:GatewayLiveness)->Result<(),ProbeFailure>{
    match state{
        GatewayLiveness::Owned=>result,
        GatewayLiveness::Unknown=>{
            if matches!(result,Err(e) if !e.retryable()){result}
            else{Err(ProbeFailure::ownership(state).unwrap())}
        },
        _=>Err(ProbeFailure::ownership(state).unwrap()),
    }
}
fn transient_io(error:&io::Error)->bool{
    matches!(error.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted|
        io::ErrorKind::ConnectionRefused|io::ErrorKind::ConnectionReset|io::ErrorKind::ConnectionAborted|
        io::ErrorKind::NotConnected|io::ErrorKind::BrokenPipe|io::ErrorKind::UnexpectedEof|
        io::ErrorKind::AddrNotAvailable|io::ErrorKind::NetworkUnreachable|io::ErrorKind::HostUnreachable|
        io::ErrorKind::NetworkDown)
}
fn io_failure(error:&io::Error,message:&'static str,other:ProbeFailureKind)->ProbeFailure{
    ProbeFailure::new(if transient_io(error){ProbeFailureKind::Transient}else{other},message)
}
fn response_status(header:&str)->Option<u16>{
    let mut words=header.lines().next()?.split_ascii_whitespace();
    if !matches!(words.next(),Some("HTTP/1.1"|"HTTP/1.0")){return None;}
    let status=words.next()?;
    if status.len()!=3||!status.bytes().all(|b|b.is_ascii_digit()){return None;}
    status.parse::<u16>().ok().filter(|n|(100..=599).contains(n))
}
fn connect_response(header:&str)->Result<(),ProbeFailure>{
    let message="Прокси не установил туннель. Проверьте адрес и авторизацию.";
    match response_status(header){
        Some(200)=>Ok(()),
        Some(407)=>Err(ProbeFailure::new(ProbeFailureKind::Authentication,"Прокси отклонил авторизацию.")),
        Some(408|429|500..=599)=>Err(ProbeFailure::new(ProbeFailureKind::Transient,message)),
        _=>Err(ProbeFailure::new(ProbeFailureKind::Protocol,message)),
    }
}
// native-tls on Windows does not expose a typed Schannel certificate HRESULT.
// Only a directly observed *last* transport failure allows a retry of an
// otherwise opaque handshake error. Never log the native error or bypass TLS.
struct TrackedSocket{socket:TcpStream,interrupted:Arc<AtomicBool>}
impl Read for TrackedSocket{
    fn read(&mut self,buf:&mut [u8])->io::Result<usize>{
        let result=self.socket.read(buf);
        let interrupted=match &result{Ok(0)=>!buf.is_empty(),Ok(_)=>false,Err(e)=>transient_io(e)};
        if !buf.is_empty(){self.interrupted.store(interrupted,Ordering::Relaxed);}
        result
    }
}
impl Write for TrackedSocket{
    fn write(&mut self,buf:&[u8])->io::Result<usize>{
        let result=self.socket.write(buf);
        let interrupted=match &result{Ok(0)=>!buf.is_empty(),Ok(_)=>false,Err(e)=>transient_io(e)};
        if !buf.is_empty(){self.interrupted.store(interrupted,Ordering::Relaxed);}
        result
    }
    fn flush(&mut self)->io::Result<()>{self.socket.flush()}
}
fn tls_failure(would_block:bool,observed_transport_failure:bool)->ProbeFailure{
    if would_block||observed_transport_failure{
        ProbeFailure::new(ProbeFailureKind::Transient,"Связь TLS через прокси прервана.")
    }else{ProbeFailure::new(ProbeFailureKind::TlsPolicy,"Проверка TLS через прокси не прошла.")}
}
// Optional notification of IPv4/IPv6 route changes. Callback copies no route
// data, never alters routing, never blocks, cannot dereference a stale context.
static ROUTE_GENERATION:AtomicU64=AtomicU64::new(0);
unsafe extern "system" fn route_changed(_: *const std::ffi::c_void,_:*const MIB_IPFORWARD_ROW2,kind:MIB_NOTIFICATION_TYPE){
    if kind!=MibInitialNotification{ROUTE_GENERATION.fetch_add(1,Ordering::Relaxed);}
}
struct RouteWatch(usize);
impl RouteWatch{
    fn new()->Option<Self>{
        let mut handle:HANDLE=std::ptr::null_mut();
        let result=unsafe{NotifyRouteChange2(AF_UNSPEC as _,Some(route_changed),std::ptr::null(),false,&mut handle)};
        if result==0&&!handle.is_null(){Some(Self(handle as usize))}else{None}
    }
}
impl Drop for RouteWatch{fn drop(&mut self){unsafe{CancelMibChangeNotify2(self.0 as HANDLE);}}}

// An independent background probe gets only a wait-capable duplicate of the
// *original* process handle, not a process owner or kill capability. PID reuse
// cannot make an old ticket accept a new process. No endpoint credentials.
pub struct ProbeTicket{handle:OwnedHandle,port:u16,pid:u32}
impl ProbeTicket{
    fn process_state(&self)->GatewayLiveness{
        match unsafe{WaitForSingleObject(self.handle.as_raw_handle() as HANDLE,0)}{
            WAIT_TIMEOUT=>GatewayLiveness::Owned,WAIT_OBJECT_0=>GatewayLiveness::Exited,_=>GatewayLiveness::Unknown
        }
    }
    pub fn liveness(&self)->GatewayLiveness{
        let process=self.process_state();if process!=GatewayLiveness::Owned{return process;}
        let state=listener_state(self.port,self.pid);
        let process=self.process_state();if process!=GatewayLiveness::Owned{return process;}
        state
    }
    fn require_owner(&self)->Result<(),ProbeFailure>{
        match ProbeFailure::ownership(self.liveness()){Some(e)=>Err(e),None=>Ok(())}
    }
    fn tunnel(&self,host:&str,port:u16)->Result<TcpStream,ProbeFailure>{
        self.require_owner()?;
        let mut socket=TcpStream::connect_timeout(&server_addr(self.port).into(),IO_TIMEOUT)
            .map_err(|e|io_failure(&e,"Локальный шлюз недоступен.",ProbeFailureKind::Internal))?;
        socket.set_read_timeout(Some(IO_TIMEOUT)).map_err(|_|ProbeFailure::new(ProbeFailureKind::Internal,"Ошибка сокета."))?;
        socket.set_write_timeout(Some(IO_TIMEOUT)).map_err(|_|ProbeFailure::new(ProbeFailureKind::Internal,"Ошибка сокета."))?;
        self.require_owner()?; // re-check before sending even the fixed CONNECT authority
        let authority=format!("{host}:{port}");
        socket.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
            .map_err(|e|io_failure(&e,"Ошибка проверки прокси.",ProbeFailureKind::Internal))?;
        let h=read_header_health(&mut socket,ProbeFailureKind::Protocol)?;
        connect_response(&h)?;
        self.require_owner()?;
        Ok(socket)
    }
    pub fn probe_health(&self,host:&str)->Result<(),ProbeFailure>{
        let result=self.probe_route(host);
        finish_probe(result,self.liveness())
    }
    fn probe_route(&self,host:&str)->Result<(),ProbeFailure>{
        // Only these fixed public hosts may be probed; no raw profile/endpoint
        // details enter diagnostics or user-facing failure strings.
        if !["chatgpt.com","antigravity.google","www.google.com"].contains(&host){
            return Err(ProbeFailure::new(ProbeFailureKind::Internal,"Недопустимый адрес проверки."));
        }
        let socket=self.tunnel(host,443)?;
        let interrupted=Arc::new(AtomicBool::new(false));
        let tracked=TrackedSocket{socket,interrupted:interrupted.clone()};
        let connector=native_tls::TlsConnector::new()
            .map_err(|_|ProbeFailure::new(ProbeFailureKind::TlsPolicy,"Не удалось настроить проверку TLS."))?;
        let mut tls=match connector.connect(host,tracked){
            Ok(tls)=>tls,
            Err(native_tls::HandshakeError::WouldBlock(_))=>return Err(tls_failure(true,false)),
            Err(native_tls::HandshakeError::Failure(_))=>return Err(tls_failure(false,interrupted.load(Ordering::Relaxed))),
        };
        tls.write_all(format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: ProxyManager/1.0\r\n\r\n").as_bytes())
            .map_err(|e|io_failure(&e,"Не получен ответ через прокси.",ProbeFailureKind::TlsPolicy))?;
        let h=read_header_health(&mut tls,ProbeFailureKind::TlsPolicy)?;
        if response_status(&h).is_none(){
            return Err(ProbeFailure::new(ProbeFailureKind::Protocol,"Некорректный ответ от сервиса через прокси."));
        }
        Ok(()) // probe_health re-checks ownership on both success and failure.
    }
}
pub fn configuration(p:&ProxyProfile,port:u16)->SafeResult<Vec<u8>>{
    configuration_with_callback(p,port,None)
}
fn configuration_with_callback(p:&ProxyProfile,port:u16,guard:Option<u16>)->SafeResult<Vec<u8>>{
    p.validate()?;
    if port==0 || p.port==port && (p.host.eq_ignore_ascii_case("localhost") || p.host.parse::<std::net::IpAddr>().map(|ip|ip.is_loopback()||ip.is_unspecified()).unwrap_or(false)) {return Err("Конфликт портов шлюза.".into());}
    let mut settings=json!({"address":p.host,"port":p.port});
    if !p.username.is_empty(){settings["user"]=json!(p.username);settings["pass"]=json!(p.password);}
    let mut outbounds=vec![json!({"protocol":if p.scheme=="http"{"http"}else{"socks"},"tag":"upstream","settings":settings,"targetStrategy":"AsIs"})];
    let mut rules=Vec::new();
    if let Some(guard)=guard{
        // Freedom is restricted to our own ephemeral guard, never a LAN or
        // arbitrary direct destination. Domain and IP matchers are OR via
        // separate ordered rules. Keep DNS strategy AsIs (no local resolution).
        let ports=crate::oauth_callback::PORTS.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
        outbounds.push(json!({"protocol":"freedom","tag":"callback","settings":{"redirect":format!("127.0.0.1:{guard}")}}));
        outbounds.push(json!({"protocol":"blackhole","tag":"reject-local","settings":{}}));
        rules.extend([
            json!({"type":"field","inboundTag":["local"],"domain":["full:localhost"],"port":ports,"outboundTag":"callback"}),
            json!({"type":"field","inboundTag":["local"],"ip":["127.0.0.1/32","::1/128"],"port":ports,"outboundTag":"callback"}),
            json!({"type":"field","inboundTag":["local"],"domain":["regexp:(?i)(^|\\.)localhost\\.?$","full:loopback","full:loopback."],"outboundTag":"reject-local"}),
            json!({"type":"field","inboundTag":["local"],"ip":["127.0.0.0/8","::1/128","0.0.0.0/32","::/128"],"outboundTag":"reject-local"}),
        ]);
    }
    rules.push(json!({"type":"field","inboundTag":["local"],"outboundTag":"upstream"}));
    serde_json::to_vec(&json!({
        "log":{"loglevel":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"http","tag":"local","settings":{"allowTransparent":false},"sniffing":{"enabled":false}}],
        "outbounds":outbounds,
        "routing":{"domainStrategy":"AsIs","rules":rules}
    })).map_err(|_|"Не удалось подготовить конфигурацию шлюза.".into())
}

pub struct Gateway { child:Child, job:Option<Job>, pub port:u16, route_watch:Option<RouteWatch>, _callback:Option<crate::oauth_callback::Guard> }
impl Gateway{
    pub fn start(engine:&Path,p:&ProxyProfile,port:u16)->SafeResult<Self>{
        verify_engine(engine)?;
        // Fixture/diagnostic ports do not open a real callback guard. Only
        // the production gateway accepts browser traffic on the fixed port.
        let callback=if port==crate::PORT{
            Some(crate::oauth_callback::Guard::start().map_err(|_|"Local sign-in callback guard unavailable.")?)
        }else{None};
        let mut config=configuration_with_callback(p,port,callback.as_ref().map(|g|g.port()))?;
        // Preflight on our exact bind address. Later verify PID to handle bind races.
        let reservation=TcpListener::bind(server_addr(port)).map_err(|_|if port==crate::PORT{crate::platform::port_error()}else{"Тестовый порт занят.".into()})?;
        let job=Job::new()?;
        let mut cmd=Command::new(engine);
        cmd.args(["run","-config","stdin:","-format","json"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(NO_WINDOW);
        for k in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY","http_proxy","https_proxy","all_proxy","no_proxy","XRAY_LOCATION_ASSET","XRAY_LOCATION_CONFIG"]{cmd.env_remove(k);}
        cmd.current_dir(engine.parent().ok_or("Некорректный путь шлюза.")?);
        drop(reservation);
        let mut child=cmd.spawn().map_err(|_|"Не удалось запустить Xray.")?;
        if let Err(e)=job.assign(&child){let _=child.kill();let _=child.wait();config.fill(0);return Err(e);}
        let mut this=Self{child,job:Some(job),port,route_watch:None,_callback:callback};
        let sent=this.child.stdin.take().ok_or("Не удалось открыть stdin шлюза.")
            .and_then(|mut s|s.write_all(&config).map_err(|_|"Не удалось передать конфигурацию шлюзу."));
        config.fill(0);
        sent?;
        let deadline=Instant::now()+Duration::from_secs(8);
        while Instant::now()<deadline {
            if this.child.try_wait().map_err(|_|"Не удалось проверить процесс Xray.")?.is_some(){return Err("Шлюз завершился. Проверьте конфигурацию и доступность порта.".into());}
            if owns_listener(port,this.child.id()){
                if port==crate::PORT{this.route_watch=RouteWatch::new();} // synthetic ports never register
                return Ok(this);
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err("Не удалось подтвердить, что локальный порт принадлежит нашему шлюзу.".into())
    }
    pub fn route_generation(&self)->Option<u64>{
        self.route_watch.as_ref().map(|_|ROUTE_GENERATION.load(Ordering::Relaxed))
    }
    pub fn liveness(&mut self)->GatewayLiveness{
        match self.child.try_wait(){
            Ok(Some(_))=>return GatewayLiveness::Exited,
            Err(_)=>return GatewayLiveness::Unknown,Ok(None)=>{}
        }
        let state=listener_state(self.port,self.child.id());
        match self.child.try_wait(){
            Ok(Some(_))=>GatewayLiveness::Exited,Err(_)=>GatewayLiveness::Unknown,Ok(None)=>state
        }
    }
    pub fn alive(&mut self)->bool{self.liveness()==GatewayLiveness::Owned}
    pub fn health_ticket(&self)->Result<ProbeTicket,ProbeFailure>{
        let mut copy:HANDLE=std::ptr::null_mut();
        let process=unsafe{GetCurrentProcess()};
        let result=unsafe{DuplicateHandle(process,self.child.as_raw_handle() as HANDLE,process,&mut copy,PROCESS_SYNCHRONIZE,0,0)};
        if result==0||copy.is_null(){
            return Err(ProbeFailure::new(ProbeFailureKind::OwnershipUnknown,"Не удалось подтвердить процесс шлюза."));
        }
        let handle=unsafe{OwnedHandle::from_raw_handle(copy as _)};
        let ticket=ProbeTicket{handle,port:self.port,pid:self.child.id()};
        ticket.require_owner()?;
        Ok(ticket)
    }
    fn tunnel(&mut self,host:&str,port:u16)->SafeResult<TcpStream>{
        self.health_ticket().and_then(|t|t.tunnel(host,port)).map_err(|e|e.message.to_string())
    }
    pub fn probe_health(&mut self,host:&str)->Result<(),ProbeFailure>{
        self.health_ticket()?.probe_health(host)
    }
    pub fn probe(&mut self,host:&str)->SafeResult<()>{
        self.probe_health(host).map_err(|e|e.message.to_string())
    }
    pub fn speed_test(&mut self,cancel:&std::sync::atomic::AtomicBool)->SafeResult<f64>{
        use std::sync::atomic::Ordering;
        if cancel.load(Ordering::Acquire){return Err("Замер отменён.".into());}
        let socket=self.tunnel("speed.cloudflare.com",443)?;
        let connector=native_tls::TlsConnector::new().map_err(|_|"Не удалось настроить TLS-проверку скорости.")?;
        let mut tls=connector.connect("speed.cloudflare.com",socket).map_err(|_|"Нет TLS-связи с сервисом скорости через прокси.")?;
        tls.get_ref().set_read_timeout(Some(Duration::from_secs(3))).map_err(|_|"Ошибка сокета.")?;
        if cancel.load(Ordering::Acquire){return Err("Замер отменён.".into());}
        let start=Instant::now();
        tls.write_all(b"GET /__down?bytes=1048576 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nUser-Agent: ProxyManager/1.0\r\n\r\n").map_err(|_|"Сервис скорости недоступен через прокси.")?;
        let bytes=crate::geo::read_http_body(&mut tls,1_048_576,false,Some(cancel)).map_err(|_|if cancel.load(Ordering::Acquire){"Замер отменён."}else{"Не удалось получить ограниченный тестовый файл через прокси."})?;
        if cancel.load(Ordering::Acquire){return Err("Замер отменён.".into());}
        if bytes.len()!=1_048_576{return Err("Сервис скорости вернул неполный тестовый файл.".into());}
        let seconds=start.elapsed().as_secs_f64().max(0.001);
        Ok(((1_048_576.0*8.0/seconds/1_000_000.0)*10.0).round()/10.0)
    }
    pub fn connection_info(&mut self)->SafeResult<crate::geo::ConnectionInfo>{
        let socket=self.tunnel("api.ip.sb",443)?;
        let connector=native_tls::TlsConnector::new().map_err(|_|"Не удалось настроить TLS-проверку IP.")?;
        let mut tls=connector.connect("api.ip.sb",socket).map_err(|_|"TLS-проверка IP.SB не прошла через прокси.")?;
        tls.write_all(b"GET /geoip HTTP/1.1\r\nHost: api.ip.sb\r\nConnection: close\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nUser-Agent: ProxyManager/1.0\r\n\r\n").map_err(|_|"Сервис IP.SB недоступен через прокси.")?;
        crate::geo::parse_egress_http(&mut tls)
    }
    pub fn fixture_probe(&mut self,dest:u16)->SafeResult<()> {
        let mut socket=self.tunnel("127.0.0.1",dest)?;
        socket.write_all(format!("GET /fixture HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nConnection: close\r\n\r\n").as_bytes()).map_err(|_|"fixture write")?;
        let mut body=Vec::new();let mut buf=[0u8;4096];let deadline=Instant::now()+IO_TIMEOUT;
        while body.len()<65536 && Instant::now()<deadline{
            let n=socket.read(&mut buf).map_err(|_|"fixture read")?;if n==0{break;}body.extend_from_slice(&buf[..n]);
            if body.windows(b"PROXY_MANAGER_FIXTURE_OK".len()).any(|x|x==b"PROXY_MANAGER_FIXTURE_OK"){return Ok(());}
        }
        Err("fixture marker missing".into())
    }
}
impl Drop for Gateway{fn drop(&mut self){drop(self.job.take());let _=self.child.kill();let _=self.child.wait();}}
fn read_header_health(stream:&mut impl Read,other:ProbeFailureKind)->Result<String,ProbeFailure>{
    let mut buf=Vec::new();let deadline=Instant::now()+IO_TIMEOUT;
    for _ in 0..16384{
        if Instant::now()>=deadline{return Err(ProbeFailure::new(ProbeFailureKind::Transient,"Прокси не ответил вовремя."));}
        let mut one=[0u8;1];stream.read_exact(&mut one).map_err(|e|io_failure(&e,"Прокси не ответил вовремя.",other))?;buf.push(one[0]);
        if buf.ends_with(b"\r\n\r\n"){
            return String::from_utf8(buf).map_err(|_|ProbeFailure::new(ProbeFailureKind::Protocol,"Некорректный заголовок прокси."));
        }
    }
    Err(ProbeFailure::new(ProbeFailureKind::Protocol,"Слишком большой заголовок ответа прокси."))
}
pub fn fixture_cli(args:&[String])->SafeResult<()>{
    if args.len()!=5 || !["--self-test-gateway","--self-test-gateway-hold"].contains(&args[0].as_str()){return Err("fixture syntax".into());}
    if args[1]!="http" && args[1]!="socks5"{return Err("fixture scheme".into());}
    let parse=|s:&str|s.parse::<u16>().ok().filter(|n|*n>=1024).ok_or("fixture port".to_string());
    let upstream=parse(&args[2])?; let local=parse(&args[3])?;let dest=parse(&args[4])?;
    if upstream==local||local==dest||dest==upstream{return Err("fixture ports must be distinct".into());}
    let p=ProxyProfile{scheme:args[1].clone(),host:"127.0.0.1".into(),port:upstream,username:"fixture-user".into(),password:"fixture-pass".into(),..Default::default()};
    let mut gateway=Gateway::start(&find_engine()?,&p,local)?;
    gateway.fixture_probe(dest)?;
    if args[0]=="--self-test-gateway-hold"{thread::sleep(Duration::from_secs(30));}
    Ok(())
}
#[cfg(test)] mod tests{
    use super::*;
    fn row(port:u16,pid:u32,addr:[u8;4])->MIB_TCPROW_OWNER_PID{
        MIB_TCPROW_OWNER_PID{dwState:MIB_TCP_STATE_LISTEN as u32,dwLocalAddr:u32::from_ne_bytes(addr),
             dwLocalPort:port.to_be() as u32,dwRemoteAddr:0,dwRemotePort:0,dwOwningPid:pid}
    }
    #[test]fn listener_requires_single_exact_pid_and_address(){
        let own=row(18819,123,[127,0,0,1]);let another=row(2080,456,[127,0,0,1]);
        assert_eq!(classify_listener(&[own,another],18819,123),GatewayLiveness::Owned);
        assert_eq!(classify_listener(&[another],18819,123),GatewayLiveness::Missing);
        assert_eq!(classify_listener(&[own],18819,456),GatewayLiveness::Conflict);
        assert_eq!(classify_listener(&[row(18819,123,[0,0,0,0])],18819,123),GatewayLiveness::Conflict);
        assert_eq!(classify_listener(&[own,row(18819,456,[192,0,2,1])],18819,123),GatewayLiveness::Conflict);
        let mut r=own;r.dwState=0;assert_eq!(classify_listener(&[r],18819,123),GatewayLiveness::Unknown);
    }
    #[test]fn table_growth_retries_without_assuming_owner(){
        let mut calls=0;
        let size=(4+std::mem::size_of::<MIB_TCPROW_OWNER_PID>()) as u32;
        let state=listener_state_with(18819,123,|buf,bytes|{
            calls+=1;
            match calls{
                1=>{assert!(buf.is_null());*bytes=4;ERROR_INSUFFICIENT_BUFFER},
                2=>{assert!(!buf.is_null());*bytes=size;ERROR_INSUFFICIENT_BUFFER},
                3=>{assert_eq!(*bytes,size);unsafe{
                    *(buf.cast::<u32>())=1;
                    std::ptr::write(buf.cast::<u32>().add(1).cast(),row(18819,123,[127,0,0,1]));
                }0},
                _=>panic!("unbounded query")
            }
        });
        assert_eq!(state,GatewayLiveness::Owned);assert_eq!(calls,3);
        let mut attempts=0;
        assert_eq!(listener_state_with(18819,123,|_,b|{attempts+=1;*b=4;ERROR_INSUFFICIENT_BUFFER}),GatewayLiveness::Unknown);
        assert_eq!(attempts,1+TABLE_ATTEMPTS);
        assert_eq!(listener_state_with(18819,123,|ptr,b|{
            if ptr.is_null(){*b=4;ERROR_INSUFFICIENT_BUFFER}
            else{unsafe{*ptr.cast::<u32>()=99};0}
        }),GatewayLiveness::Unknown);
        assert_eq!(listener_state_with(18819,123,|_,_|5),GatewayLiveness::Unknown);
    }
    #[test]fn response_and_transport_failures_are_allowlisted(){
        assert_eq!(connect_response("HTTP/1.1 200 OK\r\n\r\n"),Ok(()));
        assert_eq!(connect_response("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").unwrap_err().kind,ProbeFailureKind::Authentication);
        for n in [408,429,500,502,599]{assert_eq!(connect_response(&format!("HTTP/1.1 {n} ERROR\r\n\r\n")).unwrap_err().kind,ProbeFailureKind::Transient);}
        for n in [301,400,403,404]{assert_eq!(connect_response(&format!("HTTP/1.1 {n} ERROR\r\n\r\n")).unwrap_err().kind,ProbeFailureKind::Protocol);}
        for malformed in ["garbage","HTTP/1.1 0200 OK","HTTP/1.2 200 OK","HTTP/1.1 99 OK"]{assert_eq!(connect_response(malformed).unwrap_err().kind,ProbeFailureKind::Protocol);}
        assert_eq!(tls_failure(false,false).kind,ProbeFailureKind::TlsPolicy);
        assert_eq!(tls_failure(true,false).kind,ProbeFailureKind::Transient);
        assert_eq!(tls_failure(false,true).kind,ProbeFailureKind::Transient);
        assert!(transient_io(&io::Error::from(io::ErrorKind::ConnectionReset)));
        assert!(!transient_io(&io::Error::from(io::ErrorKind::PermissionDenied)));
        assert_eq!(ProbeFailure::ownership(GatewayLiveness::Unknown).unwrap().kind,ProbeFailureKind::OwnershipUnknown);
        assert_eq!(ProbeFailure::ownership(GatewayLiveness::Conflict).unwrap().kind,ProbeFailureKind::OwnershipLost);
        assert!(ProbeFailure::ownership(GatewayLiveness::Owned).is_none());
        assert!(!tls_failure(false,false).retryable());
    }
    #[test]fn postcheck_never_masks_hard_or_authorizes_unknown(){
        for kind in [ProbeFailureKind::Authentication,ProbeFailureKind::TlsPolicy,ProbeFailureKind::Protocol,ProbeFailureKind::Internal]{
            let hard=ProbeFailure::new(kind,"fixture hard");
            assert_eq!(finish_probe(Err(hard),GatewayLiveness::Unknown),Err(hard));
            assert_eq!(finish_probe(Err(hard),GatewayLiveness::Conflict).unwrap_err().kind,ProbeFailureKind::OwnershipLost);
        }
        assert_eq!(finish_probe(Ok(()),GatewayLiveness::Unknown).unwrap_err().kind,ProbeFailureKind::OwnershipUnknown);
        let retry=ProbeFailure::new(ProbeFailureKind::Transient,"fixture temporary");
        assert_eq!(finish_probe(Err(retry),GatewayLiveness::Unknown).unwrap_err().kind,ProbeFailureKind::OwnershipUnknown);
        assert_eq!(finish_probe(Ok(()),GatewayLiveness::Owned),Ok(()));
    }
    #[test]fn headers_bound_and_eof_never_authorize(){
        let mut eof=&b"HTTP/1.1 200\r\n"[..];
        assert_eq!(read_header_health(&mut eof,ProbeFailureKind::Protocol).unwrap_err().kind,ProbeFailureKind::Transient);
        let mut bad=&b"\xff\r\n\r\n"[..];
        assert_eq!(read_header_health(&mut bad,ProbeFailureKind::Protocol).unwrap_err().kind,ProbeFailureKind::Protocol);
        let giant=vec![b'x';16384];let mut stream=giant.as_slice();
        assert_eq!(read_header_health(&mut stream,ProbeFailureKind::Protocol).unwrap_err().kind,ProbeFailureKind::Protocol);
    }
    #[test]fn route_callback_only_changes_counter(){
        let initial=ROUTE_GENERATION.load(Ordering::Relaxed);
        unsafe{route_changed(std::ptr::null(),std::ptr::null(),MibInitialNotification)};
        assert_eq!(ROUTE_GENERATION.load(Ordering::Relaxed),initial);
        unsafe{route_changed(std::ptr::null(),std::ptr::null(),0)};
        assert_eq!(ROUTE_GENERATION.load(Ordering::Relaxed),initial.wrapping_add(1));
    }

    #[test]fn callback_routing_is_scoped_and_external_stays_upstream(){
        let p=ProxyProfile{host:"proxy.example".into(),port:8080,..Default::default()};
        let value:serde_json::Value=serde_json::from_slice(&configuration_with_callback(&p,18081,Some(31337)).unwrap()).unwrap();
        let out=value["outbounds"].as_array().unwrap();let rules=value["routing"]["rules"].as_array().unwrap();
        assert_eq!(out.len(),3);assert_eq!(out[0]["tag"],"upstream");assert_eq!(out[1]["settings"]["redirect"],"127.0.0.1:31337");
        assert_eq!(out[2]["protocol"],"blackhole");
        assert_eq!(rules[0]["port"],"1455,1457");assert_eq!(rules[1]["port"],"1455,1457");
        assert_eq!(rules[2]["outboundTag"],"reject-local");assert_eq!(rules[3]["outboundTag"],"reject-local");
        assert_eq!(rules.last().unwrap()["outboundTag"],"upstream");assert_eq!(value["routing"]["domainStrategy"],"AsIs");
    }
    #[test]fn pinned_engine_accepts_production_callback_routing(){
        let engine=find_engine().unwrap();
        let p=ProxyProfile{host:"127.0.0.1".into(),port:18082,..Default::default()};
        let config=configuration_with_callback(&p,18083,Some(31337)).unwrap();
        let mut child=Command::new(engine).args(["run","-test","-config","stdin:","-format","json"])
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(NO_WINDOW).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&config).unwrap();
        assert!(child.wait().unwrap().success(),"Pinned engine rejected synthetic production routing");
    }
    #[test]fn no_fallback_or_external_listen(){let p=ProxyProfile{host:"proxy.example".into(),port:8080,..Default::default()};let x=configuration(&p,18081).unwrap();let j:serde_json::Value=serde_json::from_slice(&x).unwrap();assert_eq!(j["inbounds"][0]["listen"],"127.0.0.1");assert_eq!(j["outbounds"].as_array().unwrap().len(),1);assert_eq!(j["outbounds"][0]["protocol"],"socks");assert_eq!(j["routing"]["domainStrategy"],"AsIs");}
}

