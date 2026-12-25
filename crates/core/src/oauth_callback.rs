//! Keep the browser's OAuth callback local, without weakening its proxy flags.
//! No request URL, query, credentials, response or process path is logged.
use sha2::{Digest,Sha256};
use std::{
    ffi::{OsStr,OsString},fs::File,io::{Read,Write},net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr,TcpListener,TcpStream},
    os::windows::ffi::{OsStrExt,OsStringExt},path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,Ordering}},thread,time::{Duration,Instant}
};
use windows_sys::Win32::{
    Foundation::{CloseHandle,HANDLE,ERROR_INSUFFICIENT_BUFFER,WAIT_TIMEOUT},
    NetworkManagement::IpHelper::{GetExtendedTcpTable,MIB_TCPROW_OWNER_PID,MIB_TCP6ROW_OWNER_PID,MIB_TCP_STATE_LISTEN,MIB_TCP_STATE_ESTAB,TCP_TABLE_OWNER_PID_ALL},
    Networking::WinSock::{AF_INET,AF_INET6},
    Storage::Packaging::Appx::{GetPackagesByPackageFamily,GetPackagePathByFullName},
    System::{RemoteDesktop::ProcessIdToSessionId,Threading::{OpenProcess,QueryFullProcessImageNameW,PROCESS_QUERY_LIMITED_INFORMATION,PROCESS_SYNCHRONIZE,WaitForSingleObject,GetCurrentProcessId}},
};

pub(crate) const PORTS:[u16;2]=[1455,1457];
const FAMILY:&str="OpenAI.Codex_2p2nqsd0c76g0";
const MAX_HEADER:usize=32*1024;
const MAX_RESPONSE:usize=2*1024*1024;
const DEADLINE:Duration=Duration::from_secs(30);

#[derive(Debug,PartialEq,Eq)]
struct Callback<'a>{host:&'a str,authority:&'a str,port:u16,target:&'a str,success:bool}
fn parse_callback(header:&str)->Option<Callback<'_>>{
    if !header.ends_with("\r\n\r\n"){return None}
    let mut lines=header[..header.len()-4].split("\r\n");
    let mut parts=lines.next()?.split(' ');
    if parts.next()?!="GET"{return None}
    let target=parts.next()?;
    if !matches!(parts.next(),Some("HTTP/1.1"|"HTTP/1.0"))||parts.next().is_some(){return None}
    let (path,query)=target.split_once('?')?;
    if !matches!(path,"/auth/callback"|"/success") || query.is_empty() || !target.bytes().all(|b|(33..=126).contains(&b)&&b!=b'#'){return None}
    let mut authority=None;
    for line in lines{
        let (key,value)=line.split_once(':')?;
        if key.is_empty()||!key.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'){return None}
        if key.eq_ignore_ascii_case("host"){
            if authority.replace(value.trim()).is_some(){return None}
        }else if key.eq_ignore_ascii_case("transfer-encoding") || key.eq_ignore_ascii_case("upgrade"){
            return None;
        }else if key.eq_ignore_ascii_case("content-length") && value.trim()!="0"{return None;}
    }
    let authority=authority?;
    let (host,port)=authority.rsplit_once(':')?;
    let port=match port{"1455"=>1455,"1457"=>1457,_=>return None};
    if !host.eq_ignore_ascii_case("localhost") && host!="127.0.0.1" && host!="[::1]"{return None}
    Some(Callback{host,authority,port,target,success:path=="/success"})
}

#[derive(Clone,Copy)]
struct Row{local:SocketAddr,remote:SocketAddr,state:u32,pid:u32}
fn rows(v6:bool)->Option<Vec<Row>>{
    let family=if v6{AF_INET6}else{AF_INET} as u32;
    let mut bytes=0u32;
    let query=|buf:*mut std::ffi::c_void,bytes:&mut u32|unsafe{GetExtendedTcpTable(buf,bytes,0,family,TCP_TABLE_OWNER_PID_ALL,0)};
    if query(std::ptr::null_mut(),&mut bytes)!=ERROR_INSUFFICIENT_BUFFER{return None}
    for _ in 0..4{
        if !(4..=16_000_000).contains(&bytes){return None}
        let mut buf=vec![0u32;(bytes as usize+3)/4];
        let res=query(buf.as_mut_ptr().cast(),&mut bytes);
        if res==ERROR_INSUFFICIENT_BUFFER{continue}
        if res!=0||bytes<4||bytes as usize>buf.len()*4{return None}
        let n=buf[0] as usize;
        let size=if v6{std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>()}else{std::mem::size_of::<MIB_TCPROW_OWNER_PID>()};
        if n>(bytes as usize-4)/size{return None}
        let p=buf[1..].as_ptr();
        return Some(if v6{
            unsafe{std::slice::from_raw_parts(p.cast::<MIB_TCP6ROW_OWNER_PID>(),n)}.iter().map(|r|Row{
                local:SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),u16::from_be(r.dwLocalPort as u16)),
                remote:SocketAddr::new(IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),u16::from_be(r.dwRemotePort as u16)),
                state:r.dwState,pid:r.dwOwningPid}).collect()
        }else{
            unsafe{std::slice::from_raw_parts(p.cast::<MIB_TCPROW_OWNER_PID>(),n)}.iter().map(|r|Row{
                local:SocketAddr::new(IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())),u16::from_be(r.dwLocalPort as u16)),
                remote:SocketAddr::new(IpAddr::V4(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes())),u16::from_be(r.dwRemotePort as u16)),
                state:r.dwState,pid:r.dwOwningPid}).collect()
        })
    }
    None
}
fn owner(address:SocketAddr,peer:Option<SocketAddr>)->Option<u32>{
    if !address.ip().is_loopback(){return None}
    let all=rows(address.is_ipv6())?;
    let mut matches=all.iter().filter(|r|r.local==address&&match peer{
        None=>r.state==MIB_TCP_STATE_LISTEN as u32,
        Some(p)=>r.state==MIB_TCP_STATE_ESTAB as u32&&r.remote==p,
    });
    let row=matches.next()?;
    (matches.next().is_none()&&row.pid!=0).then_some(row.pid)
}
struct Process(HANDLE);
impl Drop for Process{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
impl Process{
    fn open(pid:u32)->Option<Self>{
        let mut a=0;let mut b=0;
        if unsafe{ProcessIdToSessionId(pid,&mut a)}==0||unsafe{ProcessIdToSessionId(GetCurrentProcessId(),&mut b)}==0||a!=b{return None}
        let handle=unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_SYNCHRONIZE,0,pid)};
        if handle.is_null(){None}else{Some(Self(handle))}
    }
    fn alive(&self)->bool{(unsafe{WaitForSingleObject(self.0,0)})==WAIT_TIMEOUT}
    fn image(&self)->Option<PathBuf>{
        let mut data=vec![0u16;32768];let mut len=data.len() as u32;
        if unsafe{QueryFullProcessImageNameW(self.0,0,data.as_mut_ptr(),&mut len)}==0||len==0||len as usize>data.len(){return None}
        Some(PathBuf::from(OsString::from_wide(&data[..len as usize])))
    }
}
fn wide(s:&OsStr)->Vec<u16>{s.encode_wide().chain(Some(0)).collect()}
fn package_roots()->Option<Vec<PathBuf>>{
    let name=wide(OsStr::new(FAMILY));let mut count=0;let mut size=0;
    if unsafe{GetPackagesByPackageFamily(name.as_ptr(),&mut count,std::ptr::null_mut(),&mut size,std::ptr::null_mut())}!=ERROR_INSUFFICIENT_BUFFER{return None}
    if !(1..=16).contains(&count)||!(1..=32768).contains(&size){return None}
    let mut ptrs=vec![std::ptr::null_mut();count as usize];let mut buf=vec![0u16;size as usize];
    if unsafe{GetPackagesByPackageFamily(name.as_ptr(),&mut count,ptrs.as_mut_ptr(),&mut size,buf.as_mut_ptr())}!=0||count as usize>ptrs.len()||size as usize>buf.len(){return None}
    let mut result=Vec::new();
    for ptr in ptrs.into_iter().take(count as usize){
        let addr=ptr as usize;let base=buf.as_ptr() as usize;
        if addr<base||addr>=base+buf.len()*2||(addr-base)%2!=0{return None}
        let rest=&buf[(addr-base)/2..];let end=rest.iter().position(|v|*v==0)?;
        if end==0{return None}
        let raw=&rest[..end];let full=OsString::from_wide(raw).to_string_lossy().to_ascii_lowercase();
        if !full.starts_with("openai.codex_")||!full.ends_with("__2p2nqsd0c76g0"){continue}
        let mut out=vec![0u16;32768];let mut len=out.len() as u32;
        if unsafe{GetPackagePathByFullName(ptr,&mut len,out.as_mut_ptr())}==0&&len>1&&len as usize<=out.len(){
            let root=PathBuf::from(OsString::from_wide(&out[..len as usize-1]));
            if root.is_absolute(){result.push(root)}
        }
    }
    Some(result)
}
fn same_path(a:&Path,b:&Path)->bool{
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}
fn hash(path:&Path)->Option<[u8;32]>{
    let mut f=File::open(path).ok()?;let mut sha=Sha256::new();let mut b=[0u8;65536];
    if f.metadata().ok()?.len()>1024*1024*1024{return None}
    loop{let n=f.read(&mut b).ok()?;if n==0{break}sha.update(&b[..n]);}
    Some(sha.finalize().into())
}
fn trusted_image(process:&Process)->bool{
    let Some(path)=process.image()else{return false};
    let Some(roots)=package_roots()else{return false};
    // Registered Store package location or the app's unpackaged copied Codex
    // helper, whose entire image must match a registered package resource.
    let allowed_packaged=roots.iter().any(|r|[r.join(r"app\ChatGPT.exe"),r.join(r"app\resources\codex.exe")].iter().any(|p|same_path(p,&path)));
    if allowed_packaged{return process.alive()}
    if !path.file_name().is_some_and(|p|p.to_string_lossy().eq_ignore_ascii_case("codex.exe")){return false}
    let Some(local)=std::env::var_os("LOCALAPPDATA").map(PathBuf::from)else{return false};
    let parent=local.join(r"OpenAI\Codex\bin");
    let Some(folder)=path.parent()else{return false};
    let Some(hash_folder)=folder.file_name()else{return false};
    let hf=hash_folder.to_string_lossy();
    if !(8..=64).contains(&hf.len())||!hf.bytes().all(|b|b.is_ascii_hexdigit())||!folder.parent().is_some_and(|p|same_path(p,&parent)){return false}
    let Some(actual)=hash(&path)else{return false};
    roots.iter().any(|r|hash(&r.join(r"app\resources\codex.exe")).is_some_and(|expected|expected==actual))&&process.alive()
}
fn relay_socket(callback:&Callback<'_>,expected:Option<u32>)->Option<(TcpStream,u32)>{
    let v4=IpAddr::V4(Ipv4Addr::LOCALHOST);let v6=IpAddr::V6(Ipv6Addr::LOCALHOST);
    let addrs=if callback.host.eq_ignore_ascii_case("localhost"){vec![v4,v6]}else if callback.host=="127.0.0.1"{vec![v4]}else{vec![v6]};
    for ip in addrs{
        let dest=SocketAddr::new(ip,callback.port);
        let Some(pid)=owner(dest,None)else{continue};
        if expected.is_some_and(|id|id!=pid){continue}
        let Some(proc)=Process::open(pid)else{continue};
        if !trusted_image(&proc)||owner(dest,None)!=Some(pid)||!proc.alive(){continue}
        let Ok(socket)=TcpStream::connect_timeout(&dest,Duration::from_secs(2))else{continue};
        let Ok(peer)=socket.local_addr()else{continue};
        // Check the established *server side* connection before transmitting
        // the callback query; a port owner change must never receive it.
        let mut confirmed=false;
        for _ in 0..4{
            if owner(dest,Some(peer))==Some(pid)&&proc.alive(){confirmed=true;break}
            thread::sleep(Duration::from_millis(20));
        }
        if confirmed{return Some((socket,pid))}
    }
    None
}
fn read_head(s:&mut TcpStream,stop:&AtomicBool)->Option<Vec<u8>>{
    let mut head=Vec::new();let deadline=Instant::now()+Duration::from_secs(4);
    s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    while head.len()<MAX_HEADER&&!stop.load(Ordering::Acquire)&&Instant::now()<deadline{
        let mut b=[0u8;1];s.read_exact(&mut b).ok()?;head.push(b[0]);
        if head.ends_with(b"\r\n\r\n"){return Some(head)}
    }
    None
}
fn deny(s:&mut TcpStream){
    let body="Local sign-in callback is unavailable. Restart sign-in in ChatGPT and try again.";
    let _=write!(s,"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body);
}
// A local success-page redirect can contain an ID token. Remember only a
// one-use digest of the *actual* URL returned by a verified callback, its
// listener PID and a short expiry; never accept an unsolicited success URL.
struct SuccessPermit{digest:[u8;32],pid:u32,at:Instant}
fn digest(authority:&str,target:&str)->[u8;32]{
    let mut sha=Sha256::new();sha.update(authority.to_ascii_lowercase().as_bytes());sha.update([0]);sha.update(target.as_bytes());sha.finalize().into()
}
fn success_redirect(header:&[u8],port:u16,pid:u32)->Option<SuccessPermit>{
    let s=std::str::from_utf8(header).ok()?;
    let mut lines=s.split("\r\n");
    let mut status=lines.next()?.split_ascii_whitespace();
    if !matches!(status.next(),Some("HTTP/1.0"|"HTTP/1.1")) || !matches!(status.next(),Some("301"|"302"|"303"|"307"|"308")){return None}
    let mut location=None;
    for line in lines{
        if line.is_empty(){break}
        let (key,value)=line.split_once(':')?;
        if key.eq_ignore_ascii_case("location")&&location.replace(value.trim()).is_some(){return None}
    }
    let raw=location?.strip_prefix("http://")?;
    let (authority,path)=raw.split_once('/')?;
    let target=&raw[authority.len()..];
    if !path.starts_with("success?")||path.len()<=8||!target.bytes().all(|b|(33..=126).contains(&b)&&b!=b'#'){return None}
    let (host,dest)=authority.rsplit_once(':')?;
    if dest!=port.to_string()||(!host.eq_ignore_ascii_case("localhost")&&host!="127.0.0.1"&&host!="[::1]"){return None}
    Some(SuccessPermit{digest:digest(authority,target),pid,at:Instant::now()})
}
fn take_success(permit:&mut Option<SuccessPermit>,cb:&Callback<'_>)->Option<u32>{
    let p=permit.as_ref()?;
    if p.at.elapsed()>Duration::from_secs(60){
        *permit=None;return None
    }
    if p.digest!=digest(cb.authority,cb.target){return None}
    permit.take().map(|p|p.pid)
}
fn response_head(s:&mut TcpStream,stop:&AtomicBool,deadline:Instant)->Option<Vec<u8>>{
    let mut head=Vec::new();
    while head.len()<MAX_HEADER&&!stop.load(Ordering::Acquire)&&Instant::now()<deadline{
        let mut b=[0u8;1];
        match s.read_exact(&mut b){
            Ok(())=>head.push(b[0]),
            Err(e) if matches!(e.kind(),std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock)=>continue,
            Err(_)=>return None,
        }
        if head.ends_with(b"\r\n\r\n"){return Some(head)}
    }
    None
}
fn serve(mut client:TcpStream,stop:&AtomicBool,permit:&mut Option<SuccessPermit>){serve_with(&mut client,stop,permit,relay_socket)}
fn serve_with(client:&mut TcpStream,stop:&AtomicBool,permit:&mut Option<SuccessPermit>,connect:impl FnOnce(&Callback<'_>,Option<u32>)->Option<(TcpStream,u32)>){
    let _=client.set_write_timeout(Some(Duration::from_secs(2)));
    let Some(mut head)=read_head(client,stop)else{deny(client);return};
    // No persistent copies of a callback URL. The query goes only to the
    // verified local listener, with the original Host and no browser cookies,
    // Referer, proxy authorization headers, or other request headers.
    let relay=(||{
        let cb=parse_callback(std::str::from_utf8(&head).ok()?)?;
        let expected=if cb.success{Some(take_success(permit,&cb)?)}else{None};
        let (mut socket,pid)=connect(&cb,expected)?;
        if expected.is_some_and(|id|id!=pid){return None}
        socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
        socket.set_write_timeout(Some(Duration::from_secs(2))).ok()?;
        if stop.load(Ordering::Acquire){return None}
        write!(socket,"GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",cb.target,cb.authority).ok()?;
        Some((socket,pid,cb.port,cb.success))
    })();
    head.fill(0);
    let Some((mut socket,pid,port,success))=relay else{deny(client);return};
    // Relay only the response from this exact established connection.
    // Redirects are delivered to Chrome; Chrome still routes external pages
    // through Xray. Never follow a redirect from this guard.
    let expires=Instant::now()+DEADLINE;
    let Some(mut header)=response_head(&mut socket,stop,expires)else{deny(client);return};
    let next=if !success{success_redirect(&header,port,pid)}else{None};
    let mut total=header.len();
    let sent=client.write_all(&header).is_ok();header.fill(0);
    if !sent{return}
    if !success{*permit=next;}
    let mut buf=[0u8;16384];
    while !stop.load(Ordering::Acquire)&&Instant::now()<expires&&total<MAX_RESPONSE{
        let limit=(MAX_RESPONSE-total).min(buf.len());
        let n=match socket.read(&mut buf[..limit]){
            Ok(n)=>n,
            Err(e) if matches!(e.kind(),std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock)=>continue,
            Err(_)=>break,
        };
        if n==0{break}
        if client.write_all(&buf[..n]).is_err(){break}
        total+=n;
    }
    buf.fill(0);
}

pub(crate) struct Guard{port:u16,stop:Arc<AtomicBool>,_reservation:TcpListener}
impl Guard{
    pub(crate) fn start()->std::io::Result<Self>{
        let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0))?;
        let port=listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        // Reserve the exact port until Xray is stopped, even if the worker
        // exits early; never allow another listener to inherit callback traffic.
        let reservation=listener.try_clone()?;
        let stop=Arc::new(AtomicBool::new(false));let running=stop.clone();
        thread::Builder::new().name("oauth-callback".into()).spawn(move||{
            let mut permit=None;
            while !running.load(Ordering::Acquire){
                match listener.accept(){
                    Ok((socket,peer)) if peer.ip().is_loopback()=>serve(socket,&running,&mut permit),
                    Ok((_,_))=>{},
                    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(30)),
                    Err(_)=>break,
                }
            }
        })?;
        Ok(Self{port,stop,_reservation:reservation})
    }
    pub(crate) fn port(&self)->u16{self.port}
}
impl Drop for Guard{fn drop(&mut self){self.stop.store(true,Ordering::Release)}}

#[cfg(test)]
mod tests{
    use super::*;
    fn request(host:&str,path:&str)->String{format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n")}
    #[test]fn callback_literals_and_ports_only(){
        for host in ["localhost","127.0.0.1","[::1]"]{for port in PORTS{
            let h=format!("{host}:{port}");let req=request(&h,"/auth/callback?state=synthetic");
            let cb=parse_callback(&req).unwrap();assert_eq!(cb.port,port);assert_eq!(cb.authority,h);
        }}
        for h in ["localhost:1","127.0.0.2:1455","localhost.:1455","[::ffff:127.0.0.1]:1455","example.invalid:1455","localhost:01455","foo.localhost:1457"]{
            assert!(parse_callback(&request(h,"/auth/callback?x")).is_none());
        }
    }
    #[test]fn strict_callback_path_method_host(){
        for p in ["/","/success","/success?","/success/fake?x","/auth/callback","/auth/callback?","/auth/callback/anything?x","/auth%2fcallback?x","http://localhost:1455/auth/callback?x","/auth/callback?x#fragment"]{assert!(parse_callback(&request("127.0.0.1:1455",p)).is_none());}
        for h in ["Host: localhost:1455\r\nHost: localhost:1455","Host: localhost:1455\r\nTransfer-Encoding: chunked","Host: localhost:1455\r\nContent-Length: 1","Host: localhost:1455\r\nUpgrade: websocket"]{
            assert!(parse_callback(&format!("GET /auth/callback?x HTTP/1.1\r\n{h}\r\n\r\n")).is_none());
        }
        assert!(parse_callback("POST /auth/callback?x HTTP/1.1\r\nHost: localhost:1455\r\n\r\n").is_none());
    }
    #[test]fn local_success_redirect_requires_exact_one_time_grant(){
        let b=b"HTTP/1.1 302 Found\r\nLocation: http://localhost:1455/success?synthetic=only\r\n\r\n";
        let mut permit=success_redirect(b,1455,321);
        let wrong=request("localhost:1455","/success?synthetic=wrong");
        assert_eq!(take_success(&mut permit,&parse_callback(&wrong).unwrap()),None);
        let ok=request("localhost:1455","/success?synthetic=only");
        assert_eq!(take_success(&mut permit,&parse_callback(&ok).unwrap()),Some(321));
        assert_eq!(take_success(&mut permit,&parse_callback(&ok).unwrap()),None);
        assert!(success_redirect(b,1457,321).is_none());
        assert!(success_redirect(b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/success?x\r\n\r\n",1455,321).is_none());
        assert!(success_redirect(b"HTTP/1.1 302 Found\r\nLocation: http://localhost:1455/other?x\r\n\r\n",1455,321).is_none());
        assert!(success_redirect(b"HTTP/1.1 200 OK\r\nLocation: http://localhost:1455/success?x\r\n\r\n",1455,321).is_none());
    }
    #[test]fn native_owner_reverse_tuple(){
        let l=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
        let addr=l.local_addr().unwrap();let pid=std::process::id();assert_eq!(owner(addr,None),Some(pid));
        let client=TcpStream::connect(addr).unwrap();let (_server,peer)=l.accept().unwrap();
        assert_eq!(owner(addr,Some(peer)),Some(pid));assert_eq!(client.local_addr().unwrap(),peer);
        assert!(Process::open(pid).is_some_and(|p|!trusted_image(&p)));
    }
    #[test]fn sanitized_callback_and_delayed_redirect_relay(){
        let origin=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
        let addr=origin.local_addr().unwrap();
        let target=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
        let port=target.local_addr().unwrap();
        let server=thread::spawn(move||{
            let (mut socket,_)=origin.accept().unwrap();
            let gate=AtomicBool::new(false);
            let request=read_head(&mut socket,&gate).unwrap();
            assert_eq!(request,b"GET /auth/callback?state=synthetic HTTP/1.1\r\nHost: localhost:1457\r\nConnection: close\r\n\r\n");
            thread::sleep(Duration::from_millis(2200));
            socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/success\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let worker=thread::spawn(move||{
            let (mut socket,_)=target.accept().unwrap();let stop=AtomicBool::new(false);
            serve_with(&mut socket,&stop,&mut None,|_,_|TcpStream::connect(addr).ok().map(|s|(s,123)));
        });
        let mut client=TcpStream::connect(port).unwrap();client.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        client.write_all(b"GET /auth/callback?state=synthetic HTTP/1.1\r\nHost: localhost:1457\r\nCookie: sample=mock\r\nReferer: https://example.invalid/fixture\r\nProxy-Authorization: mock\r\n\r\n").unwrap();
        let mut reply=String::new();client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 302"));assert!(reply.contains("https://example.invalid/success"));server.join().unwrap();worker.join().unwrap();
    }
    #[test]fn guard_denies_other_path_locally(){
        let guard=Guard::start().unwrap();let mut client=TcpStream::connect((Ipv4Addr::LOCALHOST,guard.port())).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        client.write_all(request("localhost:1455","/not-callback?synthetic").as_bytes()).unwrap();
        let mut response=String::new();client.read_to_string(&mut response).unwrap();assert!(response.starts_with("HTTP/1.1 403"));
        assert!(!response.contains("synthetic"));
    }
}
