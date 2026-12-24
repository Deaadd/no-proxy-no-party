#![cfg(windows)]
// Pure synthetic binary HTTP bodies for bounded speed measurement. No real
// speed endpoint, account, profile, or network socket is used.
use proxy_manager_core::geo::read_http_body;
use std::io::{Cursor,Read};
use std::sync::atomic::{AtomicBool,Ordering};
const SIZE:usize=1_048_576;
fn response(headers:&str,body:&[u8])->Vec<u8>{
    let mut r=format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n").into_bytes();r.extend_from_slice(body);r
}
#[test]
fn exact_one_mib_binary_body(){
    let body=vec![0xA5;SIZE];
    let r=response(&format!("Content-Length: {SIZE}\r\nContent-Type: application/octet-stream"),&body);
    let cancel=AtomicBool::new(false);
    let got=read_http_body(&mut Cursor::new(r),SIZE,false,Some(&cancel)).unwrap();
    assert_eq!(got.len(),SIZE);assert_eq!(got,body);
}
#[test]
fn exact_chunked_binary_body(){
    let mut r=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
    for _ in 0..2 {
        r.extend(format!("{:x}\r\n",SIZE/2).as_bytes());r.extend(vec![0x5A;SIZE/2]);r.extend(b"\r\n");
    }
    r.extend(b"0\r\n\r\n");
    assert_eq!(read_http_body(&mut Cursor::new(r),SIZE,false,None).unwrap().len(),SIZE);
}
#[test]
fn oversized_and_truncated_bodies_rejected(){
    let too_large=response(&format!("Content-Length: {}",SIZE+1),b"");
    assert!(read_http_body(&mut Cursor::new(too_large),SIZE,false,None).is_err());
    let truncated=response(&format!("Content-Length: {SIZE}"),b"short");
    assert!(read_http_body(&mut Cursor::new(truncated),SIZE,false,None).is_err());
    let close_delimited=response("Connection: close",&vec![0;SIZE+1]);
    assert!(read_http_body(&mut Cursor::new(close_delimited),SIZE,false,None).is_err());
    let mut chunked=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    chunked.extend(format!("{:x}\r\n",SIZE+1).as_bytes());
    assert!(read_http_body(&mut Cursor::new(chunked),SIZE,false,None).is_err());
}
#[test]
fn short_but_valid_response_not_confused_with_exact_sample(){
    let r=response("Content-Length: 3",b"abc");
    let body=read_http_body(&mut Cursor::new(r),SIZE,false,None).unwrap();
    assert_eq!(body.len(),3);
    assert_ne!(body.len(),SIZE); // gateway requires exact SIZE before publishing speed
}
#[test]
fn invalid_limits_and_bad_status_or_encoding_rejected(){
    let r=response("Content-Length: 1",b"x");
    assert!(read_http_body(&mut Cursor::new(&r),0,false,None).is_err());
    assert!(read_http_body(&mut Cursor::new(&r),SIZE+1,false,None).is_err());
    let compressed=response("Content-Length: 1\r\nContent-Encoding: gzip",b"x");
    assert!(read_http_body(&mut Cursor::new(compressed),SIZE,false,None).is_err());
    assert!(read_http_body(&mut Cursor::new(b"HTTP/1.1 302 Found\r\nLocation: https://fixture.invalid/\r\nContent-Length: 0\r\n\r\n"),SIZE,false,None).is_err());
}
#[test]
fn cancel_prevents_reads_and_mid_stream_aborts(){
    struct CountRead<'a>{bytes:Cursor<Vec<u8>>,calls:usize,cancel:&'a AtomicBool,threshold:usize}
    impl Read for CountRead<'_>{
      fn read(&mut self,buf:&mut[u8])->std::io::Result<usize>{
        self.calls+=1;
        if self.calls>=self.threshold{self.cancel.store(true,Ordering::Release);}
        let n=buf.len().min(1);self.bytes.read(&mut buf[..n])
      }
    }
    let body=response("Content-Length: 3",b"abc");
    let cancel=AtomicBool::new(true);
    let mut reader=CountRead{bytes:Cursor::new(body.clone()),calls:0,cancel:&cancel,threshold:15};
    assert!(read_http_body(&mut reader,SIZE,false,Some(&cancel)).is_err());assert_eq!(reader.calls,0);
    cancel.store(false,Ordering::Release);
    let mut reader=CountRead{bytes:Cursor::new(body),calls:0,cancel:&cancel,threshold:15};
    assert!(read_http_body(&mut reader,SIZE,false,Some(&cancel)).is_err());assert_eq!(reader.calls,15);
}
#[cfg(debug_assertions)]
#[test]
fn fixture_speed_requires_connected_and_does_not_leave_stale_results(){
    use proxy_manager_core::{controller::Controller,model::ProxyProfile};
    let mut c=Controller::fixture();let cancel=AtomicBool::new(false);
    assert!(c.speed_test(&cancel).is_err());
    let p=ProxyProfile{host:"fixture.invalid".into(),port:12345,..Default::default()};
    c.save(p).unwrap();c.connect().unwrap();c.speed_test(&cancel).unwrap();
    assert!(c.snapshot().status.diagnostics.speed_mbps.is_some());
    cancel.store(true,Ordering::Release);let _=c.speed_test(&cancel);
    assert!(c.snapshot().status.diagnostics.speed_mbps.is_none());
    c.disconnect().unwrap();assert!(c.snapshot().status.diagnostics.speed_mbps.is_none());
    assert!(c.snapshot().status.diagnostics.latency_ms.is_none());
}

