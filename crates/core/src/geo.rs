use crate::SafeResult;
use serde::Serialize;
use serde_json::Value;
use std::io::Read;
use std::net::IpAddr;
use std::time::{Duration,Instant,SystemTime,UNIX_EPOCH};
use std::sync::atomic::{AtomicBool,Ordering};

const MAX_HEADER:usize=16384;
const MAX_BODY:usize=65536;
const DEADLINE:Duration=Duration::from_secs(10);
const UNAVAILABLE:&str="Сервис IP.SB не вернул подтверждённые данные через прокси.";

#[derive(Clone,Serialize)]
#[serde(rename_all="camelCase")]
pub struct ConnectionInfo{
    pub ip:String,pub country:Option<String>,pub provider:Option<String>,pub asn:Option<String>,
    pub data_center:Option<String>,pub checked_at:u64,
}
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
#[cfg(debug_assertions)]
pub fn fixture_info()->ConnectionInfo{ConnectionInfo{ip:"203.0.113.42".into(),country:Some("Test Country".into()),provider:Some("Synthetic Network".into()),asn:Some("AS64512".into()),data_center:None,checked_at:now()}}
fn clean(v:Option<&Value>)->Option<String>{
    let s=v?.as_str()?.trim();
    if s.is_empty() || s.len()>256 || s.chars().any(|c|c.is_control()){None}else{Some(s.to_owned())}
}
pub fn parse_geo_body(body:&[u8])->SafeResult<ConnectionInfo>{
    if body.len()>MAX_BODY{return Err(UNAVAILABLE.into());}
    let v:Value=serde_json::from_slice(body).map_err(|_|UNAVAILABLE)?;
    let raw_ip=v.get("ip").and_then(Value::as_str).ok_or(UNAVAILABLE)?;
    let address=raw_ip.parse::<IpAddr>().map_err(|_|UNAVAILABLE)?;
    let bad_v4=|a:std::net::Ipv4Addr|a.is_private()||a.is_loopback()||a.is_unspecified()||a.is_link_local()||a.is_multicast()||a.is_broadcast();
    let invalid=match address{
        IpAddr::V4(a)=>bad_v4(a),
        IpAddr::V6(a)=>a.to_ipv4_mapped().map(bad_v4).unwrap_or(false)||a.is_loopback()||a.is_unspecified()||a.is_multicast()||a.is_unique_local()||a.is_unicast_link_local(),
    };
    if invalid{return Err(UNAVAILABLE.into());}
    let country=clean(v.get("country")).or_else(||clean(v.get("country_code")));
    let provider=clean(v.get("isp")).or_else(||clean(v.get("asn_organization"))).or_else(||clean(v.get("organization")));
    let asn=v.get("asn").and_then(|a|a.as_u64().or_else(||a.as_str()?.strip_prefix("AS").unwrap_or(a.as_str()?).parse::<u64>().ok()))
        .filter(|n|*n>0&&*n<=u32::MAX as u64).map(|n|format!("AS{n}"));
    // The documented public IP.SB /geoip endpoint identifies network/ASN, not a physical data center.
    Ok(ConnectionInfo{ip:address.to_string(),country,provider,asn,data_center:None,checked_at:now()})
}
fn exact(r:&mut impl Read,n:usize,deadline:Instant,cancel:Option<&AtomicBool>)->SafeResult<Vec<u8>>{
    let mut b=vec![0;n];let mut i=0;
    while i<n{
        if cancel.is_some_and(|c|c.load(Ordering::Acquire))||Instant::now()>=deadline{return Err(UNAVAILABLE.into());}
        let k=r.read(&mut b[i..]).map_err(|_|UNAVAILABLE)?;
        if k==0{return Err(UNAVAILABLE.into());}i+=k;
    }Ok(b)
}
fn line(r:&mut impl Read,max:usize,deadline:Instant,cancel:Option<&AtomicBool>)->SafeResult<String>{
    let mut v=Vec::new();
    for _ in 0..max{
        let b=exact(r,1,deadline,cancel)?[0];v.push(b);
        if v.ends_with(b"\r\n"){v.truncate(v.len()-2);return String::from_utf8(v).map_err(|_|UNAVAILABLE.into());}
        if b==b'\n'{return Err(UNAVAILABLE.into());}
    }
    Err(UNAVAILABLE.into())
}
pub fn parse_egress_http(stream:&mut impl Read)->SafeResult<ConnectionInfo>{
    parse_geo_body(&read_http_body(stream,MAX_BODY,true,None)?)
}
pub fn read_http_body(stream:&mut impl Read,limit:usize,expect_json:bool,cancel:Option<&AtomicBool>)->SafeResult<Vec<u8>>{
    if limit==0||limit>1_048_576{return Err(UNAVAILABLE.into());}
    let deadline=Instant::now()+DEADLINE;
    let status=line(stream,1024,deadline,cancel)?;
    let mut words=status.split_ascii_whitespace();
    if !matches!(words.next(),Some("HTTP/1.1"|"HTTP/1.0")) || words.next()!=Some("200"){return Err(UNAVAILABLE.into());}
    let mut total=status.len();let mut length=None;let mut chunked=false;let mut te=false;
    loop{
        let h=line(stream,4096,deadline,cancel)?;total+=h.len()+2;
        if total>MAX_HEADER{return Err(UNAVAILABLE.into());}
        if h.is_empty(){break;}
        if h.starts_with([' ','\t']){return Err(UNAVAILABLE.into());}
        let (key,value)=h.split_once(':').ok_or(UNAVAILABLE)?;
        if key.is_empty()||!key.bytes().all(|b|b.is_ascii_alphanumeric()||b"!#$%&'*+-.^_`|~".contains(&b))||value.chars().any(|c|c.is_control()&&c!='\t'){return Err(UNAVAILABLE.into());}
        let value=value.trim();
        match key.to_ascii_lowercase().as_str(){
            "content-length"=>{if length.is_some()||value.is_empty()||!value.bytes().all(|b|b.is_ascii_digit()){return Err(UNAVAILABLE.into());}let n=value.parse::<usize>().map_err(|_|UNAVAILABLE)?;if n>limit{return Err(UNAVAILABLE.into());}length=Some(n);},
            "transfer-encoding"=>{if te||!value.eq_ignore_ascii_case("chunked"){return Err(UNAVAILABLE.into());}te=true;chunked=true;},
            "content-encoding"=>if !value.eq_ignore_ascii_case("identity"){return Err(UNAVAILABLE.into());},
            "content-type"=>if expect_json&&!value.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"){return Err(UNAVAILABLE.into());},
            _=>{}
        }
    }
    if chunked&&length.is_some(){return Err(UNAVAILABLE.into());}
    let body=if let Some(n)=length{exact(stream,n,deadline,cancel)?}
    else if chunked{
        let mut out=Vec::new();let mut chunks=0;
        loop{
            chunks+=1;if chunks>1000{return Err(UNAVAILABLE.into());}
            let h=line(stream,1024,deadline,cancel)?;let hex=h.split(';').next().unwrap_or("").trim();
            if hex.is_empty()||!hex.bytes().all(|b|b.is_ascii_hexdigit()){return Err(UNAVAILABLE.into());}
            let n=usize::from_str_radix(hex,16).map_err(|_|UNAVAILABLE)?;
            if n>limit.saturating_sub(out.len()){return Err(UNAVAILABLE.into());}
            if n==0{
                let mut trailers=0;loop{let l=line(stream,4096,deadline,cancel)?;trailers+=l.len()+2;if trailers>MAX_HEADER{return Err(UNAVAILABLE.into());}if l.is_empty(){break;}let(k,v)=l.split_once(':').ok_or(UNAVAILABLE)?;if k.is_empty()||!k.bytes().all(|b|b.is_ascii_alphanumeric()||b"!#$%&'*+-.^_`|~".contains(&b))||v.chars().any(|c|c.is_control()&&c!='\t')||matches!(k.to_ascii_lowercase().as_str(),"content-length"|"transfer-encoding"|"content-encoding"){return Err(UNAVAILABLE.into());}}
                break;
            }
            out.extend(exact(stream,n,deadline,cancel)?);
            if exact(stream,2,deadline,cancel)?!=b"\r\n"{return Err(UNAVAILABLE.into());}
        }out
    }else{
        let mut out=Vec::new();let mut chunk=[0u8;4096];
        loop{if cancel.is_some_and(|c|c.load(Ordering::Acquire))||Instant::now()>=deadline{return Err(UNAVAILABLE.into());}let n=stream.read(&mut chunk).map_err(|_|UNAVAILABLE)?;if n==0{break;}if out.len()+n>limit{return Err(UNAVAILABLE.into());}out.extend_from_slice(&chunk[..n]);}out
    };
    Ok(body)
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn basic(){let body=br#"{"ip":"203.0.113.42","country":"Test Country","isp":"Network","asn":64512}"#;let got=parse_geo_body(body).unwrap();assert_eq!(got.ip,"203.0.113.42");assert_eq!(got.asn.as_deref(),Some("AS64512"));assert!(got.data_center.is_none());}
    #[test]fn reject_invalid(){assert!(parse_geo_body(br#"{"ip":"127.0.0.1"}"#).is_err());assert!(parse_geo_body(b"invalid").is_err());}
}
