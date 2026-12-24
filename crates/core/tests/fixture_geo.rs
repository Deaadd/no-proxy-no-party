#![cfg(windows)]
// Pure synthetic HTTP/JSON responses and debug in-memory controller only.
// Never invokes a real IP lookup service or accesses a real profile.
use proxy_manager_core::{geo::{parse_geo_body,parse_egress_http,ConnectionInfo},SafeResult};
use std::io::Cursor;
const BODY:&[u8]=br#"{"ip":"203.0.113.42","country":"Test Country","country_code":"TC","isp":"Fixture ISP","asn_organization":"Fixture ASN Owner","asn":64512}"#;

fn parse_http(data:&[u8])->SafeResult<ConnectionInfo>{parse_egress_http(&mut Cursor::new(data))}
fn response(headers:&str,body:&[u8])->Vec<u8>{
    let mut r=format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n").into_bytes();
    r.extend_from_slice(body);r
}
fn normal(body:&[u8])->Vec<u8>{response(&format!("Content-Type: application/json\r\nContent-Length: {}",body.len()),body)}

#[test]
fn documented_ipv4_fields_and_no_invented_datacenter(){
    let info=parse_geo_body(BODY).unwrap();
    assert_eq!(info.ip,"203.0.113.42");
    assert_eq!(info.country.as_deref(),Some("Test Country"));
    assert_eq!(info.provider.as_deref(),Some("Fixture ISP"));
    assert_eq!(info.asn.as_deref(),Some("AS64512"));
    assert!(info.data_center.is_none());
    assert!(info.checked_at>0);
}
#[test]
fn ipv6_optional_field_fallback_and_missing_data(){
    let info=parse_geo_body(br#"{"ip":"2001:0db8:0:0::2","country_code":"TC","asn_organization":"Fixture ASN Owner","asn":"AS64513"}"#).unwrap();
    assert_eq!(info.ip,"2001:db8::2");
    assert_eq!(info.country.as_deref(),Some("TC"));
    assert_eq!(info.provider.as_deref(),Some("Fixture ASN Owner"));
    assert_eq!(info.asn.as_deref(),Some("AS64513"));
    let sparse=parse_geo_body(br#"{"ip":"203.0.113.42"}"#).unwrap();
    assert!(sparse.country.is_none()&&sparse.provider.is_none()&&sparse.asn.is_none()&&sparse.data_center.is_none());
}
#[test]
fn invalid_local_or_mapped_private_ip_denied(){
    for ip in ["127.0.0.1","0.0.0.0","10.0.0.1","192.168.1.1","169.254.1.1","224.0.0.1",
               "255.255.255.255","::","::1","fc00::1","fe80::1","ff00::1",
               "::ffff:127.0.0.1","::ffff:192.168.1.1","invalid","malformed\r\nip"] {
        let v=serde_json::json!({"ip":ip});
        assert!(parse_geo_body(&serde_json::to_vec(&v).unwrap()).is_err(),"accepted {ip}");
    }
}
#[test]
fn abusive_or_missing_metadata_not_displayed(){
    let v=serde_json::json!({"ip":"203.0.113.42","country":"x\u{0000}y",
                           "isp":"a".repeat(257),"asn":4294967296u64,"data_center":"unverified claim"});
    let info=parse_geo_body(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(info.country.is_none()&&info.provider.is_none()&&info.asn.is_none()&&info.data_center.is_none());
    let info=parse_geo_body(br#"{"ip":"203.0.113.42","asn":0}"#).unwrap();assert!(info.asn.is_none());
    let info=parse_geo_body(br#"{"ip":"203.0.113.42","asn":4294967295}"#).unwrap();assert_eq!(info.asn.as_deref(),Some("AS4294967295"));
}
#[test]
fn json_missing_ip_non_json_and_large_denied(){
    for b in [&b"not-json"[..],&b"{}"[..],&b"[]"[..],&b"<html>fixture marker</html>"[..]]{
        let error=parse_geo_body(b).err().unwrap();assert!(!error.contains("fixture marker"));
    }
    let huge=vec![b'a';65537];assert!(parse_geo_body(&huge).is_err());
}
#[test]
fn http_content_length_and_connection_close_valid(){
    let info=parse_http(&normal(BODY)).unwrap();assert_eq!(info.ip,"203.0.113.42");
    let info=parse_http(&response("Content-Type: application/json; charset=utf-8\r\nConnection: close",BODY)).unwrap();
    assert_eq!(info.asn.as_deref(),Some("AS64512"));
}
#[test]
fn http_chunked_with_extension_and_trailer_valid(){
    let mut b=b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for c in BODY.chunks(7){
        b.extend(format!("{:x};fixture=1\r\n",c.len()).as_bytes());b.extend(c);b.extend(b"\r\n");
    }
    b.extend(b"0\r\nX-Fixture: ok\r\n\r\n");
    assert_eq!(parse_http(&b).unwrap().ip,"203.0.113.42");
}
#[test]
fn redirect_rate_limit_and_error_status_denied(){
    for status in ["301 Moved","302 Found","429 Too Many Requests","407 Proxy Authentication Required","500 Error","204 No Content"] {
        let mut b=format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",BODY.len()).into_bytes();b.extend(BODY);
        assert!(parse_http(&b).is_err(),"accepted status {status}");
    }
}
#[test]
fn ambiguous_framing_and_non_json_or_compression_denied(){
    let length=BODY.len();
    let cases=[
        format!("Content-Length: {length}\r\nContent-Length: {length}"),
        format!("Content-Length: {length}\r\nTransfer-Encoding: chunked"),
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked".into(),
        "Transfer-Encoding: gzip, chunked".into(),
        format!("Content-Length: {length}\r\nContent-Encoding: gzip"),
        format!("Content-Length: {length}\r\nContent-Type: text/html"),
        format!("Content-Length : {length}"),
        format!("Content-Length: +{length}"),
        format!("X-Bad\rKey: value\r\nContent-Length: {length}"),
        format!("X-Bad: val\rue\r\nContent-Length: {length}"),
        format!(" Content-Length: {length}"),
    ];
    for headers in cases {assert!(parse_http(&response(&headers,BODY)).is_err(),"accepted malformed headers: {headers:?}");}
}
#[test]
fn truncated_and_oversized_http_denied(){
    assert!(parse_http(&response(&format!("Content-Length: {}",BODY.len()+1),BODY)).is_err());
    assert!(parse_http(&response("Content-Length: 65537",b"")).is_err());
    assert!(parse_http(&response("Content-Type: application/json",&vec![b'a';65537])).is_err());
    assert!(parse_http(&response(&format!("X-Fixture: {}", "a".repeat(4097)),BODY)).is_err());
    let mut headers=String::new();for i in 0..7{headers.push_str(&format!("X-Fix-{i}: {}\r\n","a".repeat(3000)));}
    headers.push_str(&format!("Content-Length: {}",BODY.len()));
    assert!(parse_http(&response(&headers,BODY)).is_err());
}
#[test]
fn malformed_chunked_denied(){
    for b in [&b"xyz\r\nxx\r\n0\r\n\r\n"[..],&b"10001\r\n"[..],&b"10\r\nshort"[..],
              &b"1\r\naXX0\r\n\r\n"[..],&b"1\r\na\r\n0\r\n"[..],&b"+1\r\na\r\n0\r\n\r\n"[..]]{
        assert!(parse_http(&response("Transfer-Encoding: chunked",b)).is_err());
    }
    let mut b=format!("{:x}\r\n",BODY.len()).into_bytes();b.extend(BODY);b.extend(b"\r\n0\r\nMalformedTrailer\r\n\r\n");
    assert!(parse_http(&response("Transfer-Encoding: chunked",&b)).is_err());
}
#[cfg(debug_assertions)]
#[test]
fn synthetic_controller_snapshot_never_keeps_stale_egress(){
    use proxy_manager_core::{controller::Controller,model::ProxyProfile};
    let mut c=Controller::fixture();
    assert!(c.check_connection_info().is_err());
    assert!(c.snapshot().status.connection_info.is_none());
    let p=ProxyProfile{host:"fixture.invalid".into(),port:12345,username:"fixture".into(),password:String::new(),..Default::default()};
    c.save(p.clone()).unwrap();c.connect().unwrap();c.check_connection_info().unwrap();
    assert_eq!(c.snapshot().status.connection_info.unwrap().ip,"203.0.113.42");
    c.disconnect().unwrap();assert!(c.snapshot().status.connection_info.is_none());
    let mut other=p;other.host="other.invalid".into();c.save(other).unwrap();
    assert!(c.snapshot().status.connection_info.is_none());
    assert!(c.check_connection_info().is_err());
}

