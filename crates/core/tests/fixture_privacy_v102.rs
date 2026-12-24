#![cfg(windows)]
// Privacy boundary: only synthetic data. Never load a real profile, access
// the legacy gateway, query live app paths or change firewall settings.
use proxy_manager_core::help::{articles,public_error,topic_for};

const PRIVATE:&str=r#"C:\Users\FixturePrivate\legacy-gateway\secret.exe username=synthetic-admin.example password=synthetic-private-pass https://proxy.fixture-private.test:54321/?token=synthetic-token IP=203.0.113.177 SID=S-1-15-2-424242 count=973849"#;
const FORBIDDEN:[&str;10]=[
    "FixturePrivate","legacy-gateway","secret.exe","synthetic-admin.example",
    "synthetic-private-pass","proxy.fixture-private.test","synthetic-token",
    "203.0.113.177","S-1-15-2-424242","973849"
];
fn no_private(text:&str){for sentinel in FORBIDDEN{assert!(!text.contains(sentinel),"private fixture sentinel escaped public boundary")}}

#[test]
fn public_error_canonical_for_same_topic_and_unknown_input(){
    for (prefix,code) in [("ProxyGateway","legacy_proxygateway"),("TLS","tls"),("IP.SB","geo_unavailable"),("DPAPI","profile_storage"),("firewall","firewall_unverified"),("unrecognized category","general")]{
        let raw=format!("{prefix} {PRIVATE}");
        assert_eq!(topic_for(&raw),code);
        let public=public_error(&raw);
        assert_eq!(public,public_error(prefix),"same category must produce stable canonical prose");
        assert!(!public.trim().is_empty());no_private(public);
    }
    let unknown=format!("unexpected unknown {PRIVATE}");
    assert_eq!(public_error(&unknown),public_error("unexpected unknown"));
    no_private(public_error(&unknown));
}

#[test]
fn help_catalog_contains_no_private_dynamic_data(){
    let all=articles();assert!(all.len()>=25);
    for a in all{
        let text=format!("{} {} {} {}",a.title,a.when,a.steps.join(" "),a.warning.unwrap_or(""));
        no_private(&text);
        for unexpected in [r"C:\Users\",r"\Users\dead\", "37 ", "10 Codex"] {
            assert!(!text.contains(unexpected),"machine-specific help text");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn controller_snapshot_main_and_secondary_failures_generic(){
    use proxy_manager_core::{controller::Controller,model::ComparisonResult};
    let mut c=Controller::fixture();
    c.fail(&format!("TLS {PRIVATE}"));
    c.state.connection_info_error=Some(format!("IP.SB {PRIVATE}"));
    c.state.diagnostics.latency_ms=None;
    c.state.diagnostics.message=Some(format!("TLS {PRIVATE}"));
    c.state.comparison_error=Some(format!("firewall {PRIVATE}"));
    c.state.comparison=vec![ComparisonResult{id:"fixture-1".into(),name:"Fixture profile".into(),available:false,
        latency_ms:None,auth_status:None,message:format!("TLS {PRIVATE}"),speed_mbps:None}];
    let snapshot=c.snapshot();
    assert!(snapshot.status.has_error);
    assert_eq!(snapshot.status.error_code.as_deref(),Some("tls"));
    assert_eq!(snapshot.status.help_topic.as_deref(),Some("tls"));
    assert!(!snapshot.status.message.is_empty());
    assert!(snapshot.status.connection_info_error.is_some());
    assert!(snapshot.status.diagnostics.message.is_some());
    assert!(snapshot.status.comparison_error.is_some());
    assert!(!snapshot.status.comparison[0].available);
    no_private(&serde_json::to_string(&snapshot.status).unwrap());
    // Internal original errors may remain available for category classification;
    // no mutation of the fixture controller or disclosure by JSON is needed.
}

#[cfg(debug_assertions)]
#[test]
fn diagnostic_connection_does_not_overclaim_authentication(){
    use proxy_manager_core::{controller::Controller,model::ProxyProfile};
    for username in ["","fixture-user"] {
        let mut c=Controller::fixture();let mut p=ProxyProfile::default();p.host="fixture.invalid".into();p.port=8123;p.username=username.into();
        c.save(p).unwrap();c.connect().unwrap();let d=c.snapshot().status.diagnostics;
        assert_eq!(d.latency_ms,Some(42));
        let auth=d.auth_status.unwrap();let result=d.message.unwrap();
        assert!(!auth.contains("HTTPS")&&!auth.contains("ICMP")&&!result.contains("HTTPS")&&!result.contains("ICMP"));
        assert!(!auth.contains("\u{443}\u{441}\u{43f}\u{435}\u{448}"),"successful tunnel does not prove auth method accepted");
        assert!(!auth.contains("fixture-user"));
        c.disconnect().unwrap();
    }
}