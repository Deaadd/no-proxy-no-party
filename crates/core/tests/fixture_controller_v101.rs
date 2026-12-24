#![cfg(all(windows,debug_assertions))]
// Debug in-memory controller only. Does not read real profiles or modify policy,
// registry, current gateway, apps or startup shortcuts.
use proxy_manager_core::{controller::Controller,history::HistoryKind,model::ProxyProfile,preferences::{CloseBehavior,StartupMode},SafeResult};

fn profile()->ProxyProfile {
    let mut p=ProxyProfile::default();
    p.host="fixture.invalid".into();p.port=8123;p.username="fixture-user-private".into();p.password="fixture-password-private".into();p
}
#[test]
fn startup_mode_selection_does_not_connect_and_remembers_off_mode(){
    let mut c=Controller::fixture();let s=c.snapshot().status;
    assert!(!s.connected&&!s.autostart);assert_eq!(s.autostart_mode,StartupMode::Tray);assert_eq!(s.close_behavior,CloseBehavior::Unset);
    c.set_autostart_mode(StartupMode::Window).unwrap();
    let s=c.snapshot().status;assert!(!s.connected&&!s.autostart);assert_eq!(s.autostart_mode,StartupMode::Window);
    c.set_autostart(true).unwrap();let s=c.snapshot().status;assert!(s.autostart&&!s.connected);assert_eq!(s.autostart_mode,StartupMode::Window);
    c.set_autostart_mode(StartupMode::Tray).unwrap();let s=c.snapshot().status;assert!(s.autostart&&!s.connected);assert_eq!(s.autostart_mode,StartupMode::Tray);
    c.set_autostart(false).unwrap();let s=c.snapshot().status;assert!(!s.autostart&&!s.connected);assert_eq!(s.autostart_mode,StartupMode::Tray);
}
#[test]
fn transition_requires_check_off_saved_profile_and_matching_selection(){
    let mut c=Controller::fixture();
    let id=c.snapshot().selected_profile_id;
    assert!(c.adopt_protection(&id).is_err());
    c.check_legacy_migration().unwrap();
    assert!(c.adopt_protection(&id).is_err());
    c.save(profile()).unwrap();
    assert!(c.adopt_protection("other").is_err());
    c.adopt_protection(&id).unwrap();
    let s=c.snapshot().status;
    assert!(s.protection_configured && s.chat_ready && s.anti_ready);
    assert!(!s.connected && !s.legacy_migration.present && !s.has_error);
    assert!(c.adopt_protection(&id).is_err());
    c.connect().unwrap();
    c.check_legacy_migration().unwrap();
    assert!(c.adopt_protection(&id).is_err());
    let s=c.snapshot().status;
    assert!(s.connected && s.protection_session_ready);
}
#[test]
fn newly_observed_legacy_invalidates_own_route_without_altering_profile(){
    let mut c=Controller::fixture();c.save(profile()).unwrap();c.setup().unwrap();c.connect().unwrap();
    let before=c.snapshot();c.check_legacy_migration().unwrap();let after=c.snapshot();
    let r=&after.status.legacy_migration;assert!(r.present&&r.checked&&!r.eligible);assert!(r.blockers.len()>=5);
    assert!(r.blockers.iter().all(|b|!b.contains("37")&&!b.contains("10")),"machine-specific counts must not be public");
    assert!(r.blockers.iter().any(|b|b.contains("\u{43f}\u{43e}\u{43a}\u{440}\u{44b}\u{442}\u{438}\u{435}")),"generic coverage blocker missing");
    assert!(before.status.connected&&before.status.protection_configured);
    assert!(!after.status.connected&&!after.status.protection_session_ready&&!after.status.protection_configured);
    assert!(after.status.protection_verdict_stale);
    assert_eq!(before.selected_profile_id,after.selected_profile_id);assert_eq!(c.profile.password,"fixture-password-private");
    assert!(!serde_json::to_string(r).unwrap().contains("fixture-password-private"));
    c.disconnect().unwrap();
}
#[test]
fn per_app_install_versions_and_individual_readonly_verification(){
    let mut c=Controller::fixture();let s=c.snapshot().status.app_protection;
    assert!(s.chatgpt.installed&&s.antigravity.installed&&s.chrome.installed);
    assert_eq!(s.chatgpt.version.as_deref(),Some("1.2.3.4"));assert_eq!(s.chrome.version.as_deref(),Some("130.0.0.0"));
    assert!(!s.chatgpt.protected&&!s.antigravity.protected&&!s.chrome.protected);
    c.setup().unwrap();c.verify_protection().unwrap();let s=c.snapshot().status.app_protection;
    assert!(s.chatgpt.protected&&s.antigravity.protected&&!s.chrome.protected);
    assert!(!s.chatgpt.changed&&!s.antigravity.changed&&!s.chrome.changed);assert!(!c.snapshot().status.connected);
}
#[test]
fn explicit_history_bounded_redacted_and_tick_does_not_append(){
    let mut c=Controller::fixture();c.save(profile()).unwrap();c.connect().unwrap();
    assert!(c.snapshot().status.history.is_empty());c.tick();assert!(c.snapshot().status.history.is_empty());
    let result=c.check_connection_info();c.record_history(HistoryKind::Geo,&result);
    let s=c.snapshot().status;assert_eq!(s.history.len(),1);assert!(s.history[0].ok&&s.history[0].kind==HistoryKind::Geo);
    let error:SafeResult<()>=Err("synthetic secret token https://fixture.invalid/?token=credential-private".into());
    for _ in 0..55{c.record_history(HistoryKind::Diagnostic,&error)}
    let s=c.snapshot().status;assert_eq!(s.history.len(),50);assert!(s.history.iter().all(|e|!e.ok&&e.code.as_deref()==Some("general")&&e.latency_ms.is_none()&&e.speed_mbps.is_none()));
    let data=serde_json::to_string(&s.history).unwrap();
    for forbidden in ["fixture.invalid","credential-private","fixture-password-private","fixture-user-private","username","password","token","message","url","host"]{assert!(!data.contains(forbidden))}
    c.clear_history().unwrap();assert!(c.snapshot().status.history.is_empty()&&c.snapshot().status.connected);
    c.disconnect().unwrap();
}
