use proxy_manager_core::{locale::Language,preferences::{load_language,save_language},controller::Controller};
#[test]
fn language_preference_is_per_user_persistent_and_defaults_to_russian(){
    let root=std::env::temp_dir().join(format!("proxy-manager-language-test-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&root).unwrap();
    assert_eq!(load_language(&root).unwrap(),Language::Ru);
    save_language(&root,Language::En).unwrap();
    assert_eq!(load_language(&root).unwrap(),Language::En);
    save_language(&root,Language::Ru).unwrap();
    assert_eq!(load_language(&root).unwrap(),Language::Ru);
    assert_eq!(std::fs::read_dir(&root).unwrap().count(),1);
    std::fs::write(root.join("language.json"),br#"{"version":1,"value":"xx"}"#).unwrap();
    assert!(load_language(&root).is_err());
    std::fs::remove_file(root.join("language.json")).unwrap();std::fs::remove_dir(&root).unwrap();
}
#[test]
fn english_translates_presentation_but_not_names_or_policy(){
    let c=Controller::fixture();
    let mut snapshot=c.snapshot();
    snapshot.profiles[0].name="Сохранённое имя".into();
    let ready=snapshot.status.protection_session_ready;
    Language::En.apply(&mut snapshot);
    assert_eq!(snapshot.status.gateway,"Off");
    assert_eq!(snapshot.profiles[0].name,"Сохранённое имя");
    assert_eq!(snapshot.status.protection_session_ready,ready);
    assert_eq!(snapshot.status.language,Language::En);
    assert_eq!(c.snapshot().status.language,Language::Ru);
    snapshot.status.has_error=true;snapshot.status.error_code=Some("proxy_port".into());
    snapshot.status.message="Secret internal detail".into();Language::En.apply(&mut snapshot);
    assert_eq!(snapshot.status.error_code.as_deref(),Some("proxy_port"));
    assert_eq!(snapshot.status.message,proxy_manager_core::help_en::public_error_for("proxy_port"));
}
