#![cfg(windows)]
// Pure help/error-code coverage, no external links followed and no commands run.
use proxy_manager_core::help::{articles,topic_for};
#[test]
fn help_codes_unique_and_actionable(){
    let all=articles();assert!(all.len()>=25);
    let mut codes=std::collections::HashSet::new();
    for a in all{
        assert!(codes.insert(a.code),"duplicate help code {}",a.code);
        assert!(a.code.bytes().all(|b|b.is_ascii_lowercase()||b==b'_'));
        assert!(!a.title.trim().is_empty()&&!a.when.trim().is_empty()&&a.steps.len()>=if a.code=="cancelled"{1}else{2}&&a.steps.iter().all(|s|!s.trim().is_empty()));
        let all=format!("{} {} {} {}",a.title,a.when,a.steps.join(" "),a.warning.unwrap_or("")).to_lowercase();
        for unsafe_command in ["netsh advfirewall reset","remove-netfirewallrule -all","stop-process -name",
                               "disable-netfirewallprofile","set-netfirewallprofile -enabled false"]{
            assert!(!all.contains(unsafe_command),"unsafe blanket operation exposed in help");
        }
    }
    assert!(codes.contains("general")&&codes.contains("legacy_proxygateway")&&codes.contains("shortcut_icon")&&codes.contains("startup"));
}
#[test]
fn actual_error_messages_map_to_specific_help(){
    let cases=[
      ("Найден прежний ProxyGateway. Рабочий шлюз не изменён; требуется отдельный перенос.","legacy_proxygateway"),
      ("Контрольная сумма Xray не совпадает. Запуск запрещён.","engine_integrity"),
      ("Проверенный Xray не найден рядом с программой.","engine_missing"),
      ("Локальный порт занят. Чужой процесс не будет остановлен.","proxy_port"),
      ("Правила изменились; шлюз остановлен.","firewall_changed"),
      ("Адрес или логин изменён. Введите пароль заново.","profile_password"),
      ("Выключите прокси перед сменой профиля.","profile_off"),
      ("Максимум 40 профилей.","profile_limit"),
      ("Каталог профилей повреждён; сохранение отменено до восстановления.","profile_storage"),
      ("Некорректные данные авторизации прокси.","profile_input"),
      ("Закройте ChatGPT/Antigravity и их фоновые процессы вручную, затем повторите.","app_running"),
      ("Поддерживаемое доверенное приложение не найдено.","app_missing"),
      ("Для настройки требуется повышение прав той же учётной записи Windows.","uac"),
      ("Обнаружен конфликт ярлыка или каталога; ничего не перезаписано.","shortcut_conflict"),
      ("Иконка недоступна, ярлык с иконкой менеджера.","shortcut_icon"),
      ("Найдена другая запись автозапуска с именем Proxy Manager. Она не изменена.","autostart_conflict"),
      ("Не удалось сохранить автозапуск.","startup"),
      ("Не удалось сформировать экспорт.","import_export"),
      ("Для сравнения нужно от 1 до 8 настроенных профилей.","comparison"),
      ("Данные IP.SB через прокси недоступны.","geo_unavailable"),
      ("Сервис скорости недоступен через прокси.","speed_unavailable"),
      ("TLS-проверка через прокси не прошла.","tls"),
      ("Не удалось подтвердить защиту Windows.","firewall_unverified"),
      ("Прокси не установил туннель. Проверьте адрес и авторизацию.","proxy_unreachable"),
      ("Не удалось запустить Xray.","gateway_process"),
      ("Недопустимый режим закрытия.","settings"),
      ("Подождите завершения текущей операции.","busy"),
      ("Замер отменён.","cancelled"),
    ];
    let codes:std::collections::HashSet<_>=articles().into_iter().map(|a|a.code).collect();
    for (message,wanted) in cases{assert_eq!(topic_for(message),wanted,"incorrect help mapping for {message}");assert!(codes.contains(wanted));}
    assert_eq!(topic_for("unrecognized synthetic detail"),"general");
}
#[test]
fn legacy_help_does_not_claim_automatic_repair_or_live_test(){
    let a=articles().into_iter().find(|a|a.code=="legacy_proxygateway").unwrap();
    let text=format!("{} {} {}",a.when,a.steps.join(" "),a.warning.unwrap_or("")).to_lowercase();
    assert!(text.contains("ничего не отключает"));
    assert!(text.contains("\u{43f}\u{440}\u{43e}\u{446}\u{435}\u{441}\u{441}"));
    assert!(text.contains("не удаляйте")||text.contains("не отключайте"));
    assert!(text.contains("новая защита")||text.contains("новые правила"));
}

