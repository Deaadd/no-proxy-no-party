//! Localize only the published, already sanitized snapshot. Never translate raw
//! process output, paths, app/profile names, hostnames, IDs or policy state.
use crate::{help,help_en,model::Snapshot,SafeResult};
use serde::{Deserialize,Serialize};
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="lowercase")]
pub enum Language{#[default]Ru,En}
impl Language {
    pub fn parse(s:&str)->SafeResult<Self>{match s{"ru"=>Ok(Self::Ru),"en"=>Ok(Self::En),_=>Err("Недопустимый язык интерфейса.".into())}}
    pub fn pick<'a>(self,ru:&'a str,en:&'a str)->&'a str{if self==Self::En{en}else{ru}}
    pub fn public_error(self,message:&str)->&'static str{if self==Self::En{help_en::public_error_for(help::topic_for(message))}else{help::public_error(message)}}
    pub fn apply(self,s:&mut Snapshot){
        s.status.language=self;
        if self==Self::Ru{return;}
        let st=&mut s.status;
        if let Some(code)=st.error_code.as_deref().filter(|_|st.has_error){st.message=help_en::public_error_for(code).into();}else{localize(&mut st.message);}
        localize(&mut st.gateway);localize(&mut st.firewall);localize(&mut st.chrome_availability);
        for v in [&mut st.diagnostics.auth_status,&mut st.diagnostics.message,&mut st.connection_info_error,&mut st.comparison_error].into_iter().flatten(){localize(v);}
        for row in &mut st.comparison{localize(&mut row.message);if let Some(v)=&mut row.auth_status{localize(v);}}
        localize(&mut st.legacy_migration.reason);
        for line in &mut st.legacy_migration.blockers{localize(line);}
    }
}
// Only messages emitted by the manager. User data is never passed here.
fn localize(v:&mut String){
    if v.is_empty(){return;}
    let s=v.as_str();
    if let Some(text)=fixed(s){*v=text.into();return;}
    if let Some(rest)=s.strip_prefix("Правила проверены: ChatGPT "){
        if let Some((chat,anti))=rest.split_once(", Antigravity "){
            if ["✓","—"].contains(&chat)&&["✓","—"].contains(&anti){*v=format!("Rules verified: ChatGPT {chat}, Antigravity {anti}");return;}
        }
    }
    if let Some(rest)=s.strip_prefix("Экспорт: "){
        if let Some((count,skipped))=rest.split_once(" профилей без логинов/паролей. Пропущено: "){
            if let (Ok(count),Some(skipped))=(count.parse::<u32>(),skipped.strip_suffix('.').and_then(|s|s.parse::<u32>().ok())){*v=format!("Exported: {count} profiles without usernames or passwords. Skipped: {skipped}.");return;}
        }
    }
    if let Some(target)=s.strip_prefix("Тестовый запуск: ").filter(|target|matches!(*target,"chatgpt"|"antigravity"|"chrome")){*v=format!("Test launch: {target}");return;}
    for (prefix,translated) in [("Запущен процесс ","Running process "),("Не удалось проверить процесс ","Could not verify process ")] {
        if let Some(rest)=s.strip_prefix(prefix) {
            if let Some((name,pid))=rest.split_once(" (PID "){
                if let Some(pid)=pid.strip_suffix(").").and_then(|v|v.parse::<u32>().ok()) {
                    if (crate::platform::Blocker{name:name.into(),pid,unverified:false}).valid(){*v=format!("{translated}{name} (PID {pid}).");return;}
                }
            }
        }
    }
    // A future unknown string cannot expose paths or arbitrary diagnostics. Use
    // the same fixed public categories as the Russian presentation boundary.
    *v=help_en::public_error_for(help::topic_for(s)).into();
}
fn fixed(s:&str)->Option<&'static str>{Some(match s{
"Подключение выключено"=>"Disconnected",
"Выключен"=>"Off",
"Защита не проверена"=>"Protection not checked",
"Отдельный профиль Chrome; системная блокировка не применяется."=>"Separate Chrome profile; system-wide blocking is not applied.",
"Доверенная установка Chrome не найдена."=>"A trusted Chrome installation was not found.",
"Приложение уже запущено."=>"The app is already running.",
"Приложение запускается."=>"The app is starting.",
"Тестовый режим: никаких реальных изменений Windows."=>"Test mode: no changes are made to Windows.",
"ProxyGateway · проверьте совместимость"=>"ProxyGateway · check compatibility",
"Правила проверены. Прежняя защита сохранена."=>"Rules verified. Previous protection was kept.",
"Защита не настроена или не подтверждена"=>"Protection is not configured or could not be verified",
"Правила Windows не подтверждены. Требуется ручная проверка."=>"Windows rules are not verified. A manual check is required.",
"Период проверки при запуске изменён."=>"The startup verification interval was updated.",
"Профиль сохранён"=>"Profile saved",
"Новый профиль. Введите параметры прокси."=>"New profile. Enter the proxy settings.",
"Профиль выбран; подключение выключено."=>"Profile selected; the proxy is off.",
"Название профиля сохранено."=>"Profile name saved.",
"Профиль удалён."=>"Profile deleted.",
"Прокси выключен. Менеджер не менял правила при отключении."=>"Proxy disconnected. The manager did not change any rules.",
"Прокси выключен."=>"Proxy disconnected.",
"Тест: доступен"=>"Test: available",
"Тестовое подключение"=>"Test connection",
"Подключение проверено"=>"Connection verified",
"Подключение проверено. Вход в приложения не проверялся."=>"Connection verified. App sign-in was not checked.",
"Не задана"=>"Not set",
"Задана; соединение проверено"=>"Set; connection verified",
"Не подтверждена"|"Не подтверждено"=>"Not verified",
"Тестовая авторизация"=>"Test authentication",
"Тестовая проверка пройдена."=>"Test check passed.",
"Проверка пройдена."=>"Check passed.",
"Проверка соединения пройдена."=>"Connection check passed.",
"Замер отменён."=>"Measurement canceled.",
"Тестовый замер выполнен."=>"Test measurement complete.",
"Замер выполнен."=>"Measurement complete.",
"Проверка пройдена (fixture)"=>"Check passed (test mode)",
"Тестовые правила подтверждены (fixture)"=>"Test rules verified (test mode)",
"Правила Windows установлены и сверены. Не отключаются при выходе."=>"Windows rules installed and verified. They stay active after exit.",
"ChatGPT запущен через управляемый прокси."=>"ChatGPT was launched with the managed proxy.",
"Antigravity запущен через управляемый прокси."=>"Antigravity was launched with the managed proxy.",
"Chrome Proxy запущен с отдельным профилем."=>"Chrome Proxy was launched with a separate profile.",
"Обнаружена прежняя защита ProxyGateway. Требуется отдельный перенос."=>"Previous ProxyGateway protection detected. A separate migration is required.",
"Правила защиты проверены."=>"Protection rules verified.",
"Сравнение отменено; показаны полученные результаты."=>"Comparison canceled; showing completed results.",
"Сравнение отменено."=>"Comparison canceled.",
"Сравнение завершено; выбранный профиль не менялся."=>"Comparison complete; the selected profile has not changed.",
"Экспорт отменён."=>"Export canceled.",
"Профили добавлены. Введите логины и пароли при необходимости."=>"Profiles added. Enter usernames and passwords if required.",
"При входе в Windows менеджер откроется в трее без подключения."=>"At Windows sign-in, the manager will open in the tray without connecting.",
"При входе в Windows менеджер откроет окно без подключения."=>"At Windows sign-in, the manager window will open without connecting.",
"Автозапуск выключен; выбранный режим сохранён."=>"Start at sign-in is off. Your selection has been saved.",
"Приложение добавлено. Настройте и проверьте его защиту."=>"App added. Set up and verify its protection.",
"Приложение добавлено. Использование настроек прокси зависит от самого приложения."=>"App added. Whether it uses the proxy settings depends on the app.",
"Обновлённый файл подтверждён. Для защищённого приложения нужна ручная проверка."=>"Updated file confirmed. A protected app must be checked manually.",
"Блокировка прямого выхода выбранных EXE подтверждена."=>"Direct connections are blocked for the selected executables.",
"Запущено с настройкой прокси; блокировка прямого выхода выбранных EXE подтверждена."=>"Launched with proxy settings; direct connections are blocked for the selected executables.",
"Запущено с настройкой прокси. Приложение может её не использовать."=>"Launched with proxy settings. The app may ignore them.",
"Тестовый ярлык: ничего не создано."=>"Test shortcut: no file was created.",
"Создание ярлыка отменено."=>"Shortcut creation canceled.",
"Управляемый ярлык обновлён с иконкой приложения."=>"Managed shortcut updated with the app icon.",
"Управляемый ярлык создан с иконкой приложения."=>"Managed shortcut created with the app icon.",
"Ярлык обновлён с иконкой менеджера: исходная иконка недоступна."=>"Shortcut updated with the manager icon: the original icon is unavailable.",
"Ярлык создан с иконкой менеджера: исходная иконка недоступна."=>"Shortcut created with the manager icon: the original icon is unavailable.",
"Обнаружена прежняя защита. Проверка переноса не изменяет конфигурацию."=>"Previous protection detected. The migration check does not change its configuration.",
"Обнаружены правила прежней защиты."=>"Previous protection rules were detected.",
"Не подтверждено покрытие всех процессов прежней защиты. Отключать старые правила нельзя."=>"Coverage of all previously protected processes could not be verified. Do not disable the old rules.",
"Есть неподтверждённые или различающиеся правила. Нужна отдельная проверка владельца и фильтров."=>"Some rules are unverified or differ. Their ownership and filters need a separate check.",
"Приложения запущены. После подтверждения менеджер попросит их закрыться."=>"Apps are running. After confirmation, the manager will ask them to close.",
"Старая задача защиты работает или включена."=>"The previous protection task is running or enabled.",
"Старая задача защиты присутствует; состояние нужно сохранить."=>"The previous protection task exists; its state must be preserved.",
"Прежний шлюз работает. Его нельзя автоматически останавливать."=>"The previous gateway is running. It will not be stopped automatically.",
"Обнаружены признаки старого запуска/защиты; они оставлены без изменений."=>"Previous startup or protection settings were detected and left unchanged.",
"Для новых запусков можно настроить собственную защиту. Прежние правила останутся на месте."=>"You can set up the manager's protection for new launches. Previous rules will stay in place.",
"Прежний ProxyGateway проверкой не обнаружен. Перенос не выполнялся."=>"The check did not find a previous ProxyGateway. No migration was performed.",
"Правила защиты не подтверждены в этом сеансе. Нажмите «Проверить» перед запуском."=>"Protection rules have not been verified this session. Select Check before launching.",
"Новая защита проверена. Подключитесь и запускайте приложения из менеджера."=>"New protection verified. Connect, then launch apps from the manager.",
"История проверок очищена."=>"Check history cleared.",
"Восстановление соединения"=>"Reconnecting",
"Восстанавливаем соединение с прокси. Запуск приложений приостановлен."=>"Reconnecting to the proxy. App launches are paused.",
"Соединение с прокси восстановлено."=>"Proxy connection restored.",
"Автоподключение при запуске включено."=>"Connect on startup is on.",
"Автоподключение при запуске выключено."=>"Connect on startup is off.",
"При входе в Windows менеджер откроется в трее с автоподключением."=>"At Windows sign-in, the manager will open in the tray and connect.",
"При входе в Windows менеджер откроет окно с автоподключением."=>"At Windows sign-in, the manager window will open and connect.",
"Настройка автоподключения повреждена."=>"The saved startup connection setting is invalid.",
_=>return None,
})}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn stable_and_bounded_messages(){
        for (ru,en) in [("Экспорт: 2 профилей без логинов/паролей. Пропущено: 1.","Exported: 2 profiles without usernames or passwords. Skipped: 1."),("Запущен процесс Editor.exe (PID 12).","Running process Editor.exe (PID 12)."),("Приложение уже запущено.","The app is already running.")] {
            let mut s=ru.to_owned();localize(&mut s);assert_eq!(s,en);
        }
        let mut s="unknown SECRET/путь".to_string();localize(&mut s);assert_eq!(s,help_en::public_error_for("general"));
        assert!(Language::parse("de").is_err());
    }
}
