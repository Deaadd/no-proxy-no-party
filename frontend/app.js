// @ts-check
(() => {
  "use strict";
  const t = value => window.pmI18n?.t(value) ?? value;
  const uiLanguage = () => window.pmI18n?.language() || "ru";
  const uiLocale = () => window.pmI18n?.locale() || "ru-RU";

  /** @typedef {{scheme:string,host:string,port:number,username:string,password:string,hasPassword:boolean,chromeExecutable?:string}} ProxyProfile */
  /** @typedef {{ip:string,country:string|null,provider:string|null,asn:string|null,dataCenter:string|null,checkedAt:number}} ConnectionInfo */
  /** @typedef {{id:string,name:string,available:boolean,latencyMs:number|null,authStatus:string|null,message:string|null,speedMbps:number|null}} ComparisonResult */
  /** @typedef {{phase:string,checked:number,total:number}} FirewallProgress */
  /** @typedef {{phase:string,store?:string|null,reason:string}} FirewallDiagnostic */
  /** @typedef {{protectionProgress?:FirewallProgress|null,protectionSessionReady?:boolean,protectionCheckedAt?:number|null,protectionCheckInterval?:"startup"|"daily"|"weekly",protectionNextCheckAt?:number|null,protectionCacheSaved?:boolean,protectionDiagnostic?:FirewallDiagnostic|null,protectionVerdictStale?:boolean,message:string,gateway:string,firewall:string,recovering?:boolean,connected:boolean,busy:boolean,canLaunch:boolean,protectionConfigured:boolean,fixture:boolean,hasError:boolean,chromeAvailability:string,canLaunchChrome:boolean,connectionInfo?:ConnectionInfo|null,connectionInfoError?:string|null,diagnostics?:{latencyMs:number|null,authStatus:string|null,message:string|null,speedMbps:number|null},comparison?:ComparisonResult[],comparisonError?:string|null,autostart?:boolean,closeBehavior?:"unset"|"tray"|"exit",closePromptPending?:boolean,helpTopic?:string|null,errorCode?:string|null,legacyMigration?:{present:boolean,eligible:boolean,checked:boolean,reason:string,blockers:string[]},autostartMode?:"tray"|"window",history?:{kind:string,checkedAt:number,ok:boolean,latencyMs:number|null,speedMbps:number|null,code:string|null}[],appProtection?:Record<string,{installed:boolean,version:string|null,protected:boolean,changed:boolean}>,chatReady?:boolean,antiReady?:boolean,appAvailability?:{chatgpt:boolean,antigravity:boolean,chrome:boolean}}} ManagerState */
  /** @typedef {{id:string,name:string,selected:boolean}} SavedProfile */
  /** @typedef {{id:string,name?:string,visible:boolean,position?:number,selectedForBatch?:boolean,runningState?:"running"|"stopped"|"unknown"}} AppMenuEntry */
  /** @typedef {{id:string,name:string,exeName:string,mode:"proxy"|"protected",strategy:"environment"|"chromium",visible:boolean,installed:boolean,protectionState:string,canLaunch:boolean,iconData?:string|null}} CustomApp */
  /** @typedef {{status:ManagerState,profile:ProxyProfile,profiles?:SavedProfile[],selectedProfileId?:string,appMenu?:AppMenuEntry[],customApps?:CustomApp[],appRegistryValid?:boolean}} Snapshot */

  /** @param {string} id */
  const byId = id => document.getElementById(id);
  const el = {
    connection: document.querySelector(".connection"),
    code: byId("state-code"), text: byId("state-text"), indicator: byId("state-indicator"),
    connect: /** @type {HTMLButtonElement} */ (byId("connection-action")),
    gateway: byId("gateway"), firewall: byId("firewall"),
    protection: /** @type {HTMLButtonElement} */ (byId("setup-protection")),
    verifyProtection: /** @type {HTMLButtonElement} */ (byId("verify-protection")),
    legacyPanel: byId("legacy-panel"), legacyReason: byId("legacy-reason"), legacyDetails: byId("legacy-details"), legacyBlockers: byId("legacy-blockers"),
    legacyCheck: /** @type {HTMLButtonElement} */ (byId("check-legacy-migration")),
    infoRow: byId("connection-info-row"), infoValue: byId("connection-info-value"),
    infoPrimary: byId("connection-info-primary"), infoSecondary: byId("connection-info-secondary"),
    checkInfo: /** @type {HTMLButtonElement} */ (byId("check-connection-info")),
    notice: byId("notice"), noticeRow: byId("notice-row"), noticeHelp: byId("notice-help"), retry: byId("retry-state"), fixture: byId("fixture-marker"),
    profileTools: byId("profile-tools"),
    profileSelector: /** @type {HTMLSelectElement} */ (byId("profile-selector")),
    profileMenu: /** @type {HTMLButtonElement} */ (byId("profile-menu")),
    profileManagement: /** @type {HTMLDialogElement} */ (byId("profile-management")),
    profileCurrent: byId("profile-management-current"),
    createProfile: /** @type {HTMLButtonElement} */ (byId("create-profile-action")),
    renameProfile: /** @type {HTMLButtonElement} */ (byId("rename-profile-action")),
    deleteProfile: /** @type {HTMLButtonElement} */ (byId("delete-profile-action")),
    compareProfiles: /** @type {HTMLButtonElement} */ (byId("compare-profiles-action")),
    exportProfiles: /** @type {HTMLButtonElement} */ (byId("export-profiles-action")),
    importProfiles: /** @type {HTMLButtonElement} */ (byId("import-profiles-action")),
    comparison: /** @type {HTMLDialogElement} */ (byId("comparison-dialog")),
    comparisonSpeed: /** @type {HTMLInputElement} */ (byId("comparison-speed")),
    comparisonProgress: byId("comparison-progress"), comparisonResults: byId("comparison-results"),
    comparisonSort: /** @type {HTMLSelectElement} */ (byId("comparison-sort")), comparisonSortRow: byId("comparison-sort-row"),
    runComparison: /** @type {HTMLButtonElement} */ (byId("run-comparison")),
    cancelComparison: /** @type {HTMLButtonElement} */ (byId("cancel-comparison")),
    closeComparison: /** @type {HTMLButtonElement} */ (byId("close-comparison")),
    profileNameDialog: /** @type {HTMLDialogElement} */ (byId("profile-name-dialog")),
    profileNameForm: /** @type {HTMLFormElement} */ (byId("profile-name-form")),
    profileNameTitle: byId("profile-name-title"),
    profileNameInput: /** @type {HTMLInputElement} */ (byId("profile-name-input")),
    profileNameError: byId("profile-name-error"), profileNameConfirm: byId("profile-name-confirm"),
    diagnostics: /** @type {HTMLDialogElement} */ (byId("diagnostics-dialog")),
    diagnosticLatency: byId("diagnostic-latency"), diagnosticAuth: byId("diagnostic-auth"),
    diagnosticResult: byId("diagnostic-result"), diagnosticSpeed: byId("diagnostic-speed"),
    diagnosticsHint: byId("diagnostics-hint"),
    repeatDiagnostic: /** @type {HTMLButtonElement} */ (byId("repeat-diagnostic")),
    speedTest: /** @type {HTMLButtonElement} */ (byId("speed-test")),
    cancelSpeed: /** @type {HTMLButtonElement} */ (byId("cancel-speed")),
    form: /** @type {HTMLFormElement} */ (byId("profile-form")),
    fields: /** @type {HTMLFieldSetElement} */ (byId("profile-fields")),
    scheme: /** @type {HTMLSelectElement} */ (byId("proxy-scheme")),
    host: /** @type {HTMLInputElement} */ (byId("proxy-host")),
    port: /** @type {HTMLInputElement} */ (byId("proxy-port")),
    username: /** @type {HTMLInputElement} */ (byId("proxy-username")),
    password: /** @type {HTMLInputElement} */ (byId("proxy-password")),
    clearPassword: /** @type {HTMLButtonElement} */ (byId("clear-password")),
    togglePassword: /** @type {HTMLButtonElement} */ (byId("toggle-password")),
    unsaved: byId("unsaved"), fieldError: byId("field-error"),
    test: /** @type {HTMLButtonElement} */ (byId("test-proxy")),
    save: /** @type {HTMLButtonElement} */ (byId("save-profile")),
    launches: Array.from(document.querySelectorAll("[data-launch]")),
    shortcuts: Array.from(document.querySelectorAll("[data-shortcut]")),
    appsNote: byId("apps-note"), chromeNote: byId("chrome-note"),
    mainAppList: byId("main-app-list"), appsEmpty: byId("apps-empty"),
    settingsButton: /** @type {HTMLButtonElement} */ (byId("settings-button")),
    settingsDialog: /** @type {HTMLDialogElement} */ (byId("settings-dialog")),
    autostartToggle: /** @type {HTMLInputElement} */ (byId("autostart-toggle")), settingsError: byId("settings-error"),
    theme: /** @type {HTMLSelectElement} */ (byId("theme-select")),
    autostartMode: /** @type {HTMLSelectElement} */ (byId("autostart-mode")), autostartModeRow: byId("autostart-mode-row"),
    historyDialog: /** @type {HTMLDialogElement} */ (byId("history-dialog")), historyList: byId("history-list"), historyEmpty: byId("history-empty"),
    clearHistory: /** @type {HTMLButtonElement} */ (byId("clear-history")), historyButton: /** @type {HTMLButtonElement} */ (byId("history-button")),
    appsDetails: /** @type {HTMLDialogElement} */ (byId("apps-details-dialog")), appsDetailsList: byId("apps-details-list"), appsDetailsButton: /** @type {HTMLButtonElement} */ (byId("apps-details-button")),
    appsManageError: byId("apps-manage-error"), appsManageProgress: byId("apps-manage-progress"),
    customAppOpen: /** @type {HTMLButtonElement} */ (byId("custom-app-open")),
    customPicker: /** @type {HTMLDialogElement} */ (byId("custom-app-picker-dialog")),
    customMode: /** @type {HTMLSelectElement} */ (byId("custom-app-mode")),
    customVisible: /** @type {HTMLInputElement} */ (byId("custom-app-visible")), customModeNote: byId("custom-app-mode-note"),
    customAdd: /** @type {HTMLButtonElement} */ (byId("custom-app-add")),
    customLaunchHidden: /** @type {HTMLButtonElement} */ (byId("custom-app-launch-hidden")),
    customShortcutHidden: /** @type {HTMLButtonElement} */ (byId("custom-app-shortcut-hidden")),
    customPickerNote: byId("custom-picker-note"), customPickerError: byId("custom-picker-error"), customPickerProgress: byId("custom-picker-progress"),
    closeBehavior: /** @type {HTMLSelectElement} */ (byId("close-behavior")),
    windowSize: /** @type {HTMLSelectElement} */ (byId("window-size-select")),
    protectionInterval: /** @type {HTMLSelectElement} */ (byId("protection-check-interval")),
    closeChoice: /** @type {HTMLDialogElement} */ (byId("close-choice-dialog")),
    closeChoiceError: byId("close-choice-error"), closeRemember: /** @type {HTMLInputElement} */ (byId("close-remember")),
    closeActions: Array.from(document.querySelectorAll("[data-close-action]")),
    help: /** @type {HTMLDialogElement} */ (byId("help-dialog")),
    helpTopic: /** @type {HTMLSelectElement} */ (byId("help-topic")), helpTopicField: byId("help-topic-field"),
    helpTitle: byId("help-article-title"), helpWhen: byId("help-article-when"), helpSteps: byId("help-steps"), helpWarning: byId("help-warning"),
    dialog: /** @type {HTMLDialogElement} */ (byId("confirmation")),
    dialogTitle: byId("confirmation-title"), dialogText: byId("confirmation-text"),
    dialogConfirm: byId("confirmation-confirm")
  };

  /** @type {ManagerState|null} */
  let status = null;
  /** @type {ProxyProfile|null} */
  let savedProfile = null;
  /** Old password never leaves the Rust credential store. */
  let preservePassword = false;
  let ready = false;
  let profileLoaded = false;
  let polling = false;
  let generation = 0;
  let operation = "";
  /** @type {FirewallProgress|null} */
  let sampledFirewallProgress = null;
  let progressLinkLost = false;
  let lastProtectionVerdict = "—";
  let exited = false;
  let infoLocalError = "";
  let fieldHelp = "invalid_profile";
  let settingsHelp = "settings";
  let fieldFailure = null;
  let profileFailure = false;
  let passwordIdentity = null;
  let diagnosticFailure = "";
  let cancellationFailure = "";
  let closeRevision = 0;
  let operationCloseRevision = 0;
  let operationFocus = null;
  let cancelFocus = null;
  let measurementEscapeAllowed = false;
  let cancelTimer = 0;
  let measurementBridgeLost = false;
  let comparisonFresh = true;
  const appFeedback = Object.create(null);
  let suppressedStatusError = "";
  let infoSessionValid = false;
  function statusErrorKey(state) {
    if (!state?.hasError) return "";
    const d = state.protectionDiagnostic;
    return [state.errorCode || state.message || "general",state.protectionIssue || "",d?.phase || "",d?.store || "",d?.reason || ""].join("|");
  }
  const modalStack = [];
  let closePending = false;
  let closeResolving = false;
  let closeAckInFlight = false;
  let closePoll = false;
  let pendingCloseBehavior = "";
  let pendingAutostartMode = "";
  let pendingProtectionInterval = "";
  let historySignature = "";
  let appsManageError="",customPickerError="";
  let helpPending = false;
  let helpCatalogLoaded = false;
  let helpRevision=0;
  let helpCatalogPromise = null;
  let confirmationPending = false;
  let profileNamePending = false;
  let profileManagementPending = false;
  let comparisonLocalError = "";
  let comparisonSignature = "";
  let legacySignature = "";
  let cancelRequested = false;
  /** @type {boolean|null} */
  let pendingAutostart = null;
  /** @type {SavedProfile[]} */
  let profiles = [];
  let selectedProfileId = "";
  let profileOptionsSignature = "";
  const NEW_PROFILE = "__new_profile__";
  /** @type {{text:string,kind:"normal"|"error"|"success"}|null} */
  let notice = null;
  const targets = { chrome: "Chrome Proxy", chatgpt: "ChatGPT", antigravity: "Antigravity" };
  const builtinIds=Object.keys(targets);
  const builtinIcons={chrome:"icons/chrome.png",chatgpt:"icons/chatgpt.png",antigravity:"icons/antigravity.png"};
  const genericAppIcon="icons/app-generic.svg";
  const builtinMainRows=new Map(builtinIds.map(id=>[id,el.mainAppList.querySelector('[data-app="'+id+'"]')]));
  /** @type {AppMenuEntry[]} */
  let appMenu=builtinIds.map(id=>({id,visible:true}));
  /** @type {Map<string,CustomApp>} */
  let customApps=new Map();
  // Process presence is independent of gateway connectivity and policy verification.
  let runningByApp=new Map();
  let catalogAvailable=false,catalogWarning="";
  const customMainRows=new Map(), appMenuRows=new Map();
  const labels = {
    connect: "Подключение…", disconnect: "Отключение…", save_profile: "Сохранение…", set_language: "Сохранение языка…", set_auto_connect: "Настройка автоподключения…",
    test_proxy: "Проверка прокси…", setup_protection: "Настройка защиты…", verify_protection: "Проверка защиты…",
    adopt_protection: "Проверка профиля, закрытие окон и настройка защиты…", check_legacy_migration: "Проверка совместимости…", compare_profiles: "Сравнение прокси…", export_profiles: "Экспорт профилей…", import_profiles: "Импорт профилей…",
    check_connection_info: "Проверка внешнего IP…", speed_test: "Измерение скорости…",
    create_profile: "Создание профиля…", select_profile: "Выбор профиля…",
    rename_profile: "Переименование…", delete_profile: "Удаление профиля…", set_autostart: "Настройка автозапуска…",
    set_close_behavior: "Настройка закрытия…", set_autostart_mode: "Настройка автозапуска…", set_protection_check_interval:"Настройка периода проверки…", clear_history: "Очистка истории…", launch_app: "Запуск приложения…", create_shortcut: "Создание ярлыка…", launch_custom_app:"Запуск приложения…",create_custom_app_shortcut:"Создание ярлыка…",
    register_custom_app:"Выбор приложения…",set_app_visibility:"Сохранение списка…",move_app:"Сохранение порядка…",set_custom_app_mode:"Изменение режима…",
    configure_custom_app:"Настройка защиты приложения…",verify_custom_app:"Проверка защиты приложения…",rebind_custom_app:"Подтверждение обновлённого EXE…",remove_custom_app:"Удаление из списка…",exit_app: "Выход…"
  };

  /** @param {Element|null} node @param {string} value */
  function setText(node, value) {
    if (node && node.textContent !== value) node.textContent = value;
  }

  function topDialog() {
    return [...modalStack].reverse().find(dialog => dialog.open) || null;
  }
  /** @param {HTMLDialogElement} dialog */
  function openModal(dialog) {
    hidePassword();
    dialog.showModal();
    modalStack.push(dialog);
    dialog.addEventListener("close", () => {
      const index = modalStack.lastIndexOf(dialog);
      if (index >= 0) modalStack.splice(index, 1);
    }, {once:true});
  }
  /** Restore only focus lost to disabling a control, never a user's new focus. */
  function restoreOperationFocus() {
    const current = document.activeElement;
    if (!operationFocus || topDialog() !== operationFocus.dialog ||
        (current !== document.body && current !== document.documentElement && current !== cancelFocus)) return;
    const target = operationFocus.element;
    if (target?.isConnected && !target.hidden && !target.matches(":disabled") && target.getClientRects().length) {
      target.focus({preventScroll:true});
    } else {
      const fallback = operationFocus.dialog?.querySelector("button:not(:disabled):not([hidden]), select:not(:disabled)") ||
        (!el.connect.disabled ? el.connect : null);
      if (fallback instanceof HTMLElement) fallback.focus({preventScroll:true});
    }
  }

  /** @param {unknown} value */
  function sanitize(value) {
    let str = typeof value === "string" ? value : value instanceof Error ? value.message : "";
    if (!str) return "";
    const secrets = [el.password.value, ...[el.username.value, savedProfile?.username || ""].filter(x => x.length >= 3)];
    for (const secret of secrets) {
      // Only remove actual credential substrings; no logging or serialization to storage.
      if (secret) {
        str = str.split(secret).join("•••");
        const encoded = encodeURIComponent(secret);
        if (encoded !== secret) str = str.split(encoded).join("•••");
      }
    }
    // Never echo URI userinfo even if a backend error returns a complete proxy URL.
    str = str.replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@]+@/gi, "$1•••@");
    return str.trim().slice(0, 700);
  }

  /** @param {string} command @param {Record<string,unknown>} [args] */
  async function invoke(command, args) {
    const bridge = /** @type {any} */ (window).__TAURI__?.core;
    if (!bridge || typeof bridge.invoke !== "function") {
      throw new Error("Нет связи с приложением. Запустите No Proxy, No Party через установленное приложение.");
    }
    return await bridge.invoke(command, args || {});
  }

  const fallbackHelp = [
    { code:"general",title:"Не удалось выполнить действие",when:"Приложение не смогло подтвердить выполнение операции.",steps:["Прочитайте сообщение рядом с ошибкой.","Проверьте параметры выбранного профиля и состояние подключения.","Повторите действие. Если ошибка сохраняется, запишите её текст без логина и пароля."],warning:"Не отключайте защиту Windows и не передавайте пароль в переписке." },
    { code:"bridge",title:"Нет связи с приложением",when:"Интерфейс не получил состояние локального менеджера.",steps:["Закройте окно, если оно зависло, и запустите установленное приложение.","Нажмите «Повторить». До получения состояния запуск приложений недоступен."],warning:"Не открывайте локальную HTML-страницу вместо установленного приложения." },
    { code:"invalid_profile",title:"Параметры прокси",when:"Адрес, порт, протокол или данные авторизации не соответствуют ожидаемому формату.",steps:["Проверьте тип HTTP или SOCKS5 по данным поставщика.","Введите адрес без протокола и порт от 1 до 65535. Можно вставить полную proxy URI в поле «Сервер».","Проверьте логин и пароль, сохраните профиль и запустите диагностику."] },
    { code:"field_host",title:"Адрес сервера",when:"В поле адреса обнаружен недопустимый формат.",steps:["Введите DNS-имя или IP-адрес, например proxy.example.test.","Порт укажите отдельно; либо вставьте полное HTTP/SOCKS5 URI в поле сервера.","Уберите пробелы, путь и лишние символы."] },
    { code:"field_port",title:"Порт прокси",when:"Порт отсутствует или находится вне диапазона 1–65535.",steps:["Уточните порт у поставщика прокси.","Введите только цифры от 1 до 65535.","Сохраните профиль и повторите проверку."] },
    { code:"authentication",title:"Авторизация не подтверждена",when:"Логин или пароль могут быть неверными; также поставщик может ограничивать доступ по IP.",steps:["Сверьте тип прокси, адрес и порт с данными поставщика.","Введите логин и пароль заново; HTTP-логин не должен содержать двоеточие, пароль без логина не допускается.","Убедитесь, что поставщик допускает выбранный способ авторизации, и запустите диагностику."],warning:"Не отправляйте пароль в сообщениях или скриншотах." },
    { code:"diagnostic_info",title:"Как работает диагностика",when:"Задержка — приблизительное время HTTPS-ответа через прокси, не ICMP ping.",steps:["«Авторизация» показывает, подтверждён ли туннель с указанными данными.","«Соединение» показывает результат HTTPS-проверки, а не вход в аккаунт.","«Проверить скорость» загружает 1 МБ через активный прокси и оценивает пропускную способность. Результат приблизительный."],warning:"Проверка скорости выполняется только по вашему запросу." },
    { code:"network",title:"Прокси недоступен",when:"Проверка HTTPS через прокси не завершилась успешно. Причиной может быть недоступный сервер, неверный протокол, авторизация или ограничение поставщика.",steps:["Проверьте адрес, порт и тип выбранного профиля.","Уточните доступность прокси и разрешённые IP у поставщика.","Запустите «Диагностика»; если доступность не подтверждена, не запускайте защищаемые приложения."] },
    { code:"legacy_proxygateway",title:"Прежний ProxyGateway",when:"Для запуска приложений через новый менеджер нужна собственная защита.",steps:["Сохраните профиль и нажмите «Проверить совместимость». Эта проверка не меняет правила.","Сохраните работу в ChatGPT и Antigravity. Нажмите «Перейти на новый менеджер…». Если приложения не закроются, можно отдельно подтвердить принудительное завершение. Несохранённые данные будут потеряны.","Подтвердите запрос Windows. После проверки защиты подключите прокси и запускайте приложения из менеджера."],warning:"Прежний шлюз и его правила сохраняются. Новые правила ограничивают прямой доступ и после выхода." },
    { code:"protection",title:"Защита Windows не подтверждена",when:"Менеджер не подтвердил необходимые правила для запуска защищаемых приложений.",steps:["Нажмите «Проверить» в строке «Защита»: это чтение конфигурации, не сетевой тест.","Если требуется настройка, сначала выключите прокси и закройте защищаемые приложения.","Нажмите «Настроить» и прочитайте предупреждение перед подтверждением."],warning:"Правила могут ограничивать ChatGPT и Antigravity даже после выхода. Chrome Proxy использует отдельный профиль, а не системную блокировку." },
    { code:"app_missing",title:"Приложение не найдено",when:"Менеджер не обнаружил доверенную установленную копию выбранного приложения.",steps:["Проверьте, что приложение установлено в Windows.","Используйте обычный официальный установщик приложения, если оно отсутствует.","Перезапустите менеджер, чтобы он снова проверил доступность."] },
    { code:"apps",title:"Почему запуск недоступен",when:"Для запуска нужен активный проверенный прокси; ChatGPT и Antigravity также требуют подтверждённую защиту.",steps:["Сохраните профиль и нажмите «Подключить».","Проверьте строку «Защита». Если приложение не найдено, проверьте его установку.","Не пытайтесь обойти состояние ошибки обычным ярлыком."],warning:"Chrome Proxy использует отдельный профиль и не равен системной защите обычного Chrome." },
    { code:"egress",title:"Не удалось проверить внешний IP",when:"Сервис геоинформации не ответил через активный прокси или подключение потеряно.",steps:["Проверьте подключение и доступность прокси в диагностике.","Нажмите «Обновить» или «Проверить IP» ещё раз.","Страна и провайдер приблизительны; если данных нет, менеджер их не угадывает."] },
    { code:"comparison",title:"Сравнение прокси недоступно",when:"Сравнение требует выключенного подключения и от 1 до 8 настроенных сохранённых профилей.",steps:["Отключите прокси.","Сохраните параметры каждого нужного профиля. Убедитесь, что настроенных профилей не больше 8.","Откройте настройки, раздел «Профили», и сравните. Скорость измеряйте только при необходимости."] },
    { code:"profile_name",title:"Название профиля",when:"Название пустое, уже занято или превышает допустимую длину.",steps:["Введите уникальное название от 1 до 48 символов.","Не используйте управляющие символы, адрес или пароль в названии."] },
    { code:"settings",title:"Настройка не сохранена",when:"Локальное приложение не смогло сохранить выбранный параметр.",steps:["Повторите действие и проверьте сообщение.","Если автозапуск недоступен, не создавайте записи Windows вручную; менеджер должен подтвердить изменение.","Если тема не сохраняется, перезапустите установленное приложение и попробуйте снова."] },
    { code:"close",title:"Закрытие окна",when:"Кнопка × выполняет выбранное в настройках действие: спросить, свернуть в трей или завершить приложение.",steps:["Если менеджер выполняет операцию, дождитесь результата или отмените запрос закрытия.","Выберите «Свернуть в трей», чтобы сохранить активный прокси; «Закрыть полностью» отключает его. Отметьте «Запомнить выбор» только если хотите изменить постоянное действие кнопки ×.","Изменить выбор можно в настройках. Явный «Выход» в трее всегда завершает приложение."] },
    { code:"transfer",title:"Импорт и экспорт профилей",when:"Файл должен быть допустимым JSON профилей, а активное подключение — выключено.",steps:["Отключите прокси и сохраните текущий профиль.","Используйте файл, созданный в этом приложении; импорт добавляет профили, не заменяя текущие.","После импорта введите логины и пароли отдельно."],warning:"Никогда не добавляйте пароль в файл экспорта." }
  ];
  let helpArticles = new Map(fallbackHelp.map(article=>[article.code,article]));
  const helpAliases = {legacy:"legacy_proxygateway",old_gateway:"legacy_proxygateway",legacy_detected:"legacy_proxygateway",auth_failed:"authentication",invalid_host:"field_host",invalid_port:"field_port",profile_input:"invalid_profile",profile_password:"authentication",profile_off:"invalid_profile",profile_limit:"profile_name",profile_storage:"settings",proxy_port:"network",proxy_recovering:"network",proxy_retry_exhausted:"network",proxy_unreachable:"network",tls:"network",gateway_process:"network",engine_missing:"network",engine_integrity:"network",firewall_unverified:"protection",firewall_changed:"protection",protection_missing:"protection",app_not_found:"app_missing",app_running:"apps",connection_info:"egress",geo_unavailable:"egress",speed_unavailable:"diagnostic_info",profile_transfer:"transfer",import_export:"transfer",helper_missing:"protection",gateway_failed:"network",startup:"settings",autostart_conflict:"settings",uac:"protection",shortcut_conflict:"apps",shortcut_icon:"apps",busy:"general",cancelled:"general",windows:"general",unknown:"general"};
  function contextualTopic(message, fallback="general") {
    const text=String(message||"").toLowerCase();
    if (/proxygateway|прежн.{0,30}шлюз|стар.{0,30}шлюз|previous.{0,30}gateway/.test(text)) return "legacy_proxygateway";
    if (/парол|логин|авторизац|authentication/.test(text)) return "authentication";
    if (/брандмауэр|правил.{0,20}защит|firewall|защит.{0,20}подтверж|protection/.test(text)) return "protection";
    if (/приложени.{0,30}не найден|не установ|chrome.{0,30}не найден|app.{0,30}not found|not installed/.test(text)) return "app_missing";
    if (/недоступ|tls|https|тайм-аут|время ожид|timeout|unavailable/.test(text)) return "network";
    if (/импорт|экспорт|json|import|export/.test(text)) return "transfer";
    if (/1 до 8|сравнен|профил.{0,20}настроен|comparison/.test(text)) return "comparison";
    if (/порт|port/.test(text)) return "field_port";
    if (/адрес|сервер|address|server/.test(text)) return "field_host";
    return fallback;
  }
  function coreHelpTopic(message, fallback) {
    return typeof status?.helpTopic === "string" && status.helpTopic ? status.helpTopic :
      typeof status?.errorCode === "string" && status.errorCode ? status.errorCode : contextualTopic(message,fallback);
  }
  function helpCode(value, fallback="general") {
    const key=String(value||"");return helpArticles.has(key)?key:helpArticles.has(helpAliases[key])?helpAliases[key]:helpArticles.has(fallback)?fallback:"general";
  }
  const publicProblems={general:"Не удалось выполнить действие",bridge:"Нет связи с приложением",invalid_profile:"Проверьте параметры прокси",profile_input:"Некорректные параметры прокси",profile_password:"Введите пароль заново",field_host:"Некорректный адрес прокси",field_port:"Некорректный порт",authentication:"Авторизация не подтверждена",auth_failed:"Авторизация не подтверждена",network:"Прокси недоступен",proxy_unreachable:"Прокси недоступен",tls:"Соединение не подтверждено",legacy_proxygateway:"Совместимость защиты не подтверждена",protection:"Защита Windows не подтверждена",firewall_unverified:"Защита Windows не подтверждена",firewall_changed:"Защита не подтверждена. Проверьте конфигурацию",app_missing:"Приложение не найдено",app_running:"Приложение уже запущено",egress:"Не удалось проверить внешний IP",geo_unavailable:"Не удалось проверить внешний IP",speed_unavailable:"Не удалось проверить скорость",comparison:"Сравнение не завершено",profile_name:"Некорректное название профиля",profile_limit:"Не удалось изменить список профилей",profile_off:"Сначала отключите прокси",profile_storage:"Настройки недоступны",proxy_port:"Локальный порт занят",engine_missing:"Шлюз недоступен",engine_integrity:"Проверка шлюза не пройдена",gateway_process:"Шлюз недоступен",settings:"Не удалось сохранить настройку",startup:"Автозапуск не сохранён",autostart_conflict:"Автозапуск не подтверждён",close:"Не удалось изменить состояние окна",transfer:"Импорт или экспорт не выполнен",import_export:"Импорт или экспорт не выполнен",uac:"Настройка Windows не подтверждена",shortcut_icon:"Иконка недоступна",shortcut_conflict:"Ярлык уже существует",busy:"Дождитесь завершения операции",cancelled:"Операция отменена",windows:"Операция Windows не выполнена"};
  const operationHelp={set_language:"settings",set_auto_connect:"settings",connect:"network",disconnect:"network",save_profile:"invalid_profile",test_proxy:"network",check_connection_info:"egress",speed_test:"speed_unavailable",compare_profiles:"comparison",setup_protection:"protection",verify_protection:"protection",check_legacy_migration:"legacy_proxygateway",adopt_protection:"legacy_proxygateway",create_profile:"profile_name",rename_profile:"profile_name",delete_profile:"profile_limit",select_profile:"profile_limit",export_profiles:"transfer",import_profiles:"transfer",clear_history:"settings",set_autostart:"startup",set_autostart_mode:"startup",set_protection_check_interval:"settings",set_close_behavior:"close",create_shortcut:"general",launch_app:"apps"};
  publicProblems.proxy_recovering="Восстанавливаем соединение с прокси. Запуск приложений приостановлен.";
  publicProblems.proxy_retry_exhausted="Прокси не ответил после повторных попыток. Подключитесь снова.";
  publicProblems.tls="Не удалось подтвердить защищённое соединение";
  const protectionIssueText={profiles:"Проверьте службы и профили брандмауэра и разрешение локальных правил.",conflict:"Обнаружен конфликт с существующими правилами Windows.",create:"Не удалось создать правила брандмауэра Windows.",package:"Windows не создала правило для пакета ChatGPT.",persistent:"Сохранённые правила не прошли проверку.",active:"Правила не подтверждены в действующей политике Windows.",verify:"Созданные правила не прошли проверку.",timeout:"Проверка правил защиты превысила время ожидания.",legacy:"Найдены прежние правила защиты. Сначала проверьте совместимость.",windows:"Windows не подтвердила настройку брандмауэра.",address:"Windows отвергла адрес для правила брандмауэра.",access:"Нет доступа для настройки брандмауэра Windows.",remaining:"Очистка пропущена, правила защиты могут остаться в Windows.",protection_lost:"Защита ранее проверенных приложений не подтверждена. Запуск отменён; собственный шлюз выключен."};
  function structuredDiagnostic(state) {
    const parts=[];
    const issue=Object.prototype.hasOwnProperty.call(protectionIssueText,state?.protectionIssue)?t(protectionIssueText[state?.protectionIssue]):"";
    if(issue)parts.push(issue);
    // Only the enumerated contract is admissible. No OS exception, path, credential or arbitrary field is rendered.
    const d=state?.protectionDiagnostic;
    const phases={inspect:"Проверка правил",setup:"Настройка Windows",post_verify:"Проверка после настройки"};
    const stores={persistent:"PersistentStore (сохранённые правила)",active:"ActiveStore (действующие правила)"};
    const reasons={missing:"Отсутствует ожидаемое правило.",duplicate:"Найден дубликат ожидаемого правила.",query_failed:"Не удалось получить сведения от брандмауэра Windows.",filter_count:"Получен неполный или неожиданный набор фильтров.",mismatch:"Параметры правила не совпадают с ожидаемыми.",timeout:"Windows не ответила за отведённое время.",runtime:"Внутренняя ошибка проверки Windows.",unverified:"Точное несоответствие не определено.",access:"Windows отказала в доступе."};
    if(state?.hasError && d && Object.prototype.hasOwnProperty.call(phases,d.phase) &&
       Object.prototype.hasOwnProperty.call(reasons,d.reason)){
      parts.push(t(phases[d.phase])+": "+(Object.prototype.hasOwnProperty.call(stores,d.store)?t(stores[d.store])+". ":"")+t(reasons[d.reason]));
      if(["query_failed","runtime","timeout"].includes(d.reason)) parts.push(t("Повторите проверку без изменения правил."));
      else if(d.reason==="access") parts.push(t("Проверьте разрешения Windows."));
      else parts.push(t("Не отключайте брандмауэр и не удаляйте правила вручную."));
    }
    if(issue && state.rulesMayRemain===true)parts.push(t("Часть новых правил могла сохраниться. Проверьте защиту повторно."));
    const blocker=state?.blocker;
    if((state?.errorCode==="app_running" || state?.errorCode==="proxy_port" || issue || state?.legacyMigration?.checked) && blocker &&
       typeof blocker.name==="string" && /^(?=.{1,96}$)[a-zA-Z0-9._ +()-]+\.exe$/.test(blocker.name) &&
       Number.isSafeInteger(blocker.pid) && blocker.pid>0 && typeof blocker.unverified==="boolean") {
      parts.push(uiLanguage()==="en"?(blocker.unverified?`Windows could not verify process ${blocker.name} (PID ${blocker.pid}).`:state?.errorCode==="proxy_port"?`Port 18819 is in use by ${blocker.name} (PID ${blocker.pid}). Other processes will not be terminated.`:`Blocking process: ${blocker.name} (PID ${blocker.pid}).`):(blocker.unverified?`Windows не удалось проверить процесс ${blocker.name} (PID ${blocker.pid}).`:state?.errorCode==="proxy_port"?`Порт 18819 занят процессом ${blocker.name} (PID ${blocker.pid}). Другие процессы не будут завершены.`:`Мешает процесс ${blocker.name} (PID ${blocker.pid}).`));
    }
    return parts;
  }
  function publicProblem(raw, fallback="general", explicit="") {
    const message=raw instanceof Error?raw.message:String(raw||"");
    const known={"Закройте приложение и его фоновые процессы вручную.":"app_running",
      "Настройка Windows не подтверждена. Проверьте разрешение на повышение прав.":"uac",
      "Локальный порт недоступен. Другие процессы не изменены.":"proxy_port",
      "Не прошла проверка защищённого соединения TLS.":"tls",
      "Проверьте параметры прокси и данные авторизации.":"profile_input",
      "Параметры профиля изменились. Введите пароль заново.":"profile_password",
      "Не удалось прочитать или сохранить локальные настройки.":"profile_storage"};
    const localizedKnown=Object.keys(known).find(key=>t(key)===message);
    const code=publicProblems[explicit]?explicit:known[message]||known[localizedKnown]||contextualTopic(raw,fallback);
    // Never echo a thrown backend/OS error or unknown code into a problem label.
    return t(publicProblems[code]||publicProblems[helpAliases[code]]||publicProblems[fallback]||publicProblems.general);
  }
  function compatibleBlockers(items) {
    const safe=new Set();
    for(const item of Array.isArray(items)?items:[]) {
      const value=String(item||"").toLowerCase();
      if(typeof item==="string" && /^(Запущен процесс|Не удалось проверить процесс|Running process|Could not verify process) [a-zA-Z0-9._ +()-]{1,92}\.exe \(PID [1-9][0-9]{0,9}\)\.$/.test(item))safe.add(uiLanguage()==="en"?item.replace(/^Запущен процесс /,"Running process ").replace(/^Не удалось проверить процесс /,"Could not verify process "):item);
      else if(/задач|task/.test(value))safe.add("Задача прежней защиты сохранится.");
      else if(/шлюз|gateway/.test(value))safe.add("Прежний шлюз работает. Менеджер его не остановит.");
      else if(/покрытие|uncovered/.test(value))safe.add("Старые правила могут защищать и другие программы.");
      else if(/признаки старого|previous startup/.test(value))safe.add("Настройки прежнего запуска сохранятся.");
      else if(/владел|owner|учётн|учетн/.test(value))safe.add("Не подтверждён владелец прежней конфигурации.");
      else if(/резерв|backup|восстанов/.test(value))safe.add("Не подтверждена возможность восстановления.");
      else if(/работает|запущен|активн|running|process|процесс/.test(value))safe.add("Есть работающие приложения. Сохраните изменения перед переходом.");
      else if(/правил|rule|helper|компонент|coverage|пут|path/.test(value))safe.add("Обнаружены правила прежней защиты.");
      else safe.add("Безопасная совместимость не подтверждена.");
    }
    return [...safe].map(t);
  }
  function showErrorHelp(id, visible) { const button=byId(id); if(button)button.hidden=!visible; }
  function errorRow(name, visible) {
    const row=byId(name+"-row"), message=byId(name);
    if(row)row.hidden=!visible;if(message)message.hidden=!visible;
    const ids={"field-error":"field-help","profile-name-error":"profile-name-help","settings-error":"settings-error-help","close-choice-error":"close-choice-help","history-error":"history-error-help"};
    if(ids[name])showErrorHelp(ids[name],visible);
  }
  function renderHelpArticle(code) {
    const article=helpArticles.get(helpCode(code));if(!article)return;
    el.helpTopic.value=article.code;
    setText(el.helpTitle,t(article.title));setText(el.helpWhen,t(article.when));
    el.helpSteps.replaceChildren();
    for(const step of article.steps){const li=document.createElement("li");li.textContent=t(step);el.helpSteps.append(li);}
    setText(el.helpWarning,t(article.warning||""));el.helpWarning.hidden=!article.warning;
  }
  function fillHelpTopics() {
    const selected=el.helpTopic.value;el.helpTopic.replaceChildren();
    for(const article of helpArticles.values()){const opt=document.createElement("option");opt.value=article.code;opt.textContent=t(article.title);el.helpTopic.append(opt);}
    if(helpArticles.has(selected))el.helpTopic.value=selected;
  }
  async function loadHelpCatalog() {
    if(helpCatalogLoaded)return;
    if(helpCatalogPromise)return helpCatalogPromise;
    const revision=helpRevision;
    helpCatalogPromise=(async()=>{
      try {
        const articles=await invoke("get_help");
        if(revision!==helpRevision||!Array.isArray(articles))return;
        for(const a of articles){if(!a||typeof a.code!=="string"||typeof a.title!=="string"||typeof a.when!=="string"||!Array.isArray(a.steps)||!a.steps.every(x=>typeof x==="string"))continue;
          helpArticles.set(a.code,{code:a.code,title:a.title,when:a.when,steps:a.steps.slice(0,12),warning:typeof a.warning==="string"?a.warning:""});}
        helpCatalogLoaded=true;
      } catch(_) { /* Offline bridge: built-in guidance stays available. */ }
      finally {if(revision===helpRevision)helpCatalogPromise=null;}
    })();
    return helpCatalogPromise;
  }
  async function openHelp(code, fallback="general", catalog=false) {
    if(el.help.open||helpPending)return;
    helpPending=true; const previous=/** @type {HTMLElement|null} */(document.activeElement);
    hidePassword();el.helpTopicField.hidden=!catalog;setText(byId("help-title"),catalog?t("Справочник ошибок"):t("Справка"));fillHelpTopics();const initial=helpCode(code,fallback);renderHelpArticle(initial);
    el.help.addEventListener("close",()=>{helpPending=false;if(previous&&document.contains(previous))previous.focus();},{once:true});
    openModal(el.help);
    await loadHelpCatalog();
    if(el.help.open){const old=el.helpTopic.value;fillHelpTopics();renderHelpArticle(old===initial&&helpArticles.has(code)?code:old);}
  }
  el.helpTopic.addEventListener("change",()=>renderHelpArticle(el.helpTopic.value));
  document.addEventListener("click",event=>{
    const button=event.target instanceof Element?event.target.closest("[data-help]"):null;
    if(!button||button.hidden||button.disabled)return;
    const type=button.dataset.help;let code=type,fallback="general";
    if(type==="notice"){fallback=ready?contextualTopic(el.notice.textContent):"bridge";code=coreHelpTopic(el.notice.textContent,fallback);}
    else if(type==="field"){code=fieldHelp;fallback="invalid_profile";}
    else if(type==="settings"){
      code=button.id.startsWith("close-behavior")?"close":
        button.id.startsWith("autostart")?"startup":settingsHelp;
      fallback="settings";
    }
    else if(type==="diagnostic"){fallback=contextualTopic(el.diagnosticResult.textContent,"network");code=coreHelpTopic(el.diagnosticResult.textContent,fallback);}
    else if(type==="egress"){fallback="egress";code=coreHelpTopic(el.infoPrimary.textContent,fallback);}
    else if(type==="comparison"){fallback="comparison";code=coreHelpTopic(el.comparisonProgress.textContent,fallback);}
    else if(type?.startsWith("app-")){code=button.dataset.reason==="missing"?"app_missing":button.dataset.reason==="protection"?"protection":"apps";fallback=code;}
    else if(type==="index"){code="general";}
    else if(type==="comparison-item"){code=contextualTopic(button.dataset.reason,"network");fallback="network";}
    else if(type==="history-clear"){fallback="settings";code=coreHelpTopic(byId("history-error").textContent,fallback);}
    else if(type==="history-error"){fallback={diagnostic:"network",speed:"network",geo:"egress",compare:"comparison",protection:"protection"}[button.dataset.kind]||"general";code=button.dataset.code||fallback;}
    void openHelp(code,fallback,type==="index");
  });

  /** @param {unknown} value @param {boolean} loadProfile */
  function applySnapshot(value, loadProfile, closeToken = operation ? operationCloseRevision : closeRevision) {
    if (!value || typeof value !== "object" || !("status" in value) || !("profile" in value)) {
      throw new Error(t("Приложение вернуло неполное состояние."));
    }
    const snapshot = /** @type {Snapshot} */ (value);
    if (!snapshot.status || typeof snapshot.status.connected !== "boolean" || !snapshot.profile) {
      throw new Error(t("Некорректное состояние приложения."));
    }
    const previous = status;
    const previousId = selectedProfileId;
    const incoming = Array.isArray(snapshot.profiles) ? snapshot.profiles : [];
    profiles = incoming.filter(p => p && typeof p.id === "string" && typeof p.name === "string" && p.id !== NEW_PROFILE);
    selectedProfileId = typeof snapshot.selectedProfileId === "string" ? snapshot.selectedProfileId : (profiles.find(p => p.selected)?.id || "");
    const externalChange = Boolean(previousId && selectedProfileId && previousId !== selectedProfileId);
    if (externalChange && !loadProfile) {
      // The selected identity is authoritative. Never save a previous profile's
      // draft into a different profile after an external selection.
      if (isDirty()) notice = { text: t("Выбранный профиль изменился. Черновик был сброшен."), kind: "normal" };
      loadProfile = true;
    }
    status = snapshot.status;
    if(window.pmI18n?.setLanguage(status.language)){
      profileOptionsSignature=comparisonSignature=historySignature=legacySignature="";
      helpRevision++;helpCatalogLoaded=false;helpCatalogPromise=null;
      helpArticles=new Map(fallbackHelp.map(article=>[article.code,article]));
      for(const key of Object.keys(appFeedback))delete appFeedback[key];
      notice=null;profileFeedback("");
      const passwordShown=el.password.type==="text";
      el.togglePassword.setAttribute("aria-label",t(passwordShown?"Скрыть пароль":"Показать пароль"));
      el.togglePassword.title=t(passwordShown?"Скрыть пароль":"Показать пароль");
      if(el.help.open){const key=el.helpTopic.value;fillHelpTopics();renderHelpArticle(key);void loadHelpCatalog().then(()=>{if(el.help.open){fillHelpTopics();renderHelpArticle(key);}});}
    }
    acceptAppCatalog(snapshot);
    if (suppressedStatusError && statusErrorKey(status) !== suppressedStatusError) suppressedStatusError = "";
    if (closeToken === closeRevision) closePending = Boolean(status.closePromptPending);
    else status.closePromptPending = closePending;
    if (!status.connected || previous && !previous.connected && status.connected) infoLocalError = "";
    if (!status.connected || previous && !previous.connected && status.connected || externalChange) infoSessionValid = false;
    if (!operation && notice && previous && (previous.message !== status.message ||
      previous.connected !== status.connected || statusErrorKey(previous) !== statusErrorKey(status))) notice = null;
    const incomingProfile = snapshot.profile;
    const changedProfile = savedProfile && (
      String(incomingProfile.scheme || "http").toLowerCase() !== savedProfile.scheme ||
      String(incomingProfile.host || "") !== savedProfile.host ||
      (Number(incomingProfile.port) || 0) !== savedProfile.port ||
      String(incomingProfile.username || "") !== savedProfile.username ||
      Boolean(incomingProfile.hasPassword) !== savedProfile.hasPassword);
    if (loadProfile || !profileLoaded || changedProfile && !isDirty()) setProfile(incomingProfile);
    if (previous && previous.connected !== status.connected) {
      profileFeedback("");
      for (const key of Object.keys(appFeedback)) delete appFeedback[key];
    }
    ready = true;
    render();
  }

  /** @param {ProxyProfile} profile */
  function setProfile(profile) {
    // No password is ever loaded from stored data into the input.
    savedProfile = {
      scheme: String(profile.scheme || "http").toLowerCase() === "socks5" ? "socks5" : "http",
      host: String(profile.host || ""),
      port: Number(profile.port) || 0,
      username: String(profile.username || ""),
      password: "",
      hasPassword: Boolean(profile.hasPassword),
      chromeExecutable: String(profile.chromeExecutable || "")
    };
    profileLoaded = true;
    preservePassword = savedProfile.hasPassword;
    el.scheme.value = savedProfile.scheme;
    el.host.value = savedProfile.host;
    el.port.value = savedProfile.port ? String(savedProfile.port) : "";
    el.username.value = savedProfile.username;
    el.password.value = "";
    passwordIdentity = null;
    hidePassword();
    clearFieldError();
    profileFeedback("");
  }

  /**
   * Parse an explicitly pasted endpoint locally. Returning null delegates a
   * plain hostname/IPv4/IPv6 paste to the normal input behavior.
   * @param {string} raw
   */
  function parsePastedProxy(raw) {
    const text = raw.trim();
    const explicit = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
    const hasUserInfo = text.includes("@");
    const bracketEndpoint = text.startsWith("[") && text.includes("]:");
    const singleColon = (text.match(/:/g) || []).length === 1;
    if (!explicit && !hasUserInfo && !bracketEndpoint && !singleColon) return null;
    const fail = () => { throw new Error(t("Вставьте HTTP/SOCKS5-адрес с портом или сервер:порт.")); };
    if (/[\r\n\t\u0000-\u001f\u007f-\u009f]/.test(text)) return fail();
    let scheme = el.scheme.value, authority = text, username = "", password = "";
    if (explicit) {
      const match = /^(http|socks5):\/\/([^/?#]+)\/?$/i.exec(text);
      if (!match) return fail();
      scheme = match[1].toLowerCase(); authority = match[2];
      // URL decodes neither userinfo explicitly nor the HTTP default port.
      // Preserve the raw authority port and decode only credential fields.
      try {
        const parsed = new URL(text);
        username = decodeURIComponent(parsed.username);
        password = decodeURIComponent(parsed.password);
      } catch (_) { return fail(); }
      if (authority.includes("@")) authority = authority.slice(authority.lastIndexOf("@") + 1);
    } else if (hasUserInfo) {
      // Do not put credential-looking text into a visible hostname input.
      return fail();
    }
    const endpoint = /^(?:\[([^\]]+)\]|([^:\[\]\s/@?#]+)):(\d{1,5})$/.exec(authority);
    if (!endpoint) return fail();
    const port = Number(endpoint[3]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return fail();
    let host = endpoint[1] || endpoint[2];
    if (endpoint[1]) {
      try { host = new URL("http://[" + host + "]:1").hostname.slice(1, -1); }
      catch (_) { return fail(); }
    } else if (host.length > 253 || !host.split(".").every(label =>
      /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label))) return fail();
    const byteLength = value => new TextEncoder().encode(value).length;
    if (byteLength(username)>255 || byteLength(password)>255 ||
      /[\u0000-\u001f\u007f-\u009f]/.test(username+password) ||
      scheme === "http" && username.includes(":") || !username && password) return fail();
    return { scheme, host, port, username, password, explicit };
  }

  el.host.addEventListener("paste", event => {
    if (el.fields.disabled) return;
    const raw = event.clipboardData?.getData("text/plain") || "";
    if (!raw) return;
    try {
      const parsed = parsePastedProxy(raw);
      if (!parsed) return;
      event.preventDefault();
      const sameEndpoint = el.scheme.value === parsed.scheme &&
        el.host.value.trim() === parsed.host && Number(el.port.value) === parsed.port;
      el.scheme.value = parsed.scheme;
      el.host.value = parsed.host;
      el.port.value = String(parsed.port);
      // A complete URL specifies its own auth; a new bare endpoint must never
      // inherit credentials from a different proxy. No automatic save/launch.
      if (parsed.explicit || !sameEndpoint) {
        preservePassword = false;
        el.username.value = parsed.username;
        el.password.value = parsed.password;
        passwordIdentity = parsed.password ? credentialIdentity() : null;
      }
      hidePassword();
      clearFieldError();
      render();
    } catch (error) {
      event.preventDefault();
      fieldError(el.host, t("Некорректный прокси. Вставьте HTTP/SOCKS5-адрес с портом или сервер:порт."));
    }
  });

  function hidePassword() {
    el.password.type = "password";
    el.togglePassword.setAttribute("aria-pressed", "false");
    el.togglePassword.setAttribute("aria-label", t("Показать пароль"));
    el.togglePassword.title = t("Показать пароль");
  }

  /** @returns {ProxyProfile} */
  function readProfile() {
    return {
      scheme: el.scheme.value,
      host: el.host.value.trim(),
      port: Number(el.port.value.trim()) || 0,
      username: el.username.value,
      password: el.password.value,
      hasPassword: Boolean(el.password.value || preservePassword),
      chromeExecutable: savedProfile?.chromeExecutable || ""
    };
  }

  function isDirty() {
    if (!savedProfile) return false;
    const p = readProfile();
    return p.scheme !== savedProfile.scheme || p.host !== savedProfile.host ||
      el.port.value.trim() !== (savedProfile.port ? String(savedProfile.port) : "") || p.username !== savedProfile.username ||
      p.password !== "" || preservePassword !== savedProfile.hasPassword;
  }

  function clearFieldError() {
    errorRow("field-error",false);
    setText(el.fieldError, "");
    el.form.removeAttribute("aria-describedby");
    profileFailure = false;
    for (const input of [el.scheme, el.host, el.port, el.username, el.password]) {
      input.removeAttribute("aria-invalid");
      const ids = (input.getAttribute("aria-describedby") || "").split(/\s+/).filter(id => id && id !== "field-error");
      if (ids.length) input.setAttribute("aria-describedby", ids.join(" "));
      else input.removeAttribute("aria-describedby");
    }
    fieldFailure = null;
  }

  function formError(message, code) {
    clearFieldError();
    const row = byId("field-error-row");
    if (row) {
      el.fields.after(row);
      row.tabIndex = -1;
    }
    profileFailure = true;
    fieldHelp = code || "invalid_profile";
    setText(el.fieldError, message);
    el.form.setAttribute("aria-describedby", "field-error");
    errorRow("field-error", true);
    if (row instanceof HTMLElement) row.focus({preventScroll:false});
  }
  function profileFeedback(message) {
    const feedback = byId("profile-feedback");
    if (!feedback) return;
    setText(feedback, message);
    feedback.hidden = !message;
  }
  function settingsFeedback(id, message, kind = "") {
    const row = byId(id + "-row"), text = byId(id), help = byId(id + "-help");
    if (!row || !text) return;
    row.dataset.kind = kind;
    row.classList.toggle("pending", kind === "pending");
    row.classList.toggle("success", kind === "success");
    text.setAttribute("role", kind === "error" ? "alert" : "status");
    setText(text, message);
    text.hidden = !message;
    row.hidden = !message;
    if (help) help.hidden = kind !== "error";
  }

  function credentialIdentity() {
    return JSON.stringify([el.scheme.value, el.host.value.trim(), el.port.value.trim(), el.username.value]);
  }
  function clearChangedFieldError(control) {
    if (!fieldFailure) return;
    if (fieldFailure === control || fieldFailure === el.password &&
        [el.scheme, el.host, el.port, el.username].includes(control)) clearFieldError();
  }

  /** @param {HTMLInputElement|HTMLSelectElement} field @param {string} message */
  function fieldError(field, message) {
    clearFieldError();
    field.setAttribute("aria-invalid", "true");
    const descriptions = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean);
    field.setAttribute("aria-describedby", [...descriptions, "field-error"].join(" "));
    const row = byId("field-error-row");
    const group = field.closest(".proxy-grid, .auth-grid");
    if (row && group) group.after(row);
    fieldFailure = field;
    setText(el.fieldError, message);
    fieldHelp = field===el.port?"field_port":field===el.host?"field_host":field===el.username||field===el.password?"authentication":"invalid_profile";
    errorRow("field-error",true);
    field.focus();
    return null;
  }

  /** @returns {ProxyProfile|null} */
  function validateProfile() {
    clearFieldError();
    const p = readProfile();
    if (!["http", "socks5"].includes(p.scheme)) return fieldError(el.scheme, t("Выберите HTTP или SOCKS5."));
    if (!p.host) return fieldError(el.host, t("Укажите сервер."));
    let validHost = p.host.length <= 253 && p.host.split(".").every(label =>
      /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label));
    if (p.host.includes(":")) {
      try { validHost = new URL("http://[" + p.host + "]:1").hostname.startsWith("["); }
      catch (_) { validHost = false; }
    }
    if (!validHost) {
      return fieldError(el.host, t("Укажите корректный адрес сервера без протокола и порта."));
    }
    if (!/^\d{1,5}$/.test(el.port.value.trim()) || !Number.isInteger(p.port) || p.port < 1 || p.port > 65535) {
      return fieldError(el.port, t("Порт должен быть от 1 до 65535."));
    }
    const bytes = value => new TextEncoder().encode(value).length;
    if (bytes(p.username) > 255 || /[\u0000-\u001f\u007f-\u009f]/.test(p.username)) {
      return fieldError(el.username, t("Логин: максимум 255 байт, без управляющих символов."));
    }
    if (bytes(p.password) > 255 || /[\u0000-\u001f\u007f-\u009f]/.test(p.password)) {
      return fieldError(el.password, t("Пароль: максимум 255 байт, без управляющих символов."));
    }
    if (p.scheme === "http" && p.username.includes(":")) {
      return fieldError(el.username, t("Логин HTTP-прокси не должен содержать двоеточие."));
    }
    if (!p.username && p.hasPassword) return fieldError(el.username, t("Для пароля укажите логин или очистите пароль."));
    if (p.password && passwordIdentity !== credentialIdentity()) {
      return fieldError(el.password, t("Для изменённого прокси введите пароль заново или нажмите «Очистить»."));
    }
    if (savedProfile?.hasPassword && preservePassword && !p.password &&
        (p.scheme !== savedProfile.scheme || p.host !== savedProfile.host ||
          p.port !== savedProfile.port || p.username !== savedProfile.username)) {
      return fieldError(el.password, t("Для изменённого прокси введите пароль заново или нажмите «Очистить»."));
    }
    return p;
  }

  /** @param {boolean} connected @param {boolean} disabled */
  function renderConnectionInfo(connected, disabled) {
    const details=byId("connection-info-details");

    el.infoRow.hidden = !connected || !ready;
    el.checkInfo.disabled = disabled || !connected;
    const checking = operation === "check_connection_info";
    const rawInfoError=infoLocalError||(infoSessionValid?status?.connectionInfoError:"");
    const error=rawInfoError?publicProblem(rawInfoError,"egress","egress"):"";
    const info = infoSessionValid ? status?.connectionInfo : null;
    const ip = sanitize(info?.ip);
    el.infoRow.classList.toggle("error", Boolean(error && !checking));
    showErrorHelp("info-help",Boolean(error && !checking));
    el.infoValue.removeAttribute("title");
    el.infoValue.classList.toggle("result-reveal",!checking&&Boolean(connected&&ip&&!error));
    el.infoSecondary.hidden = !connected || checking || Boolean(error) || !ip;
    if (checking) setText(el.infoPrimary, t("Проверка…"));
    else if (error) setText(el.infoPrimary, error);
    else if (connected && ip) {
      setText(el.infoPrimary, [ip,sanitize(info?.country)].filter(Boolean).join(" · "));
      const metadata = [sanitize(info?.provider),sanitize(info?.asn),
        info?.dataCenter ? t("Дата-центр: ") + sanitize(info.dataCenter) : "", t("IP.SB · геоданные приблизительны")].filter(Boolean);
      const checked = Number(info?.checkedAt);
      if (Number.isFinite(checked) && checked > 0) {
        const stamp = new Date(checked*1000);
        if (!Number.isNaN(stamp.getTime())) metadata.push(stamp.toLocaleString(uiLocale()));
      }
      setText(el.infoSecondary,metadata.join(" · "));
    } else setText(el.infoPrimary, t("Не проверен"));
    if(details){details.hidden=!connected||checking||Boolean(error)||!ip;if(!connected)details.open=false;}
    setText(el.checkInfo, ip && !error ? t("Обновить") : t("Проверить IP"));
    el.checkInfo.setAttribute("aria-label", ip && !error ? t("Обновить сведения об IP через IP.SB") : t("Проверить IP через IP.SB"));
  }

  /** @param {boolean} disabled @param {boolean} connected */
  function renderProfiles(disabled, connected) {
    const available = profiles.length > 0 && profiles.some(p => p.id === selectedProfileId);
    el.profileTools.hidden = !available;
    el.profileSelector.disabled = !available || disabled || connected;
    const comparing = operation === "compare_profiles";
    el.profileMenu.disabled = !available || (disabled && !comparing);
    const signature = JSON.stringify(profiles.map(p => [p.id,p.name]));
    if (signature !== profileOptionsSignature) {
      profileOptionsSignature = signature;
      el.profileSelector.replaceChildren();
      for (const profile of profiles) {
        const option = document.createElement("option");
        option.value = profile.id;
        option.textContent = profile.name;
        el.profileSelector.append(option);
      }
      const add = document.createElement("option");
      add.value = NEW_PROFILE; add.textContent = t("+ Новый профиль");
      add.disabled = profiles.length >= 40;
      el.profileSelector.append(add);
    }
    if (selectedProfileId) el.profileSelector.value = selectedProfileId;
    el.profileSelector.title = connected ? t("Отключите прокси для выбора профиля") : (profiles.find(p => p.id === selectedProfileId)?.name || t("Профиль прокси"));
    el.deleteProfile.disabled = disabled || connected || profiles.length <= 1;
    el.renameProfile.disabled = disabled || connected;
    el.createProfile.disabled = disabled || connected || profiles.length >= 40;
    el.compareProfiles.disabled = (disabled && !comparing) || connected || !available;
    const limitHint = byId("profile-limit-hint");
    const deleteHint = byId("profile-delete-hint");
    if (limitHint) limitHint.hidden = profiles.length < 40;
    if (deleteHint) deleteHint.hidden = profiles.length > 1;
    el.exportProfiles.disabled = disabled || connected || !available;
    el.importProfiles.disabled = disabled || connected || profiles.length >= 40;
  }

  /** @param {boolean} connected @param {boolean} disabled */
  function renderDiagnostics(connected, disabled) {
    const diag=status?.diagnostics;
    const checking=operation==="test_proxy",measuring=operation==="speed_test";
    const latency=diag?.latencyMs,speed=diag?.speedMbps;
    const hasLatency=typeof latency==="number"&&Number.isFinite(latency)&&latency>=0;
    const hasSpeed=typeof speed==="number"&&Number.isFinite(speed)&&speed>=0;
    const rawAuth=String(diag?.authStatus||"");
    let auth="—";
    if(/не подтверж|отклон|ошиб|неверн|отказ|not verified|rejected|failed|denied/i.test(rawAuth))auth=t("Не подтверждена");
    else if(/без заданн|без авторизац|не задан|не требуется|not set|not required/i.test(rawAuth))auth=t("Не задана");
    else if(/задан|соединение проверено|туннель успешно|set; connection verified/i.test(rawAuth))auth=t("Задана");
    else if(/успешна|принята|тестовая авторизац|successful|accepted|test authentication/i.test(rawAuth))auth=t("Успешна");
    else if(rawAuth)auth=t("Не подтверждена");
    const rawMessage=String(diag?.message||"");
    const diagError=Boolean(!checking&&!measuring&&(diagnosticFailure||/не удалось|ошиб|недоступ|не подтверж|отказ|тайм-аут|не пройдена|could not|failed|unavailable|not verified|denied|timed out|timeout/i.test(rawMessage)));
    setText(el.diagnosticLatency,checking?t("Проверка…"):hasLatency?Math.round(latency)+t(" мс"):"—");
    setText(el.diagnosticAuth,checking?t("Проверка…"):auth);
    const speedError=diagError&&(/скорост|замер|speed/i.test(rawMessage)||diagnosticFailure===t(publicProblems.speed_unavailable));
    const connectionError=diagError&&!speedError;
    setText(el.diagnosticResult,checking?t("Проверка…"):hasLatency&&!connectionError?t("Работает"):connectionError?t("Не подтверждено"):measuring?t("Проверка…"):t("Не проверено"));
    el.diagnosticResult.classList.toggle("error",connectionError);showErrorHelp("diagnostic-help",connectionError);showErrorHelp("speed-help",speedError);
    el.diagnosticResult.classList.toggle("result-reveal",!checking&&!measuring&&Boolean(hasLatency||diagError));
    setText(el.diagnosticSpeed,measuring?t("Проверка…"):hasSpeed?speed.toLocaleString(uiLocale(),{maximumFractionDigits:2})+t(" Мбит/с"):t("Не измерена"));
    el.diagnosticsHint.textContent=connected?t("Задержка — приблизительное время HTTPS-ответа. Проверка скорости загружает 1 МБ через активный прокси."):t("Задержка — приблизительное время HTTPS-ответа. Для проверки скорости подключите прокси.");
    el.repeatDiagnostic.disabled=disabled;
    el.speedTest.disabled=disabled||!connected;
    el.speedTest.hidden=measuring;
    el.speedTest.title=connected?t("Проверка скорости: загрузка 1 МБ через прокси"):t("Сначала подключите прокси");
    el.cancelSpeed.hidden=!measuring;el.cancelSpeed.disabled=cancelRequested;
    setText(el.cancelSpeed,cancelRequested?t("Отмена…"):t("Отменить тест"));
    const speedHint=byId("diagnostics-speed-hint");
    if(speedHint)setText(speedHint,connected?t("Загрузка 1 МБ через прокси"):t("Для замера подключите прокси"));
    const feedbackRow=byId("diagnostics-feedback-row"),feedback=byId("diagnostics-feedback");
    const message=cancellationFailure||diagnosticFailure||(speedError?t(publicProblems.speed_unavailable):connectionError?t(publicProblems.network):"");
    if(feedbackRow)feedbackRow.hidden=!message;
    if(feedback){setText(feedback,message);feedback.hidden=!message;}
    showErrorHelp("diagnostics-feedback-help",Boolean(message&&!cancellationFailure));
  }

  /** @param {boolean} connected @param {boolean} disabled */
  function renderComparison(connected, disabled) {
    const running = operation === "compare_profiles";
    const rawComparisonError=comparisonLocalError||status?.comparisonError;
    const confirmedCancel=!comparisonLocalError&&["Сравнение отменено.","Сравнение отменено; показаны полученные результаты.","Comparison canceled.","Comparison canceled; showing completed results."].includes(String(status?.comparisonError||""));
    const error=rawComparisonError&&!confirmedCancel?publicProblem(rawComparisonError,"comparison"):"";
    const results = !running && comparisonFresh && !error && !connected && ready && Array.isArray(status?.comparison) ? [...status.comparison] : [];
    const sort=el.comparisonSort.value;
    const metric=(v,fallback)=>typeof v==="number"&&Number.isFinite(v)&&v>=0?v:fallback;
    results.sort((a,b)=>{if(sort==="name")return String(a.name).localeCompare(String(b.name),uiLanguage());
      if(a.available!==b.available)return a.available?-1:1;
      return (sort==="speed"?metric(b.speedMbps,-1)-metric(a.speedMbps,-1):metric(a.latencyMs,Infinity)-metric(b.latencyMs,Infinity))||String(a.name).localeCompare(String(b.name),uiLanguage());});
    el.comparisonSortRow.hidden=!results.length;
    el.runComparison.disabled = disabled || connected || profiles.length===0;
    el.runComparison.hidden=running;
    el.comparisonSpeed.disabled = disabled || connected;
    el.cancelComparison.hidden = !running;
    el.cancelComparison.disabled = cancelRequested;
    el.closeComparison.disabled = false;
    setText(el.cancelComparison, cancelRequested ? t("Отмена…") : t("Отменить тест"));
    setText(el.comparisonProgress, running ? (cancelRequested ? t("Отмена…") : t("Проверка сохранённых прокси…")) :
      cancellationFailure || error || (confirmedCancel ? (results.length ? t("Проверка остановлена. Получено результатов — ")+results.length : t("Проверка остановлена")) :
      connected ? t("Отключите прокси для сравнения.") : results.length ? t("Проверено: ")+results.length : ""));
    el.comparisonProgress.classList.toggle("error",Boolean(error && !running));
    showErrorHelp("comparison-help",Boolean(error && !running && !/отмен|cancel/i.test(error)));
    el.comparisonResults.hidden = !results.length;
    el.comparisonResults.classList.toggle("result-reveal",Boolean(results.length));
    const signature = JSON.stringify(results);
    if (signature === comparisonSignature) return;
    comparisonSignature = signature;
    el.comparisonResults.replaceChildren();
    const fmt = (n,unit) => typeof n === "number" && Number.isFinite(n) && n >= 0 ? n.toLocaleString(uiLocale(),{maximumFractionDigits:2})+unit : "—";
    for (const result of results) {
      const li = document.createElement("li"); li.className = "comparison-item";
      const title = document.createElement("div"); title.className = "comparison-name";
      const name = document.createElement("strong"); name.textContent = sanitize(result.name) || t("Профиль");
      const badge = document.createElement("span"); badge.className = "comparison-state";
      badge.textContent = result.available ? t("Доступен") : t("Недоступен");
      badge.classList.toggle("error",!result.available);title.append(name,badge);
      if(!result.available){const help=document.createElement("button");help.type="button";help.className="help-button";help.dataset.help="comparison-item";help.dataset.reason=publicProblem(result.message,"network");help.textContent="?";help.setAttribute("aria-label",t("Помощь при ошибке проверки прокси"));help.title=t("Причина и решение");title.append(help);}li.append(title);
      const metrics = document.createElement("div"); metrics.className = "comparison-metrics";
      const values = ["HTTPS: "+fmt(result.latencyMs,t(" мс"))];
      if (result.authStatus) values.push(result.available?/без заданн|не задан|не требуется|not set|not required/i.test(result.authStatus)?t("Авторизация не задана"):/задан|соединение проверено|https успешен|set; connection verified/i.test(result.authStatus)?t("Авторизация задана"):/успешна|принята|тестовая авторизац|successful|accepted|test authentication/i.test(result.authStatus)?t("Авторизация успешна"):t("Авторизация не подтверждена"):t("Авторизация не подтверждена"));
      if (typeof result.speedMbps === "number") values.push(fmt(result.speedMbps,t(" Мбит/с")));
      metrics.textContent = values.filter(Boolean).join(" · "); li.append(metrics);
      if (!result.available) { const msg = document.createElement("div"); msg.className = "comparison-message"; msg.textContent = publicProblem(result.message,"network"); li.append(msg); }
      el.comparisonResults.append(li);
    }
  }
  async function cancelMeasurement() {
    if (!["compare_profiles","speed_test"].includes(operation) || cancelRequested) return;
    const token = generation;
    cancellationFailure = "";
    measurementEscapeAllowed = false;
    cancelRequested = true; render();
    window.clearTimeout(cancelTimer);
    cancelTimer = window.setTimeout(() => {
      if (token !== generation || !["compare_profiles","speed_test"].includes(operation)) return;
      measurementEscapeAllowed = true;
      cancellationFailure = t("Операция ещё не завершена. Можно закрыть окно и вернуться к проверке.");
      render();
    }, 10000);
    try { await invoke("cancel_speed_test"); }
    catch (error) {
      if (token !== generation) return;
      window.clearTimeout(cancelTimer);
      cancelRequested = false;
      measurementEscapeAllowed = true;
      cancellationFailure = t("Не удалось запросить отмену. Повторите попытку.");
      render();
    }
  }

  function renderHistory(disabled) {
    const history=ready&&Array.isArray(status?.history)?status.history.slice(0,50):[];
    el.clearHistory.disabled=disabled||!history.length;
    el.historyEmpty.hidden=history.length>0;el.historyList.hidden=!history.length;
    const signature=JSON.stringify(history);if(signature===historySignature)return;historySignature=signature;
    el.historyList.replaceChildren();
    const kinds={diagnostic:t("Диагностика"),speed:t("Скорость"),geo:t("Внешний IP"),compare:t("Сравнение"),protection:t("Защита")};
    for(const entry of history){
      const li=document.createElement("li");li.className="history-item";
      const top=document.createElement("div");top.className="history-top";
      const title=document.createElement("strong");title.textContent=kinds[entry.kind]||t("Проверка");
      const badge=document.createElement("span");badge.className="comparison-state";badge.textContent=entry.ok?t("Успешно"):t("Не подтверждено");badge.classList.toggle("error",!entry.ok);top.append(title,badge);
      if(!entry.ok){const help=document.createElement("button");help.type="button";help.className="help-button";help.dataset.help="history-error";help.dataset.code=typeof entry.code==="string"?entry.code:"";help.dataset.kind=entry.kind;help.textContent="?";help.setAttribute("aria-label",t("Помощь при ошибке проверки"));help.title=t("Причина и решение");top.append(help);}
      li.append(top);const meta=document.createElement("div");meta.className="history-meta";const values=[];const date=new Date(Number(entry.checkedAt)*1000);
      if(!Number.isNaN(date.getTime())&&Number(entry.checkedAt)>0)values.push(date.toLocaleString(uiLocale()));
      if(typeof entry.latencyMs==="number"&&Number.isFinite(entry.latencyMs)){
        const duration=entry.latencyMs<1000?Math.round(entry.latencyMs)+t(" мс"):(entry.latencyMs/1000).toLocaleString(uiLocale(),{maximumFractionDigits:2})+t(" с");
        values.push(entry.kind==="protection"?t("Сверка: ")+duration:Math.round(entry.latencyMs)+t(" мс"));
      }
      if(typeof entry.speedMbps==="number"&&Number.isFinite(entry.speedMbps))values.push(entry.speedMbps.toLocaleString(uiLocale(),{maximumFractionDigits:2})+t(" Мбит/с"));
      meta.textContent=values.join(" · ");li.append(meta);el.historyList.append(li);
    }
  }

  // Backend IDs are opaque and canonical. Never render paths, markup or remote icon URLs
  // into the menu. Missing catalog fields are tolerated for older synthetic snapshots.
  function catalogText(value, fallback="",limit=96) {
    return typeof value==="string" ? value.replace(/[\x00-\x1f\x7f]/g," ").trim().slice(0,limit)||fallback : fallback;
  }
  function safeAppIcon(value) {
    return typeof value==="string" && value.length<=131072 && /^data:image\/(?:png|x-icon);base64,[A-Za-z0-9+/]+={0,2}$/.test(value) ? value : null;
  }
  function acceptAppCatalog(snapshot) {
    const incoming=new Map();
    const states=new Set(["unprotected","not_configured","verified","unknown","stale","unsupported"]);
    const rows=Array.isArray(snapshot.customApps)?snapshot.customApps:null;
    const entries=Array.isArray(snapshot.appMenu)?snapshot.appMenu:null;
    let valid=!!rows&&!!entries&&rows.length<=50;
    if(valid) for(const raw of rows){
      if(!raw||typeof raw.id!=="string"||!/^custom-[a-f0-9]{32}$/.test(raw.id)||incoming.has(raw.id)||!["proxy","protected"].includes(raw.mode)){valid=false;break;}
      const name=catalogText(raw.name,t("Приложение"));
      const exeName=catalogText(raw.exeName,"",160);
      incoming.set(raw.id,{id:raw.id,name,exeName:/[\\/:]/.test(exeName)?"":exeName,mode:raw.mode,
        strategy:raw.strategy==="chromium"?"chromium":"environment",visible:raw.visible===true,
        installed:raw.installed===true,protectionState:states.has(raw.protectionState)?raw.protectionState:"unknown",
        canLaunch:raw.canLaunch===true,iconData:safeAppIcon(raw.iconData)});
    }
    const ids=new Set([...builtinIds,...incoming.keys()]);
    const ordered=[],running=new Map();
    if(valid&&entries.length===ids.size){
      for(const row of entries){
        if(!row||typeof row.id!=="string"||!ids.delete(row.id)||typeof row.visible!=="boolean"){valid=false;break;}
        ordered.push({id:row.id,visible:row.visible});
        if(row.runningState==="running"||row.runningState==="stopped")running.set(row.id,row.runningState);
      }
    }else valid=false;
    catalogAvailable=valid&&ids.size===0&&snapshot.appRegistryValid!==false;
    catalogWarning=(!catalogAvailable&&(snapshot.appRegistryValid===false||rows!==null||entries!==null))?
      t("Список приложений недоступен. Изменения отключены."):"";
    runningByApp=catalogAvailable?running:new Map();
    customApps=catalogAvailable?incoming:new Map();
    appMenu=catalogAvailable?ordered:builtinIds.map(id=>({id,visible:true}));
  }
  function appName(id) { return customApps.get(id)?.name||targets[id]||t("Приложение"); }
  function appInstalled(id) {
    const custom=customApps.get(id);
    return custom?custom.installed:(status?.appAvailability?.[id]??status?.appProtection?.[id]?.installed)===true;
  }
  function processState(id) {
    return ready&&!exited?(runningByApp.get(id)||"unknown"):"unknown";
  }
  function renderLaunchControl(button,id,allowLaunch) {
    const state=processState(id),running=state==="running",name=appName(id);
    setText(button,running?t("Запущено"):t("Запустить"));
    button.disabled=running||!allowLaunch;
    button.classList.toggle("app-is-running",running);
    const label=running?name+t(": уже запущено"):t("Запустить ")+name;
    if(button.getAttribute("aria-label")!==label)button.setAttribute("aria-label",label);
    const title=running?t("Приложение уже запущено. Это не подтверждает использование прокси."):
      state==="unknown"&&ready?t("Не удалось подтвердить, запущено ли приложение."):"";
    if(button.title!==title)button.title=title;
  }
  function menuCanLaunch(id,connected,recovering) {
    if(!ready||!connected||recovering||status?.connected!==true||!appInstalled(id))return false;
    const custom=customApps.get(id);
    if(custom)return custom.canLaunch&&(custom.mode==="proxy"||(status?.protectionSessionReady===true&&custom.protectionState==="verified"));
    if(status?.protectionSessionReady!==true)return false;
    return id==="chrome"?status?.canLaunchChrome===true:status?.canLaunch===true&&(id==="chatgpt"?status?.chatReady===true:status?.antiReady===true);
  }
  function customModeLabel(app) {
    return app.mode==="proxy"?t("Прокси без блокировки"):t("Блокировка EXE");
  }
  function customProtectionLabel(app) {
    if(!app.installed)return t("Файл недоступен или изменён");
    if(app.mode==="proxy")return t("Менеджер не блокирует прямой выход");
    return {unprotected:t("Блокировка не подтверждена"),not_configured:t("Требуется настройка или проверка"),verified:t("Блокировка EXE сверена"),
      unknown:t("Блокировка не подтверждена"),stale:t("Требуется проверка"),unsupported:t("Блокировка недоступна")}[app.protectionState]||t("Блокировка не подтверждена");
  }
  function customModeHint(app) {
    if(app.mode==="proxy")return app.strategy==="chromium"?t("Параметры Chromium; приложение может игнорировать прокси."):t("Приложение может игнорировать переданный прокси.");
    return t("Проверка относится к выбранному EXE, не ко всем вспомогательным процессам.");
  }
  function setAppIcon(img,id,custom) {
    const source=custom?(custom.installed&&custom.protectionState!=="stale"&&custom.iconData||genericAppIcon):(builtinIcons[id]||genericAppIcon);
    if(img.dataset.requestedIcon!==source){
      img.dataset.requestedIcon=source;
      img.src=source;
    }
  }
  function makeAppIcon(className) {
    const img=document.createElement("img");img.className=className;img.alt="";img.width=32;img.height=32;
    img.addEventListener("error",()=>{if(img.getAttribute("src")!==genericAppIcon)img.src=genericAppIcon;});
    return img;
  }
  function appMenuButton(text,className="button secondary") {
    const button=document.createElement("button");button.type="button";button.className=className;button.textContent=text;button.disabled=true;return button;
  }
  function orderedChildren(parent,nodes) {
    const previous=document.activeElement;
    for(let i=0;i<nodes.length;i++){
      const expected=nodes[i],current=parent.children[i]||null;
      if(expected!==current)parent.insertBefore(expected,current);
    }
    if(previous instanceof HTMLElement&&parent.contains(previous)&&document.activeElement!==previous&&!previous.matches(":disabled")){
      previous.focus({preventScroll:true});
    }
  }
  function createCustomMainRow(id) {
    const li=document.createElement("li");li.className="app-row";li.dataset.app=id;
    const identity=document.createElement("div");identity.className="app-identity";
    const icon=makeAppIcon("app-row-logo");
    const title=document.createElement("div");title.className="app-name";
    const name=document.createElement("strong");
    const mode=document.createElement("span");mode.className="custom-app-mode-note";
    const feedback=document.createElement("span");feedback.className="custom-app-feedback";feedback.id="app-"+id+"-status";
    title.append(name,mode,feedback);identity.append(icon,title);
    const launch=appMenuButton(t("Запустить"),"button secondary launch");launch.dataset.launch=id;launch.setAttribute("aria-describedby",feedback.id);
    const shortcut=appMenuButton("↗","button quiet shortcut");shortcut.dataset.shortcut=id;shortcut.title=t("Создать ярлык…");
    const glyph=builtinMainRows.get("chrome")?.querySelector("[data-shortcut] svg");if(glyph)shortcut.replaceChildren(glyph.cloneNode(true));
    launch.addEventListener("click",()=>{if(!launch.disabled)runAppAction("launch_custom_app",id);});
    shortcut.addEventListener("click",()=>{if(!shortcut.disabled)runAppAction("create_custom_app_shortcut",id);});
    li.append(identity,launch,shortcut);
    return {li,icon,name,mode,feedback,launch,shortcut};
  }
  function renderMainCatalog(disabled,connected,recovering) {
    for(const [id,row] of customMainRows)if(!customApps.has(id)){row.li.remove();customMainRows.delete(id);}
    for(const [id,app] of customApps){
      if(!customMainRows.has(id))customMainRows.set(id,createCustomMainRow(id));
      const row=customMainRows.get(id);
      setText(row.name,app.name);setAppIcon(row.icon,id,app);
      setText(row.mode,customModeLabel(app));
      let text=!app.installed?t("Файл недоступен или изменён"):recovering?t("Ждём связи с прокси"):appFeedback[id]?.text||
        (app.mode==="proxy"?t("Приложение может игнорировать прокси."):customProtectionLabel(app));
      setText(row.feedback,text);row.feedback.hidden=!text;row.feedback.dataset.error=String(!!appFeedback[id]?.error);
      row.shortcut.setAttribute("aria-label",t("Создать ярлык ")+app.name);row.shortcut.title=t("Создать ярлык…");
      renderLaunchControl(row.launch,id,!disabled&&menuCanLaunch(id,connected,recovering));
      row.shortcut.disabled=disabled||!app.installed;
    }
    const nodes=[];
    for(const item of appMenu){
      const li=customMainRows.get(item.id)?.li||builtinMainRows.get(item.id);
      if(!li)continue;li.hidden=!item.visible;nodes.push(li);
    }
    orderedChildren(el.mainAppList,nodes);
    el.appsEmpty.hidden=!ready||appMenu.some(item=>item.visible);
    el.mainAppList.hidden=ready&&!appMenu.some(item=>item.visible);
  }
  function createAppMenuRow(id) {
    const li=document.createElement("li");li.className="app-details-item";li.dataset.appMenuId=id;
    const top=document.createElement("div");top.className="app-menu-header";
    const identity=document.createElement("div");identity.className="app-menu-identity";
    const icon=makeAppIcon("app-menu-icon");
    const nameBox=document.createElement("div");nameBox.className="app-menu-name";
    const title=document.createElement("strong");
    const badge=document.createElement("span");badge.className="comparison-state";
    const help=document.createElement("button");help.type="button";help.className="help-button";help.textContent="?";help.hidden=true;
    const badgeLine=document.createElement("span");badgeLine.className="inline-message";badgeLine.append(badge,help);
    nameBox.append(title,badgeLine);identity.append(icon,nameBox);
    const order=document.createElement("div");order.className="app-menu-order";
    const up=appMenuButton("↑"),down=appMenuButton("↓");up.dataset.menuMove="up";down.dataset.menuMove="down";
    up.addEventListener("click",()=>{if(!up.disabled)runCatalogAction("move_app",{id,direction:"up"});});
    down.addEventListener("click",()=>{if(!down.disabled)runCatalogAction("move_app",{id,direction:"down"});});
    order.append(up,down);top.append(identity,order);
    const meta=document.createElement("div");meta.className="app-details-meta";
    const actions=document.createElement("div");actions.className="app-menu-actions";
    const toggleLabel=document.createElement("label");toggleLabel.className="app-menu-show";
    const toggle=document.createElement("input");toggle.type="checkbox";toggle.dataset.menuShow=id;
    const toggleText=document.createElement("span");toggleText.textContent=t("В основном списке");
    toggleLabel.append(toggle,toggleText);
    toggle.addEventListener("change",()=>{if(!toggle.disabled)runCatalogAction("set_app_visibility",{id,visible:toggle.checked});});
    const launch=appMenuButton(t("Запустить"));launch.dataset.menuLaunch=id;
    const shortcut=appMenuButton(t("Ярлык"));shortcut.dataset.menuShortcut=id;
    const isCustom=id.startsWith("custom-");
    launch.addEventListener("click",()=>{if(!launch.disabled)runAppAction(isCustom?"launch_custom_app":"launch_app",id);});
    shortcut.addEventListener("click",()=>{if(!shortcut.disabled)runAppAction(isCustom?"create_custom_app_shortcut":"create_shortcut",id);});
    actions.append(toggleLabel,launch,shortcut);
    const feedback=document.createElement("div");feedback.className="app-menu-feedback";feedback.setAttribute("role","status");feedback.hidden=true;
    li.append(top,meta,actions,feedback);
    const customActions=document.createElement("div");customActions.className="app-menu-custom-actions";customActions.hidden=!isCustom;
    const mode=appMenuButton(t("Сменить режим")),configure=appMenuButton(t("Настроить блокировку")),verify=appMenuButton(t("Проверить")),rebind=appMenuButton(t("Подтвердить обновлённый EXE")),remove=appMenuButton(t("Удалить из списка"),"button quiet danger");
    mode.dataset.menuMode=id;configure.dataset.menuConfigure=id;verify.dataset.menuVerify=id;rebind.dataset.menuRebind=id;remove.dataset.menuRemove=id;
    mode.addEventListener("click",()=>{if(!mode.disabled)void changeCustomMode(id);});
    configure.addEventListener("click",()=>{if(!configure.disabled)void configureCustomProtection(id);});
    verify.addEventListener("click",()=>{if(!verify.disabled)runCatalogAction("verify_custom_app",{id});});
    rebind.addEventListener("click",()=>{if(!rebind.disabled)void rebindCustomApp(id);});
    remove.addEventListener("click",()=>{if(!remove.disabled)void removeCustomApp(id);});
    customActions.append(mode,configure,verify,rebind,remove);li.append(customActions);
    return {li,title,icon,badge,help,meta,up,down,toggle,launch,shortcut,feedback,customActions,mode,configure,verify,rebind,remove};
  }
  function renderPicker(disabled,connected,recovering) {
    const mode=el.customMode.value==="protected"?"protected":"proxy";
    const allowed=!disabled&&catalogAvailable;
    el.customMode.disabled=!allowed;el.customVisible.disabled=!allowed;
    el.customAdd.disabled=!allowed;el.customShortcutHidden.disabled=!allowed;
    el.customLaunchHidden.disabled=!allowed||mode==="protected"||!connected||recovering||status?.connected!==true||status?.protectionSessionReady!==true;
    setText(el.customModeNote,mode==="protected"
      ?t("Настройка правил Windows для выбранного EXE выполняется отдельно. Она не охватывает все вспомогательные процессы.")
      :t("Менеджер передаёт прокси приложению, но оно может игнорировать настройки. Менеджер не блокирует прямой выход."));
    setText(el.customPickerNote,mode==="protected"
      ?t("Для запуска сначала добавьте приложение, настройте и сверьте блокировку. Ярлык можно создать без показа в списке.")
      :!connected||recovering?t("Для запуска подключите прокси. Скрытые приложения сохраняются в «Управлении».")
      :t("Приложение без показа сохранится только в «Управлении»."));
    setText(el.customPickerError,customPickerError);el.customPickerError.hidden=!customPickerError;
  }
  function renderAppsDetails(disabled,connected,recovering) {
    renderMainCatalog(disabled,connected,recovering);
    const present=new Set(appMenu.map(item=>item.id));
    for(const [id,row] of appMenuRows)if(!present.has(id)){row.li.remove();appMenuRows.delete(id);}
    const nodes=[];
    for(let index=0;index<appMenu.length;index++){
      const item=appMenu[index],id=item.id,name=appName(id),app=customApps.get(id),builtin=status?.appProtection?.[id];
      if(!appMenuRows.has(id))appMenuRows.set(id,createAppMenuRow(id));
      const row=appMenuRows.get(id);nodes.push(row.li);
      const installed=appInstalled(id);
      setText(row.title,name);setAppIcon(row.icon,id,app);
      const protectedApp=id!=="chrome"&&builtin?.protected===true;
      const badge=app?customProtectionLabel(app):!installed?t("Не найдено"):id==="chrome"?t("Отдельный профиль"):protectedApp?t("Правила ранее сверены"):t("Защита не подтверждена");
      setText(row.badge,badge);row.badge.classList.toggle("error",!installed||(app?app.mode==="protected"&&app.protectionState!=="verified":id!=="chrome"&&!protectedApp));
      row.help.hidden=!!app||(installed&&(id==="chrome"||protectedApp));
      row.help.dataset.help=installed?"protection":"app_missing";
      row.help.setAttribute("aria-label",t("Помощь для ")+name);row.help.title=t("Причина и решение");
      setText(row.meta,app?[app.exeName,customModeLabel(app),customModeHint(app)].filter(Boolean).join(" · "):
        installed?[builtin?.version?t("Версия ")+sanitize(builtin.version):t("Версия не определена"),builtin?.changed?t("Версия изменилась в этом сеансе"):"",id==="chrome"?t("Системная блокировка не применяется"):""].filter(Boolean).join(" · "):t("Доверенная установка не обнаружена"));
      row.toggle.checked=item.visible;
      row.toggle.setAttribute("aria-label",t("Показывать ")+name+t(" в основном списке"));
      row.toggle.disabled=disabled||!catalogAvailable;
      row.up.disabled=disabled||!catalogAvailable||index===0;row.down.disabled=disabled||!catalogAvailable||index===appMenu.length-1;
      row.up.setAttribute("aria-label",t("Переместить ")+name+t(" вверх"));row.down.setAttribute("aria-label",t("Переместить ")+name+t(" вниз"));
      renderLaunchControl(row.launch,id,!disabled&&menuCanLaunch(id,connected,recovering));
      row.shortcut.disabled=disabled||!installed;
      row.shortcut.setAttribute("aria-label",t("Создать ярлык ")+name);
      setText(row.shortcut,t("Ярлык"));setText(row.toggle.nextElementSibling,t("В основном списке"));
      setText(row.configure,t("Настроить блокировку"));setText(row.verify,t("Проверить"));
      setText(row.rebind,t("Подтвердить обновлённый EXE"));setText(row.remove,t("Удалить из списка"));
      const feedback=appFeedback[id];
      setText(row.feedback,feedback?.text||"");row.feedback.hidden=!feedback;row.feedback.dataset.error=String(!!feedback?.error);
      if(app){
        row.customActions.hidden=false;
        setText(row.mode,app.mode==="proxy"?t("С блокировкой EXE"):t("Без блокировки"));
        row.mode.setAttribute("aria-label",t("Сменить режим ")+name);
        row.mode.disabled=disabled||connected||!catalogAvailable;
        row.configure.hidden=row.verify.hidden=app.mode!=="protected";
        row.configure.disabled=disabled||connected||!installed||app.protectionState==="unsupported";
        row.verify.disabled=disabled||!installed||app.protectionState==="unsupported";
        row.configure.setAttribute("aria-label",t("Настроить блокировку ")+name);
        row.verify.setAttribute("aria-label",t("Проверить блокировку ")+name);
        row.rebind.hidden=app.installed&&app.protectionState!=="stale";
        row.rebind.disabled=disabled||connected||!catalogAvailable;
        row.rebind.setAttribute("aria-label",t("Подтвердить обновлённый EXE ")+name);
        row.remove.disabled=disabled||(connected&&app.mode==="protected");
        row.remove.setAttribute("aria-label",t("Удалить ")+name+t(" из списка"));
      }
    }
    orderedChildren(el.appsDetailsList,nodes);
    el.customAppOpen.disabled=disabled||!catalogAvailable;
    const catalogMessage=appsManageError||catalogWarning;
    setText(el.appsManageError,catalogMessage);el.appsManageError.hidden=!catalogMessage;
    renderPicker(disabled,connected,recovering);
  }
  function renderLegacy(disabled) {
    const data=status?.legacyMigration;
    const present=status?.protectionSessionReady!==true && Boolean(data?.present||status?.helpTopic==="legacy_proxygateway"||/ProxyGateway/i.test(status?.firewall||""));
    el.legacyPanel.hidden=!present;el.legacyCheck.disabled=disabled||!data?.present;
    setText(el.legacyCheck,operation==="check_legacy_migration"?t("Проверка…"):t("Проверить совместимость"));
    const checked=Boolean(data?.present && data.checked);
    const reason=checked?t("Прежние правила и шлюз сохранятся. Новые запуски будут использовать профиль менеджера."):"";
    const action=/** @type {HTMLButtonElement} */ (byId("adopt-protection"));
    const note=byId("adopt-note");
    const needsSave=isDirty() || !selectedProfileId || !savedProfile?.host;
    byId("legacy-explanation").hidden=checked;
    action.hidden=note.hidden=!checked;
    action.disabled=disabled || !checked || activeSession() || needsSave;
    setText(note,activeSession()?t("Сначала отключите прокси."):needsSave?t("Заполните и сохраните профиль для перехода."):
      status?.blocker?t("Не завершайте незнакомые процессы. После устранения причины повторите переход."):
      status?.errorCode==="app_running"?t("Выйдите из ChatGPT и Antigravity через меню, включая трей, и повторите."):
      status?.errorCode==="proxy_port"?t("Порт 18819 занят. Переход остановлен. Другие процессы не будут завершены."):
      status?.protectionIssue?t("Не отключайте прежнюю защиту. После устранения ошибки повторите переход."):
      t("Перед переходом сохраните работу в ChatGPT и Antigravity."));
    el.legacyReason.hidden=!reason;setText(el.legacyReason,reason);
    const blockers=checked?compatibleBlockers(data?.blockers):[];
    el.legacyDetails.hidden=!blockers.length;
    const signature=JSON.stringify(blockers);
    if(signature!==legacySignature){legacySignature=signature;el.legacyBlockers.replaceChildren();for(const reason of blockers){const li=document.createElement("li");li.textContent=reason;el.legacyBlockers.append(li);}}
  }
  // A polling interval is not a unit of work. Only the verifier can advance the count.
  // Never update a draft, close dialog, or move focus to report progress.
  function renderOperationProgress(busy) {
    const feedback = byId("operation-feedback");
    const label = byId("operation-status");
    const meter = /** @type {HTMLProgressElement} */ (byId("protection-progress"));
    const p = operation ? sampledFirewallProgress : status?.busy ? status.protectionProgress : null;
    const measured = !!(busy && p?.phase === "verify" && Number.isSafeInteger(p.total) &&
      Number.isSafeInteger(p.checked) && p.total > 0 && p.checked >= 0 && p.checked <= p.total);
    let text = busy ? t(labels[operation]) || t("Выполняется…") : "";
    if (busy && progressLinkLost) text = t("Нет связи с приложением. Проверка может продолжаться.");
    else if (busy && p?.phase === "setup") text = t("Ожидаем завершения настройки Windows…");
    else if (busy && p?.phase === "collect") text = t("Получаем правила брандмауэра…");
    else if (busy && p?.phase === "verify") text = measured
      ? t("Сверено правил: ")+p.checked+t(" из ")+p.total : t("Сверяем правила брандмауэра…");
    setText(label, text);
    const manageAction=busy&&["set_app_visibility","move_app","register_custom_app","launch_custom_app","create_custom_app_shortcut","set_custom_app_mode",
      "configure_custom_app","verify_custom_app","rebind_custom_app","remove_custom_app","launch_app","create_shortcut"].includes(operation);
    // A native picker or firewall provider may take time. Announce real progress
    // inside the visible dialog as well as the ordinary status strip.
    const pickerAction=manageAction&&operation==="register_custom_app"&&el.customPicker.open;
    setText(el.appsManageProgress,manageAction&&!pickerAction?text:"");el.appsManageProgress.hidden=!manageAction||pickerAction;
    setText(el.customPickerProgress,pickerAction?text:"");el.customPickerProgress.hidden=!pickerAction;
    el.appsDetailsList.setAttribute("aria-busy",String(manageAction&&!pickerAction));
    // Do not present the previous verdict as the result of a running verification.
    const checking = p?.phase === "collect" || p?.phase === "verify" || operation === "verify_protection";
    const configuring = p?.phase === "setup" || operation === "setup_protection" || operation === "adopt_protection";
    setText(el.firewall, busy && progressLinkLost ? t("Нет данных") : busy && checking ? t("Проверяется…") :
      busy && configuring ? t("Настраивается…") : lastProtectionVerdict);
    feedback.hidden = label.hidden = !busy;
    meter.hidden = !measured || progressLinkLost;
    if (!meter.hidden) {
      meter.max = p.total; meter.value = p.checked;
      meter.setAttribute("aria-valuetext", String(p.checked)+t(" из ")+p.total);
    } else {
      meter.removeAttribute("value"); meter.removeAttribute("aria-valuetext");
    }
  }
  function activeSession() { return Boolean(status?.connected || status?.recovering); }
  function render() {
    const connected = activeSession();
    const recovering = Boolean(status?.recovering);
    const busy = Boolean(operation || status?.busy || polling && !ready);
    const hasError = Boolean(status?.hasError || notice?.kind === "error");
    const disabled = !ready || busy || exited;

    const mode = !ready ? "loading" : recovering ? "recovering" : connected ? "on" : "off";
    el.indicator.dataset.state = mode;
    if(el.connection.dataset.mode!==mode)el.connection.dataset.mode=mode;
    setText(el.code, recovering ? "…" : connected ? "ON" : ready ? "OFF" : "—");
    setText(el.text, exited ? t("Завершение работы…") : !ready ? (notice?.kind === "error" ? t("Нет связи с приложением") : t("Получаем состояние…")) :
      recovering ? t("Восстановление связи") : connected ? t("Подключено") : t("Отключено"));
    // Keep the live progress announcement outside the busy subtree.
    el.connection?.querySelector(".connection-details")?.setAttribute("aria-busy", String(busy));
    const sessionReady = status?.protectionSessionReady === true;
    el.connect.disabled = disabled || (!connected && !sessionReady);
    if (!connected && !sessionReady) {
      el.connect.setAttribute("aria-describedby",status?.legacyMigration?.present?"legacy-panel":"protection-policy-note");
      el.connect.title=status?.legacyMigration?.present?t("Сначала решите вопрос прежней защиты"):t("Нужна проверка защиты в этом сеансе");
    } else { el.connect.removeAttribute("aria-describedby");el.connect.removeAttribute("title"); }
    setText(el.connect, connected ? t("Отключить") : isDirty() ? t("Сохранить и подключить") : t("Подключить"));
    el.connect.classList.toggle("secondary", connected);
    el.connect.classList.toggle("primary", !connected);
    const gatewayIssue = status?.hasError && ["network","proxy_port","engine_missing","engine_integrity","gateway_process","gateway_failed","proxy_unreachable","proxy_retry_exhausted"].includes(status?.errorCode);
    setText(el.gateway,recovering?t("Ожидает прокси"):connected?t("Работает"):!ready?"—":gatewayIssue?t("Не подтверждён"):t("Выключен"));
    const legacy=!sessionReady && Boolean(status?.legacyMigration?.present||status?.helpTopic==="legacy_proxygateway"||/ProxyGateway/i.test(status?.firewall||""));
    const missingRules = (status?.appAvailability?.chatgpt && status.chatReady===false) ||
      (status?.appAvailability?.antigravity && status.antiReady===false);
    const protectionUnverified=Boolean(status?.protectionVerdictStale || status?.hasError && (status?.protectionIssue || ["firewall_unverified","firewall_changed"].includes(status?.errorCode)));
    const checkedAt = Number.isSafeInteger(status?.protectionCheckedAt) && status.protectionCheckedAt > 0
      ? new Date(status.protectionCheckedAt * 1000) : null;
    const validDate = checkedAt && !Number.isNaN(checkedAt.getTime());
    const protection=legacy?(protectionUnverified?t("Прежняя; новая не подтверждена"):t("Прежняя конфигурация")):!ready?"—":
      !validDate?t("Не проверена в этом сеансе"):sessionReady&&status?.protectionConfigured&&missingRules?t("Сверена частично"):(!sessionReady||protectionUnverified)?t("Не подтверждена"):
      status?.protectionConfigured?t("Сверена"):t("Не настроена");
    const policyNote = byId("protection-policy-note");
    policyNote.hidden = !ready;
    const dateFormat={day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"};
    const asDate=(n)=>Number.isSafeInteger(n)&&n>0&&!Number.isNaN(new Date(n*1000).getTime())?new Date(n*1000).toLocaleString(uiLocale(),dateFormat):"";
    const next=asDate(status?.protectionNextCheckAt);
    const checkedText=validDate?t("Полная сверка: ")+checkedAt.toLocaleString(uiLocale(),dateFormat)+". ":"";
    // The receipt deadline is only a criterion for the next startup, never a
    // reason to dim the current session or imply an automatic running check.
    const dueAtStartup=Number.isSafeInteger(status?.protectionNextCheckAt)&&status.protectionNextCheckAt<=Date.now()/1000;
    const nextText=!busy&&!sessionReady&&!legacy?t("Нужна ручная проверка. "):
      status?.protectionCheckInterval==="startup"?t("При каждом запуске — полная сверка. "):
      sessionReady&&status?.protectionCacheSaved===false?t("При следующем запуске потребуется полная сверка. "):
      next?(dueAtStartup?t("При следующем запуске потребуется полная сверка. "):t("Полная сверка при следующем запуске после ")+next+". "):"";
    const cacheText=status?.protectionCheckInterval!=="startup"&&sessionReady&&status?.protectionCacheSaved===false?t(" Результат только для этого сеанса."):"";
    setText(policyNote,checkedText+nextText+t("Во время работы правила не проверяются автоматически.")+cacheText);
    lastProtectionVerdict=protection;
    renderOperationProgress(busy);
    el.protection.title = connected ? t("Для настройки отключите прокси") : t("Настроить защиту");
    el.protection.disabled = disabled || connected || legacy;
    if(legacy)el.protection.title=t("Сначала проверьте совместимость с ProxyGateway");
    el.verifyProtection.disabled = disabled;
    renderLegacy(disabled);
    renderHistory(disabled);renderAppsDetails(disabled,connected,recovering);
    renderComparison(connected,disabled);
    renderConnectionInfo(connected && !recovering, disabled || recovering);
    renderProfiles(disabled, connected);
    renderDiagnostics(connected && !recovering, disabled || recovering);
    el.fields.disabled = disabled || connected;
    const dirty = isDirty();
    el.unsaved.hidden = !dirty;
    el.save.disabled = disabled || connected || !dirty;
    el.test.disabled = recovering || disabled && operation !== "speed_test";
    setText(byId("test-caption"), dirty && !connected ? t("Сохранить и проверить") : t("Диагностика"));
    el.password.placeholder = preservePassword ? t("Пароль сохранён") : "";
    const passwordStatus = byId("password-status");
    if (passwordStatus) passwordStatus.hidden = !preservePassword;
    el.clearPassword.hidden = !preservePassword || el.fields.disabled;
    el.togglePassword.hidden = !el.password.value;
    el.password.closest(".password-control")?.classList.toggle("has-value",Boolean(el.password.value));
    el.togglePassword.disabled = el.fields.disabled || !el.password.value;
    if (el.fields.disabled || !el.password.value) hidePassword();

    for (const node of el.launches) {
      const button = /** @type {HTMLButtonElement} */ (node);
      const target = button.dataset.launch;
      const available = !target || (status?.appAvailability?.[target] ?? status?.appProtection?.[target]?.installed) !== false;
      const protectedReady = target === "chatgpt" ? status?.chatReady : target === "antigravity" ? status?.antiReady : true;
      const allowed = sessionReady && (target === "chrome" ? status?.canLaunchChrome : status?.canLaunch && protectedReady === true);
      renderLaunchControl(button,target,!disabled&&!recovering&&connected&&allowed&&available);
      const note = target ? document.querySelector('[data-app-note="' + target + '"]') : null;
      if (note) {
        const reason = !ready ? "" : !available ? t("Не найдено") : recovering ? t("Ждём связи с прокси") : connected && target !== "chrome" && protectedReady !== true ? t("Нужна защита") :
          connected && !allowed ? t("Запуск недоступен") : appFeedback[target]?.text || (target!=="chrome" && protectedReady === true && sessionReady ? t("Защита ранее сверена") : "");
        if (!note.id) note.id = "app-" + target + "-status";
        setText(note,reason); note.hidden = !reason;
        const help=document.querySelector('[data-app-help="'+target+'"]');if(help){help.hidden=!reason || reason===t("Защита ранее сверена");help.dataset.reason=!available?"missing":reason===t("Нужна защита")?"protection":"unavailable";}
        if (help && appFeedback[target] && reason === appFeedback[target].text) {
          help.hidden = !appFeedback[target].error;
          help.dataset.reason = "action";
        }
        if (appFeedback[target] && reason === appFeedback[target].text) note.setAttribute("role","status");
        else note.removeAttribute("role");
        const description = [reason ? note.id : "", target === "chrome" && ready ? "chrome-note" : ""].filter(Boolean).join(" ");
        if (description) button.setAttribute("aria-describedby", description);
        else button.removeAttribute("aria-describedby");
      }
    }
    for (const node of el.shortcuts) {
      const button = /** @type {HTMLButtonElement} */ (node);
      button.disabled = disabled || status?.appAvailability?.[button.dataset.shortcut || ""] === false;
    }
    const appsMessage = !appMenu.some(item=>item.visible) ? "" : ready && recovering ? t("Запуск приостановлен") : ready && !connected ? t("Для запуска подключите прокси") : "";
    setText(el.appsNote, appsMessage);
    el.appsNote.hidden = !appsMessage;
    showErrorHelp("apps-help",Boolean(appsMessage && ready && connected));
    const chromeMessage = ready ? t("Отдельный профиль, без системной блокировки") : "";
    setText(el.chromeNote, chromeMessage);
    el.chromeNote.hidden = !chromeMessage;


    // During a fresh verification, the previous diagnosis is not a verdict on this attempt.
    const hideOldProtection=busy && (["verify_protection","setup_protection","adopt_protection"].includes(operation) || !!status?.protectionProgress);
    const showStatusError=Boolean(!hideOldProtection && status?.hasError && statusErrorKey(status)!==suppressedStatusError);
    const rawText=notice?.text||(showStatusError ? status.message : "")||"";
    const isProblem=Boolean(notice?.kind==="error"||showStatusError||(!hideOldProtection&&status?.protectionIssue));
    const primaryText=isProblem?publicProblem(rawText,ready?"general":"bridge",status?.helpTopic||status?.errorCode):sanitize(t(rawText));
    const structured=hideOldProtection?[]:structuredDiagnostic(status);
    const text=structured.length?structured.join(" "):primaryText;
    const redundant=(!ready&&text===t(publicProblems.bridge))||(!notice&&legacy&&status?.helpTopic==="legacy_proxygateway"&&!structured.length)||["Отключено","Подключено","OFF","ON","Соединение отключено","Тестовое подключение","Disconnected","Connected","Connection disconnected","Test connection"].includes(text||"")||
      !isProblem&&/тестовый режим: никаких реальных|прокси доступен через TLS|прокси выключен\.|test mode:|proxy.*available.*TLS|proxy.*off\./i.test(text||"")||
      (connected&&Boolean(infoLocalError||status?.connectionInfoError)&&(text===t(publicProblems.egress)||text===infoLocalError));
    el.notice.hidden = !text || redundant;
    el.noticeRow.hidden=el.notice.hidden;
    setText(el.notice, text || "");
    const noticeError=Boolean(notice?.kind === "error" || showStatusError || (!hideOldProtection&&status?.protectionIssue));
    el.notice.classList.toggle("error", noticeError);
    el.noticeHelp.hidden=el.notice.hidden||!noticeError;
    el.notice.classList.toggle("success", notice?.kind === "success");
    el.retry.hidden = !measurementBridgeLost && (ready || busy || exited);
    el.settingsButton.disabled = !ready||exited;
    el.appsDetailsButton.disabled=!ready||exited;
    el.historyButton.disabled=!ready||exited;
    const languageSelect=byId("language-select");
    if(languageSelect){languageSelect.value=uiLanguage();languageSelect.disabled=disabled||!ready;}
    const autoConnect=byId("autoconnect-toggle");
    if(autoConnect){autoConnect.checked=Boolean(status?.autoConnect);autoConnect.disabled=disabled||!ready||typeof status?.autoConnect!=="boolean";}
    el.theme.value=["system","light","dark"].includes(document.documentElement.dataset.theme)?document.documentElement.dataset.theme:"system";
    const closeKnown=["unset","tray","exit"].includes(status?.closeBehavior);
    el.closeBehavior.disabled=disabled||!closeKnown;
    el.closeBehavior.value=operation==="set_close_behavior"?pendingCloseBehavior:closeKnown?status.closeBehavior:"";
    el.closeBehavior.setAttribute("aria-busy",String(operation==="set_close_behavior"));
    el.autostartToggle.checked = operation === "set_autostart" && pendingAutostart !== null ? pendingAutostart : Boolean(status?.autostart);
    el.autostartToggle.disabled = disabled || typeof status?.autostart !== "boolean";
    el.autostartModeRow.hidden=!el.autostartToggle.checked;
    el.autostartMode.disabled=disabled||!["tray","window"].includes(status?.autostartMode);
    el.autostartMode.value=operation==="set_autostart_mode"?pendingAutostartMode:(["tray","window"].includes(status?.autostartMode)?status.autostartMode:"");
    el.autostartMode.setAttribute("aria-busy",String(operation==="set_autostart_mode"));
    const intervalKnown=["startup","daily","weekly"].includes(status?.protectionCheckInterval);
    el.protectionInterval.disabled=disabled||!intervalKnown;
    el.protectionInterval.value=operation==="set_protection_check_interval"?pendingProtectionInterval:intervalKnown?status.protectionCheckInterval:"";
    el.protectionInterval.setAttribute("aria-busy",String(operation==="set_protection_check_interval"));
    for (const [id,known] of [
      ["autostart-feedback",typeof status?.autostart==="boolean"],
      ["autostart-mode-feedback",["tray","window"].includes(status?.autostartMode)],
      ["close-behavior-feedback",closeKnown]
    ]) {
      const row=byId(id+"-row");
      if (!known && ready && row.dataset.kind!=="error") settingsFeedback(id,t("Не удалось прочитать настройку."),"unknown");
      else if (known && row.dataset.kind==="unknown") settingsFeedback(id,"");
    }
    el.fixture.hidden = !status?.fixture;
    renderCloseChoice(busy);
    window.updateSessionView?.({
      connected, ready, dirty, busy, operation,
      profile: savedProfile ? {scheme:savedProfile.scheme, host:savedProfile.host, port:savedProfile.port} : null,
      selectedProfileId, profiles
    });
  }

  /** @param {boolean} [first] */
  async function refresh(first = false) {
    if (polling || operation || exited) return;
    polling = true;
    const token = generation;
    const closeToken = closeRevision;
    if (first) render();
    try {
      const snapshot = await invoke("get_state");
      if (token !== generation || operation || exited) return;
      if (!ready) notice = null;
      applySnapshot(snapshot, !profileLoaded, closeToken);
    } catch (error) {
      if (token !== generation || operation || exited) return;
      notice = { text: publicProblems.bridge, kind: "error" };
      // Fail closed on loss of bridge; launch buttons must not retain old ON state.
      ready = false;
      status = null;
    } finally {
      polling = false;
      render();
    }
  }

  /** @param {string} name @param {()=>Promise<void>} fn */
  async function operate(name, fn) {
    if (!ready || operation || status?.busy || exited) return;
    generation++;
    operationCloseRevision = closeRevision;
    operationFocus = {element:document.activeElement, dialog:topDialog()};
    cancelFocus = null;
    operation = name;
    sampledFirewallProgress = null; progressLinkLost = false;
    notice = null;
    if (name === "test_proxy" || name === "speed_test") diagnosticFailure = "";
    if (["compare_profiles","speed_test"].includes(name)) {
      cancellationFailure = "";
      measurementEscapeAllowed = false;
      measurementBridgeLost = false;
      cancelRequested = false;
    }
    if (name === "compare_profiles") { comparisonFresh = false; comparisonLocalError = ""; }
    const settingsRow = ({set_language:"language-feedback",set_auto_connect:"autoconnect-feedback",set_autostart:"autostart-feedback",set_autostart_mode:"autostart-mode-feedback",set_protection_check_interval:"protection-interval-feedback",set_close_behavior:"close-behavior-feedback"})[name];
    if (settingsRow) settingsFeedback(settingsRow, "");
    hidePassword();
    render();
    if (name === "speed_test" || name === "compare_profiles") {
      cancelFocus = name === "speed_test" ? el.cancelSpeed : el.cancelComparison;
      cancelFocus.focus({preventScroll:true});
    }
    try {
      await fn();
      if (settingsRow) settingsFeedback(settingsRow, "");
    } catch (error) {
      const message=publicProblem(error,operationHelp[name]||"general");
      if (error instanceof ProfileSaveFailure || error instanceof AppActionFailure) { /* The initiating control owns this error. */ }
      else if (name === "check_connection_info") infoLocalError = message;
      else if (name === "compare_profiles") { comparisonLocalError = message; comparisonFresh = false; }
      else if (name === "test_proxy" || name === "speed_test") diagnosticFailure = message;
      else if (name==="clear_history") {setText(byId("history-error"),message);errorRow("history-error",true);}
      else if (settingsRow) {
        settingsHelp=name==="set_close_behavior"?"close":"settings";
        settingsFeedback(settingsRow,message,"error");
      }
      else notice = { text: message, kind: "error" };
      // Backend operations can fail after partially changing state; immediately re-read
      // authoritative status before re-enabling launch controls.
      try { applySnapshot(await invoke("get_state"), false); }
      catch (_) { ready = false; status = null; notice = {text:publicProblems.bridge,kind:"error"}; }
      if (error instanceof ProfileSaveFailure || error instanceof AppActionFailure ||
          ["check_connection_info","compare_profiles","test_proxy","speed_test","clear_history","set_language","set_auto_connect","set_autostart","set_autostart_mode","set_protection_check_interval","set_close_behavior"].includes(name)) {
        suppressedStatusError = statusErrorKey(status);
      }
    } finally {
      operation = "";
      sampledFirewallProgress = null; progressLinkLost = false;
      if (["compare_profiles","speed_test"].includes(name)) {
        cancelRequested = false;
        window.clearTimeout(cancelTimer);
        measurementEscapeAllowed = false;
        measurementBridgeLost = false;
        cancellationFailure = "";
      }
      if (name === "set_autostart") pendingAutostart = null;
      if (name === "set_close_behavior") pendingCloseBehavior = "";
      if (name === "set_autostart_mode") pendingAutostartMode = "";
      if (name === "set_protection_check_interval") pendingProtectionInterval = "";
      render();
      restoreOperationFocus();
      operationFocus = null;
      cancelFocus = null;
    }
  }

  /** @param {ProxyProfile} profile */
  async function save(profile) {
    try {
      const snapshot = await invoke("save_profile", { profile });
      if (snapshot?.status?.hasError) {
        applySnapshot(snapshot, false);
        throw new Error(t("Проверьте параметры прокси и данные авторизации."));
      }
      applySnapshot(snapshot, true);
      profileFeedback(t("Профиль сохранён"));
    } catch (error) {
      const raw = typeof error === "string" ? error : error instanceof Error ? error.message : "";
      const input = ["Проверьте параметры прокси и данные авторизации.",t("Проверьте параметры прокси и данные авторизации.")].includes(raw);
      const password = ["Параметры профиля изменились. Введите пароль заново.",t("Параметры профиля изменились. Введите пароль заново.")].includes(raw);
      const storage = ["Не удалось прочитать или сохранить локальные настройки.",t("Не удалось прочитать или сохранить локальные настройки.")].includes(raw);
      const bridge = raw.startsWith("Нет связи с приложением")||raw.startsWith(t("Нет связи с приложением"));
      const code = input ? "profile_input" : password ? "profile_password" : storage ? "profile_storage" : bridge ? "bridge" : "general";
      formError(input ? t("Проверьте сервер, порт и данные входа.") :
        password ? t("Для изменённого прокси введите пароль заново или нажмите «Очистить».") :
        t(publicProblems[code]), code);
      throw new ProfileSaveFailure();
    }
  }
  class ProfileSaveFailure extends Error {}
  class AppActionFailure extends Error {}

  /** @param {string} title @param {string} message @param {string} label */
  function confirmAction(title, message, label, warning = "") {
    if (el.dialog.open || confirmationPending) return Promise.resolve(false);
    confirmationPending = true;
    const previouslyFocused = /** @type {HTMLElement|null} */ (document.activeElement);
    setText(el.dialogTitle, title);
    setText(el.dialogText, message);
    if (warning) {
      const detail = document.createElement("span");
      detail.className = "confirmation-warning";
      detail.textContent = " " + warning;
      el.dialogText.append(detail);
    }
    setText(el.dialogConfirm, label);
    el.dialog.returnValue = "";
    return new Promise(resolve => {
      el.dialog.addEventListener("close", () => {
        const approved = el.dialog.returnValue === "confirm";
        confirmationPending = false;
        if (previouslyFocused && document.contains(previouslyFocused)) previouslyFocused.focus();
        resolve(approved);
      }, { once: true });
      openModal(el.dialog);
    });
  }

  /** @param {"create"|"rename"} mode @param {string} [initial] */
  function askProfileName(mode, initial = "") {
    if (el.profileNameDialog.open || profileNamePending) return Promise.resolve(null);
    profileNamePending = true;
    setText(el.profileNameTitle, mode === "create" ? t("Новый профиль") : t("Переименовать профиль"));
    setText(el.profileNameConfirm, mode === "create" ? t("Создать") : t("Сохранить"));
    el.profileNameInput.value = initial;
    errorRow("profile-name-error",false);
    el.profileNameDialog.returnValue = "";
    const previousFocus = /** @type {HTMLElement|null} */ (document.activeElement);
    return new Promise(resolve => {
      el.profileNameDialog.addEventListener("close", () => {
        const result = el.profileNameDialog.returnValue === "confirm" ? el.profileNameInput.value.trim() : null;
        profileNamePending = false;
        if (previousFocus && document.contains(previousFocus)) previousFocus.focus();
        resolve(result);
      }, {once:true});
      openModal(el.profileNameDialog);
      el.profileNameInput.focus();
      if (initial) el.profileNameInput.select();
    });
  }
  el.profileNameForm.addEventListener("submit", event => {
    const submitter = /** @type {HTMLButtonElement|null} */ (event.submitter);
    if (submitter?.value !== "confirm") return;
    const name = el.profileNameInput.value.trim();
    if (!name || Array.from(name).length > 48 || /[\u0000-\u001f\u007f-\u009f]/.test(name)) {
      event.preventDefault(); setText(el.profileNameError, t("Введите название до 48 символов."));
      errorRow("profile-name-error",true); el.profileNameInput.focus();
    }
  });
  el.profileNameInput.addEventListener("input", () => { errorRow("profile-name-error",false); });
  el.profileNameForm.noValidate=true;
  el.profileNameInput.addEventListener("keydown", event => {
    if (event.key === "Enter") { event.preventDefault(); el.profileNameForm.requestSubmit(/** @type {HTMLButtonElement} */ (el.profileNameConfirm)); }
  });
  async function allowDiscardDraft() {
    return !isDirty() || await confirmAction(t("Переключить профиль?"), t("Несохранённые изменения текущего профиля будут потеряны."), t("Продолжить"));
  }
  async function createProfile() {
    if (!ready || operation || activeSession() || status?.busy || profiles.length >= 40) return;
    if (!await allowDiscardDraft()) return;
    const name = await askProfileName("create");
    if (name === null) return;
    void operate("create_profile", async () => { applySnapshot(await invoke("create_profile", {name}), true); });
  }
  el.profileSelector.addEventListener("change", async () => {
    if (el.profileSelector.disabled) return;
    const id = el.profileSelector.value;
    el.profileSelector.value = selectedProfileId;
    if (id === selectedProfileId) return;
    if (id === NEW_PROFILE) { await createProfile(); return; }
    if (!profiles.some(p=>p.id===id) || !await allowDiscardDraft()) return;
    void operate("select_profile", async () => { applySnapshot(await invoke("select_profile", {id}), true); });
  });
  async function allowSavedProfilesAction() {
    if (!isDirty()) return true;
    if (!await confirmAction(t("Использовать сохранённые профили?"), t("Несохранённые изменения будут сброшены. Чтобы сохранить их, нажмите «Отмена», а затем «Сохранить»."), t("Сбросить и продолжить"))) return false;
    if (savedProfile) setProfile(savedProfile);
    render();
    return true;
  }
  function openComparison() {
    const resuming = operation === "compare_profiles";
    if (el.comparison.open || (!resuming && (!ready || activeSession() || status?.busy || operation))) return;
    if (!resuming) {
      el.comparisonSpeed.checked = false;
      comparisonLocalError = "";
      cancellationFailure = "";
    }
    openModal(el.comparison); render();
    el.comparison.addEventListener("close", () => { if (!el.profileMenu.disabled) el.profileMenu.focus(); }, {once:true});
  }
  el.runComparison.addEventListener("click", async () => {
    if (el.runComparison.disabled || activeSession()) return;
    if (!await allowSavedProfilesAction()) return;
    comparisonLocalError = "";
    void operate("compare_profiles", async () => {
      const snapshot = await invoke("compare_profiles", {includeSpeed:el.comparisonSpeed.checked});
      comparisonFresh = true;
      applySnapshot(snapshot,false);
    });
  });
  el.cancelComparison.addEventListener("click", () => { void cancelMeasurement(); });
  el.comparisonSort.addEventListener("change",()=>render());
  el.legacyCheck.addEventListener("click",()=>{if(!el.legacyCheck.disabled)void operate("check_legacy_migration",async()=>{applySnapshot(await invoke("check_legacy_migration"),false);});});
  byId("adopt-protection").addEventListener("click", async () => {
    const action=/** @type {HTMLButtonElement} */ (byId("adopt-protection"));
    if(action.disabled || action.hidden || isDirty()) return;
    const profileId=selectedProfileId;
    const ok=await confirmAction(t("Перейти на новый менеджер?"),
      t("Сохраните работу. Проверим соединение с chatgpt.com через выбранный прокси и попросим ChatGPT и Antigravity закрыться. Если приложения не закроются, отдельно спросим, завершить ли их принудительно. Несохранённые данные могут быть потеряны."),
      t("Продолжить"),
      t("Прямой доступ этих приложений будет ограничен даже после выхода. Прежний шлюз и его правила сохранятся. При отмене запроса Windows закрытые окна не откроются сами."));
    if (!ok || action.disabled || action.hidden || isDirty() || profileId!==selectedProfileId) return;
    await operate("adopt_protection",async () => {
      applySnapshot(await invoke("adopt_protection",{profileId}),false);
      if (!status?.legacyMigration?.present && status?.protectionConfigured)
        notice={kind:"success",text:t("Защита проверена. Подключитесь и запускайте приложения из менеджера.")};
    });
  });
  el.comparison.addEventListener("cancel", event => {
    if (operation === "compare_profiles" && !measurementEscapeAllowed) {
      event.preventDefault();
      void cancelMeasurement();
    }
  });
  el.closeComparison.addEventListener("click", event => {
    if (operation === "compare_profiles" && !measurementEscapeAllowed) {
      event.preventDefault();
      void cancelMeasurement();
    }
  });
  el.profileMenu.addEventListener("click", () => {
    if (el.profileMenu.disabled || el.profileManagement.open || profileManagementPending) return;
    const current = profiles.find(p=>p.id===selectedProfileId);
    if (!current) return;
    profileManagementPending = true;
    if(el.settingsDialog.open)el.settingsDialog.close();
    const readOnly=activeSession();
    el.profileManagement.classList.toggle("read-only",readOnly);
    byId("connected-profiles").hidden=!readOnly;
    const list=byId("connected-profile-list");
    list.replaceChildren();
    if(readOnly) for(const entry of profiles){
      const row=document.createElement("li");
      row.textContent=entry.name;
      if(entry.id===selectedProfileId){row.setAttribute("aria-current","true");row.append(t(" · Подключено"));}
      list.append(row);
    }
    setText(el.profileCurrent,current.name);
    el.profileManagement.returnValue = "";
    el.profileManagement.addEventListener("close", async () => {
      const action = el.profileManagement.returnValue;
      profileManagementPending = false;
      if (readOnly || activeSession()) return;
      if (action === "create") await createProfile();
      else if (action === "rename") {
        const name = await askProfileName("rename", current.name);
        if (name !== null && name !== current.name) void operate("rename_profile", async () => { applySnapshot(await invoke("rename_profile", {id:current.id,name}), false); });
      } else if (action === "compare") {
        openComparison(); return;
      } else if (action === "export") {
        if (await allowSavedProfilesAction()) void operate("export_profiles", async () => {
          profileFeedback("");
          const snapshot = await invoke("export_profiles");
          applySnapshot(snapshot,false);
          if (/^(?:Экспорт: \d+ профил|Exported: \d+ profiles)/.test(snapshot?.status?.message || "")) profileFeedback(t("Экспорт выполнен"));
        });
      } else if (action === "import" && profiles.length < 40) {
        if (await confirmAction(t("Импортировать профили?"), t("Новые профили будут добавлены к существующим. Логины и пароли не импортируются; их нужно ввести отдельно. Подключение не включится."), t("Выбрать файл"))) {
          void operate("import_profiles", async () => {
            const count = profiles.length;
            applySnapshot(await invoke("import_profiles"),false);
            if (profiles.length > count) profileFeedback(t("Профили добавлены"));
          });
        }
      } else if (action === "delete" && profiles.length > 1) {
        if (await confirmAction(t("Удалить профиль?"), t("Параметры и сохранённый пароль профиля «")+current.name+t("» будут удалены."), t("Удалить"))) {
          void operate("delete_profile", async () => { applySnapshot(await invoke("delete_profile", {id:current.id}), true); });
        }
      }
      if (!el.profileMenu.disabled && !el.profileNameDialog.open && !el.dialog.open) el.profileMenu.focus();
    }, {once:true});
    openModal(el.profileManagement);
  });

  el.form.addEventListener("submit", event => {
    event.preventDefault();
    if (el.save.disabled) return;
    const p = validateProfile();
    if (!p) return;
    void operate("save_profile", async () => {
      await save(p);
    });
  });
  function startDiagnostic(open = false) {
    if (!ready || operation || status?.busy || status?.recovering) return;
    const connected = Boolean(status?.connected);
    const p = connected ? null : validateProfile();
    if (!connected && !p) return;
    const dirty = !connected && isDirty();
    function showDiagnostics() {
      if (!open || el.diagnostics.open) return;
      const previousFocus = /** @type {HTMLElement|null} */ (document.activeElement);
      el.diagnostics.addEventListener("close", () => { if(previousFocus?.isConnected && !previousFocus.matches(":disabled")) previousFocus.focus(); }, { once:true });
      openModal(el.diagnostics);
    }
    if (!dirty) showDiagnostics();
    void operate("test_proxy", async () => {
      if (dirty && p) await save(p);
      if (dirty) showDiagnostics();
      applySnapshot(await invoke("test_proxy"), false);
    });
  }
  el.test.addEventListener("click", () => {
    if (el.test.disabled) return;
    if (operation === "speed_test") {
      if (!el.diagnostics.open) openModal(el.diagnostics);
      render();
    } else startDiagnostic(true);
  });
  el.repeatDiagnostic.addEventListener("click", () => { if (!el.repeatDiagnostic.disabled) startDiagnostic(); });
  el.speedTest.addEventListener("click", () => {
    if (el.speedTest.disabled || !status?.connected) return;
    void operate("speed_test", async () => { applySnapshot(await invoke("speed_test"), false); });
  });
  el.cancelSpeed.addEventListener("click", () => { void cancelMeasurement(); });
  el.diagnostics.addEventListener("cancel", event => {
    if (operation === "speed_test" && !measurementEscapeAllowed) {
      event.preventDefault();
      void cancelMeasurement();
    }
  });
  el.diagnostics.addEventListener("submit", event => {
    if (operation === "speed_test" && !measurementEscapeAllowed) {
      event.preventDefault();
      void cancelMeasurement();
    }
  });
  el.verifyProtection.addEventListener("click", () => {
    if (el.verifyProtection.disabled) return;
    void operate("verify_protection", async () => {
      const snapshot = await invoke("verify_protection");
      applySnapshot(snapshot,false);
      if (snapshot?.status?.hasError) suppressedStatusError = statusErrorKey(status);
    });
  });
  el.connect.addEventListener("click", () => {
    if (el.connect.disabled) return;
    if (activeSession()) {
      void operate("disconnect", async () => { applySnapshot(await invoke("disconnect"), false); });
      return;
    }
    const p = validateProfile();
    if (!p) return;
    const dirty = isDirty();
    void operate("connect", async () => {
      if (dirty) await save(p);
      applySnapshot(await invoke("connect"), false);
    });
  });
  el.checkInfo.addEventListener("click", () => {
    if (el.checkInfo.disabled || !status?.connected) return;
    infoLocalError = "";
    void operate("check_connection_info", async () => {
      applySnapshot(await invoke("check_connection_info"), false);
      infoSessionValid = true;
    });
  });
  el.protection.addEventListener("click", async () => {
    if (el.protection.disabled) return;
    const ok = await confirmAction(t("Настроить защиту?"),
      t("Брандмауэр Windows ограничит прямой доступ ChatGPT и Antigravity. Обычный Chrome не затрагивается."),
      t("Настроить защиту"),
      t("Правила сохранятся после выхода. Без управляемого прокси эти приложения могут остаться без сети."));
    if (ok) void operate("setup_protection", async () => { applySnapshot(await invoke("setup_protection"), false); });
  });
  async function runCatalogAction(command,args) {
    if(!ready||operation||status?.busy||exited||!catalogAvailable)return;
    const fromPicker=command==="register_custom_app";
    if(fromPicker)customPickerError="";else appsManageError="";
    const before=new Set(customApps.keys());
    let pickerSuccess=false;
    await operate(command,async()=>{
      try{
        const snapshot=await invoke(command,args);
        applySnapshot(snapshot,false);
        // A catalog mutation can succeed while the unrelated firewall/session
        // verdict is still negative. Err belongs to this command; state.hasError
        // belongs to the underlying session and stays visible independently.
        if(fromPicker){
          const added=Array.from(customApps.keys()).find(id=>!before.has(id));
          pickerSuccess=!!added;
          if(added && args.action==="shortcut"&&!shortcutCanceled(snapshot))appFeedback[added]={text:shortcutFeedback(snapshot),error:false};
          else if(added && args.action==="launch")appFeedback[added]={text:status?.fixture?t("Тестовый запуск подтверждён"):t("Запуск отправлен"),error:false};
        }
      }catch(error){
        const fallback=["configure_custom_app","verify_custom_app","set_custom_app_mode"].includes(command)?"protection":"settings";
        const message=publicProblem(error,fallback);
        // Closing the native picker is not an operation error or a change to the catalog.
        if(fromPicker&&message===t(publicProblems.cancelled))return;
        if(fromPicker)customPickerError=message;else appsManageError=message;
        throw new AppActionFailure();
      }
    });
    if(pickerSuccess&&el.customPicker.open){
      el.customPicker.close();
      if(!el.customAppOpen.disabled)el.customAppOpen.focus();
    }
  }
  async function configureCustomProtection(id) {
    const app=customApps.get(id);
    if(!app||app.mode!=="protected"||!app.installed||activeSession()||operation||status?.busy)return;
    const approved=await confirmAction(t("Настроить блокировку ")+app.name+"?",
      t("Windows ограничит прямой сетевой доступ к выбранному EXE. Локальный прокси останется доступен."),
      t("Настроить"),t("Может потребоваться подтверждение Windows. Вспомогательные процессы не обязательно покрываются этими правилами."));
    const current=customApps.get(id);
    if(approved&&current?.mode==="protected"&&current.installed&&!activeSession())void runCatalogAction("configure_custom_app",{id});
  }
  async function changeCustomMode(id) {
    const app=customApps.get(id);
    if(!app||activeSession()||operation||status?.busy)return;
    const mode=app.mode==="proxy"?"protected":"proxy";
    const approved=mode==="protected"?await confirmAction(t("Выбрать блокировку EXE для ")+app.name+"?",
      t("После смены режима настройте и проверьте правила Windows отдельно. Новые правила не создаются автоматически."),t("Выбрать режим"),
      t("Правила относятся к выбранному EXE, не ко всем вспомогательным процессам."))
      :await confirmAction(t("Отключить блокировку для ")+app.name+"?",
        t("Менеджер удалит только собственные правила для выбранного приложения. Может потребоваться подтверждение Windows."),t("Без блокировки"),
        t("Приложение может игнорировать параметры прокси и выходить в сеть напрямую."));
    if(approved&&!activeSession()&&customApps.get(id)?.mode===app.mode)void runCatalogAction("set_custom_app_mode",{id,mode});
  }
  async function rebindCustomApp(id) {
    const app=customApps.get(id);
    if(!app||activeSession()||operation||status?.busy||(app.installed&&app.protectionState!=="stale"))return;
    const approved=await confirmAction(t("Подтвердить обновлённый EXE ")+app.name+"?",
      t("Менеджер проверит тот же сохранённый путь и обновит сведения о файле и значке. Если файл недоступен, изменение отменится."),t("Подтвердить"),
      app.mode==="protected"?t("После подтверждения снова проверьте блокировку выбранного EXE перед запуском."):"");
    if(approved&&!activeSession()&&customApps.has(id))void runCatalogAction("rebind_custom_app",{id,confirmed:true});
  }
  async function removeCustomApp(id) {
    const app=customApps.get(id);
    if(!app||operation||status?.busy||(app.mode==="protected"&&activeSession()))return;
    const approved=await confirmAction(t("Удалить ")+app.name+t(" из управления?"),
      t("Само приложение и его EXE-файл не удаляются. Созданный ярлык может перестать работать."),t("Удалить"),
      app.mode==="protected"?t("Если есть собственные правила блокировки этого приложения, они будут удалены после подтверждения Windows."):"");
    if(approved&&customApps.has(id)&&!(customApps.get(id).mode==="protected"&&activeSession()))void runCatalogAction("remove_custom_app",{id});
  }
  async function registerCustomApp(action) {
    const button=action==="launch"?el.customLaunchHidden:action==="shortcut"?el.customShortcutHidden:el.customAdd;
    if(button.disabled||operation||status?.busy)return;
    const mode=el.customMode.value==="protected"?"protected":"proxy";
    const visible=action==="add"&&el.customVisible.checked;
    if(mode==="protected"){
      const approved=await confirmAction(t("Выбрать режим с блокировкой EXE?"),
        t("После выбора файла настройте и проверьте правила Windows отдельной командой. Этот выбор сам по себе не изменяет правила."),t("Выбрать EXE"),
        t("Блокировка относится к выбранному EXE, а не ко всем связанным процессам приложения."));
      if(!approved||button.disabled||el.customMode.value!==mode)return;
    }
    void runCatalogAction("register_custom_app",{mode,visible,action});
  }
  function shortcutCanceled(snapshot){return ["Создание ярлыка отменено.","Shortcut creation canceled."].includes(snapshot?.status?.message);}
  function shortcutFeedback(snapshot) {
    if(shortcutCanceled(snapshot))return "";
    return /(?:иконк[аи]|значок).{0,30}(?:менеджер|по умолчанию|недоступ)|manager icon|original icon is unavailable/i.test(String(snapshot?.status?.message||""))?
      t("Ярлык с иконкой по умолчанию"):status?.fixture?t("Тестовая проверка ярлыка завершена"):t("Ярлык создан или обновлён");
  }
  function runAppAction(command, target) {
    if((command==="launch_app"||command==="launch_custom_app")&&processState(target)==="running")return;
    for (const key of Object.keys(appFeedback)) if (!appFeedback[key].error) delete appFeedback[key];
    delete appFeedback[target];
    void operate(command, async () => {
      try {
        const custom=command==="launch_custom_app"||command==="create_custom_app_shortcut";
        const launching=command==="launch_app"||command==="launch_custom_app";
        const snapshot = await invoke(command, custom?{id:target}:{target});
        applySnapshot(snapshot, false);
        if (!custom && snapshot?.status?.hasError) throw new Error(t("Не удалось выполнить действие."));
        if(!launching&&shortcutCanceled(snapshot))return;
        const text = launching?(processState(target)==="running"&&["Приложение уже запущено.","The app is already running."].includes(status?.message)?t("Повторный запуск не потребовался"):status?.fixture?t("Тестовый запуск подтверждён"):t("Запуск отправлен")):shortcutFeedback(snapshot);
        const success = {text, error:false};
        appFeedback[target] = success;
        window.setTimeout(() => {
          if (appFeedback[target] === success) { delete appFeedback[target]; render(); }
        }, 3300);
      } catch (error) {
        const base=publicProblem(error,operationHelp[command]||"apps");
        appFeedback[target] = {text:base,error:true};
        throw new AppActionFailure();
      }
    });
  }
  for (const node of el.launches) {
    const button = /** @type {HTMLButtonElement} */ (node);
    button.addEventListener("click", () => {
      if (button.disabled) return;
      const target = button.dataset.launch;
      if (!target || !(target in targets)) return;
      runAppAction("launch_app", target);
    });
  }
  for (const node of el.shortcuts) {
    const button = /** @type {HTMLButtonElement} */ (node);
    button.addEventListener("click", () => {
      if (button.disabled) return;
      const target = button.dataset.shortcut;
      if (!target || !(target in targets)) return;
      runAppAction("create_shortcut", target);
    });
  }
  el.clearPassword.addEventListener("click", () => {
    if (el.fields.disabled) return;
    preservePassword = false;
    el.password.value = "";
    passwordIdentity = null;
    hidePassword();
    clearFieldError();
    profileFeedback("");
    render();
    el.password.focus();
  });
  el.togglePassword.addEventListener("click", () => {
    if (el.togglePassword.disabled || !el.password.value) return;
    if (el.password.type === "password") {
      el.password.type = "text";
      el.togglePassword.setAttribute("aria-pressed", "true");
      el.togglePassword.setAttribute("aria-label", t("Скрыть пароль"));
      el.togglePassword.title = t("Скрыть пароль");
    } else hidePassword();
  });
  for (const control of [el.scheme, el.host, el.port, el.username, el.password]) {
    const changed = () => {
      if (control === el.password) passwordIdentity = el.password.value ? credentialIdentity() : null;
      if (profileFailure) clearFieldError();
      else clearChangedFieldError(control);
      profileFeedback("");
      render();
    };
    control.addEventListener("input", changed);
    control.addEventListener("change", changed);
  }
  el.password.closest(".password-control")?.addEventListener("focusout", event => {
    const next = /** @type {FocusEvent} */ (event).relatedTarget;
    if (!(next instanceof Node) || !el.password.closest(".password-control")?.contains(next)) hidePassword();
  });
  window.addEventListener("blur", hidePassword);
  document.addEventListener("visibilitychange", () => { if (document.hidden) hidePassword(); });
  el.settingsButton.addEventListener("click", () => {
    if (el.settingsButton.disabled || el.settingsDialog.open) return;
    errorRow("settings-error",false);
    for(const row of el.settingsDialog.querySelectorAll(".settings-feedback.success")) row.hidden=true;
    byId("settings-scroll").scrollTop=0;
    el.settingsDialog.addEventListener("close", () => { if (!el.settingsButton.disabled && !el.profileManagement.open && !el.diagnostics.open && !el.help.open && !el.closeChoice.open) el.settingsButton.focus(); }, {once:true});
    openModal(el.settingsDialog);
    const scroll=byId("settings-scroll");
    if(scroll) scroll.scrollTop=0;
    el.settingsDialog.scrollTop=0;
    const single=updateSettingsScroll();
    (single?byId("settings-title"):el.theme)?.focus({preventScroll:true});
  });
  function updateSettingsScroll() {
    const title=byId("settings-title"), actions=el.settingsDialog.querySelector(".dialog-actions");
    const form=el.settingsDialog.querySelector(".dialog-body");
    const style=form?getComputedStyle(form):null;
    const occupied=(title?.getBoundingClientRect().height||0)+(actions?.getBoundingClientRect().height||0)+
      (parseFloat(style?.paddingTop||"0")||0)+(parseFloat(style?.paddingBottom||"0")||0)+24;
    const single=window.innerHeight-24-occupied<96;
    el.settingsDialog.classList.toggle("settings-single-scroll",single);
    return single;
  }
  window.addEventListener("resize",()=>{if(el.settingsDialog.open)updateSettingsScroll();});
  el.autostartToggle.addEventListener("change", () => {
    if (el.autostartToggle.disabled || typeof status?.autostart !== "boolean") return;
    const enabled = el.autostartToggle.checked;
    settingsFeedback("autostart-feedback","");
    if (enabled === status.autostart) return;
    pendingAutostart = enabled;
    void operate("set_autostart", async () => { applySnapshot(await invoke("set_autostart", {enabled}), false); });
  });
    el.retry.addEventListener("click", () => { if(operation)void pollCloseDuringOperation();else void refresh(true); });
  function openLocalDetail(dialog,trigger){
    if(dialog.open||trigger.disabled)return;
    dialog.addEventListener("close",()=>{if(!trigger.disabled)trigger.focus();},{once:true});
    openModal(dialog);
  }
  el.appsDetailsButton.addEventListener("click",()=>openLocalDetail(el.appsDetails,el.appsDetailsButton));
  el.customAppOpen.addEventListener("click",()=>{
    if(el.customAppOpen.disabled)return;
    el.customMode.value="proxy";el.customVisible.checked=true;customPickerError="";
    render();openLocalDetail(el.customPicker,el.customAppOpen);
  });
  el.customMode.addEventListener("change",()=>{if(!el.customMode.disabled)render();});
  el.customAdd.addEventListener("click",()=>void registerCustomApp("add"));
  el.customLaunchHidden.addEventListener("click",()=>void registerCustomApp("launch"));
  el.customShortcutHidden.addEventListener("click",()=>void registerCustomApp("shortcut"));
  el.historyButton.addEventListener("click",()=>{errorRow("history-error",false);openLocalDetail(el.historyDialog,el.historyButton);});
  el.clearHistory.addEventListener("click",async()=>{
    if(el.clearHistory.disabled)return;
    if(await confirmAction(t("Очистить историю?"),t("Будут удалены только сохранённые результаты проверок. Профили и настройки не изменятся."),t("Очистить"))){errorRow("history-error",false);void operate("clear_history",async()=>{applySnapshot(await invoke("clear_history"),false);});}
  });
  el.protectionInterval.addEventListener("change",()=>{
    const interval=el.protectionInterval.value;
    if(el.protectionInterval.disabled||!["startup","daily","weekly"].includes(interval)||interval===status?.protectionCheckInterval)return;
    pendingProtectionInterval=interval;settingsFeedback("protection-interval-feedback","");
    void operate("set_protection_check_interval",async()=>{applySnapshot(await invoke("set_protection_check_interval",{interval}),false);});
  });
  el.autostartMode.addEventListener("change",()=>{
    const mode=el.autostartMode.value;if(el.autostartMode.disabled||!["tray","window"].includes(mode)||mode===status?.autostartMode)return;
    pendingAutostartMode=mode;settingsFeedback("autostart-mode-feedback","");void operate("set_autostart_mode",async()=>{applySnapshot(await invoke("set_autostart_mode",{mode}),false);});
  });
  byId("language-select")?.addEventListener("change",event=>{
    const select=event.currentTarget,language=select.value;
    if(select.disabled||!["ru","en"].includes(language)||language===uiLanguage())return;
    void operate("set_language",async()=>{
      const snapshot=await invoke("set_language",{language});applySnapshot(snapshot,false);
      if(snapshot?.status?.language!==language)throw new Error(t("Не удалось сохранить настройку"));
    });
  });
  byId("autoconnect-toggle")?.addEventListener("change",event=>{
    const toggle=event.currentTarget,enabled=toggle.checked;
    if(toggle.disabled||enabled===Boolean(status?.autoConnect))return;
    void operate("set_auto_connect",async()=>{
      const snapshot=await invoke("set_auto_connect",{enabled});applySnapshot(snapshot,false);
      if(snapshot?.status?.autoConnect!==enabled)throw new Error(t("Не удалось сохранить настройку"));
    });
  });
  el.theme.addEventListener("change",()=>{
    const theme=el.theme.value;if(!["system","light","dark"].includes(theme))return;
    errorRow("settings-error",false);
    // Avoid interpolating foreground/background through a low-contrast intermediate theme.
    document.documentElement.classList.add("theme-changing");document.documentElement.dataset.theme=theme;
    void getComputedStyle(document.documentElement).colorScheme;
    requestAnimationFrame(()=>requestAnimationFrame(()=>document.documentElement.classList.remove("theme-changing")));
    try{localStorage.setItem("no-proxy-no-party.theme",theme);}
    catch(_){settingsHelp="settings";setText(el.settingsError,t("Тема изменена, но не удалось сохранить её для следующего запуска."));errorRow("settings-error",true);}
  });
  el.closeBehavior.addEventListener("change",()=>{
    const behavior=el.closeBehavior.value;
    if(el.closeBehavior.disabled||!["unset","tray","exit"].includes(behavior)||behavior===status?.closeBehavior)return;
    pendingCloseBehavior=behavior;settingsFeedback("close-behavior-feedback","");
    void operate("set_close_behavior",async()=>{applySnapshot(await invoke("set_close_behavior",{behavior}),false);});
  });
  let savedSize="normal";
  async function updateWindowSize(read){
    const error=byId("window-size-error");
    el.windowSize.disabled=true;
    error.hidden=true;
    try{
      const value=await (read?invoke("get_window_size"):invoke("set_window_size",{size:el.windowSize.value}));
      if(!["compact","normal","wide"].includes(value))throw new Error();
      savedSize=value;
    }catch{
      error.textContent=read?t("Не удалось прочитать размер окна."):t("Не удалось применить и сохранить размер окна.");
      error.hidden=false;
    }finally{
      el.windowSize.value=savedSize;
      el.windowSize.disabled=false;
    }
  }
  el.windowSize.addEventListener("change",()=>void updateWindowSize(false));
  void updateWindowSize(true);
  async function acknowledgeClosePrompt(){
    if(closeAckInFlight||!el.closeChoice.open||!closePending)return;
    closeAckInFlight=true;
    const token=closeRevision;
    try{
      const snapshot=await invoke("ack_close_prompt");
      if(token===closeRevision&&!closeResolving&&el.closeChoice.open&&typeof snapshot?.status?.closePromptPending==="boolean"){
        closePending=snapshot.status.closePromptPending;renderCloseChoice(Boolean(operation||status?.busy));
      }
    }catch(_){/* Native owner-safe fallback handles an unavailable renderer/bridge. */}
    finally{closeAckInFlight=false;if(token!==closeRevision&&closePending&&el.closeChoice.open)void acknowledgeClosePrompt();}
  }
  function renderCloseChoice(busy) {
    if(closePending&&!el.closeChoice.open&&!exited&&!closeResolving){errorRow("close-choice-error",false);el.closeRemember.checked=false;openModal(el.closeChoice);void acknowledgeClosePrompt();}
    if(!closePending&&el.closeChoice.open&&!closeResolving)el.closeChoice.close();
    const tray=byId("close-tray-description"),exit=byId("close-exit-description");
    if(tray)setText(tray,ready&&status?.recovering?t("Восстановление продолжится"):ready&&status?.connected?t("Прокси продолжит работать"):t("Окно будет скрыто"));
    if(exit)setText(exit,ready&&activeSession()?t("Прокси отключится, приложение завершится"):t("Приложение завершится"));
    el.closeRemember.disabled=closeResolving;
    for(const button of el.closeActions){button.disabled=closeResolving||(busy&&button.dataset.closeAction!=="cancel");}
  }
  async function resolveClose(action) {
    if(!closePending||closeResolving||!["tray","exit","cancel"].includes(action))return;
    if((operation||status?.busy)&&action!=="cancel")return;
    closeResolving=true;closeRevision++;errorRow("close-choice-error",false);render();
    try {
      const snapshot=await invoke("resolve_close",{action,remember:action!=="cancel"&&el.closeRemember.checked});
      if(snapshot&&typeof snapshot==="object"&&"status" in snapshot){if(operation){closePending=Boolean(snapshot.status?.closePromptPending);}else applySnapshot(snapshot,false,closeRevision);}
      else closePending=false;
      if(action==="exit")exited=true;
    } catch(error) {
      setText(el.closeChoiceError,t(publicProblems.close));errorRow("close-choice-error",true);
    } finally {closeResolving=false;render();}
  }
  for(const button of el.closeActions)button.addEventListener("click",()=>{if(!button.disabled)void resolveClose(button.dataset.closeAction);});
  el.closeChoice.addEventListener("cancel",event=>{event.preventDefault();void resolveClose("cancel");});
  async function pollCloseDuringOperation(){
    if(!operation||closePoll||closeResolving||exited)return;
    closePoll=true;
    const token=closeRevision,op=generation;
    try{
      const snapshot=await invoke("get_state");
      if(operation&&op===generation&&token===closeRevision&&!closeResolving){
        sampledFirewallProgress=snapshot?.status?.busy ? snapshot.status.protectionProgress ?? null : null;
        progressLinkLost=false;
        renderOperationProgress(true);
        if(measurementBridgeLost){
          measurementBridgeLost=false;notice=null;cancellationFailure="";
          measurementEscapeAllowed=false;applySnapshot(snapshot,false,token);
        }
        if(typeof snapshot?.status?.closePromptPending==="boolean"){closePending=snapshot.status.closePromptPending;renderCloseChoice(true);}
      }
    } catch(_){
      if(operation&&op===generation&&(sampledFirewallProgress || ["verify_protection","setup_protection","adopt_protection"].includes(operation))){
        sampledFirewallProgress=null; progressLinkLost=true; renderOperationProgress(true);
      }
      if(operation&&op===generation&&["speed_test","compare_profiles"].includes(operation)){
        measurementBridgeLost=true;measurementEscapeAllowed=true;ready=false;status=null;
        cancellationFailure=t("Нет связи с приложением. Операция может продолжаться. Можно закрыть окно и повторить связь.");
        notice={text:publicProblems.bridge,kind:"error"};render();
      }
    }finally{closePoll=false;}
  }

  // Poll authoritative local state; never reload the form during an edit.
  // There is deliberately no browser/mock implementation in production.
  void refresh(true);
  window.setInterval(() => { if(operation)void pollCloseDuringOperation();else if(!closeResolving)void refresh(); }, 750);
})();
