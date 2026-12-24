// Translate only the initial template, never a user's app name, profile name,
// address or input value. Defer-load before app.js, while the template is pristine.
(() => {
  "use strict";
  const en = Object.freeze(Object.assign(Object.create(null), {
  "Тестовый режим": "Test mode",
  "Получаем состояние…": "Loading status…",
  "Подключить": "Connect",
  "Соединение": "Connection",
  "Шлюз": "Gateway",
  "Защита": "Protection",
  "Проверить": "Check",
  "Настроить…": "Set up…",
  "Внешний IP": "External IP",
  "Не проверен": "Not checked",
  "Сведения об IP": "IP details",
  "Проверить IP": "Check IP",
  "Повторить": "Retry",
  "Прежняя защита": "Previous protection",
  "Проверить совместимость": "Check compatibility",
  "Обнаружен ProxyGateway. Проверка не меняет правила.": "ProxyGateway detected. This check does not change any rules.",
  "Перейти на новый менеджер…": "Switch to the new manager…",
  "Что обнаружено": "What was found",
  "Профиль": "Profile",
  "Профиль прокси": "Proxy profile",
  "Профили": "Profiles",
  "Для изменения параметров и настройки защиты отключите прокси.": "Disconnect the proxy to change settings or set up protection.",
  "Параметры прокси": "Proxy settings",
  "Тип": "Type",
  "Сервер": "Server",
  "Порт": "Port",
  "Логин": "Username",
  "Пароль": "Password",
  "Очистить": "Clear",
  "Пароль сохранён": "Password saved",
  "Не сохранено": "Unsaved",
  "История": "History",
  "Диагностика": "Diagnostics",
  "Сохранить": "Save",
  "Приложения": "Applications",
  "Управление": "Manage",
  "Все приложения скрыты. Откройте «Управление».": "All applications are hidden. Open Manage to see them.",
  "Запустить": "Launch",
  "Отмена": "Cancel",
  "Подтвердить": "Confirm",
  "Чтобы сменить профиль или изменить его параметры, отключите прокси.": "Disconnect the proxy to switch profiles or change profile settings.",
  "Новый профиль": "New profile",
  "Доступно не более 40 профилей.": "You can save up to 40 profiles.",
  "Переименовать": "Rename",
  "Удалить профиль": "Delete profile",
  "Нельзя удалить единственный профиль.": "You cannot delete the only profile.",
  "Сравнить прокси": "Compare proxies",
  "Импорт профилей": "Import profiles",
  "Экспорт без логинов и паролей": "Export without usernames or passwords",
  "Сравнение и экспорт используют сохранённые профили.": "Comparison and export use saved profiles.",
  "Готово": "Done",
  "Сравнение прокси": "Proxy comparison",
  "До 8 профилей": "Up to 8 profiles",
  "Измерить скорость · 1 МБ на профиль": "Measure speed · 1 MB per profile",
  "Сортировка": "Sort",
  "По задержке": "By latency",
  "По скорости": "By speed",
  "По названию": "By name",
  "Отменить тест": "Cancel test",
  "Название профиля": "Profile name",
  "Название": "Name",
  "Задержка": "Latency",
  "Авторизация": "Authentication",
  "Не проверено": "Not checked",
  "Скорость": "Speed",
  "Не измерена": "Not measured",
  "Загрузка 1 МБ через прокси": "Downloads 1 MB through the proxy",
  "Задержка — приблизительное время HTTPS-ответа. Скорость измеряется загрузкой 1 МБ через активный прокси.": "Latency is the approximate HTTPS response time. Speed is measured by downloading 1 MB through the active proxy.",
  "Проверить снова": "Check again",
  "Проверить скорость": "Test speed",
  "Настройки": "Settings",
  "Тема": "Theme",
  "Системная": "System",
  "Светлая": "Light",
  "Тёмная": "Dark",
  "Размер окна": "Window size",
  "Компактный · 440×600": "Compact · 440×600",
  "Обычный · 560×720": "Standard · 560×720",
  "Широкий · 900×540": "Wide · 900×540",
  "Полная сверка при запуске": "Full check at startup",
  "При каждом запуске": "Every startup",
  "После 24 часов": "After 24 hours",
  "После 7 дней": "After 7 days",
  "Срок относится только к запуску менеджера. При запуске после истечения срока или при изменении признаков потребуется полная сверка. Во время работы — только ручная проверка.": "This interval applies only at startup. A full check is required if the interval has elapsed or signs of a change are detected. While the manager is running, checks are manual.",
  "Запускать с Windows": "Start with Windows",
  "При запуске": "At startup",
  "В трее": "Start in tray",
  "Открывать окно": "Open window",
  "Прокси не подключается автоматически": "The proxy does not connect automatically",
  "При закрытии окна": "When closing the window",
  "Спрашивать": "Ask every time",
  "Свернуть в трей": "Minimize to tray",
  "Закрыть полностью": "Exit",
  "В трее соединение сохраняется. При выходе прокси отключается": "The connection stays active in the tray. Exiting disconnects the proxy.",
  "История проверок": "Check history",
  "Последние 50 проверок. Адреса, логины и пароли не сохраняются.": "Last 50 checks. Addresses, usernames and passwords are not stored.",
  "Проверок пока нет.": "No checks yet.",
  "Очистить историю": "Clear history",
  "Управление приложениями": "Manage applications",
  "Выберите порядок и видимость. Скрытые приложения можно запускать и создавать для них ярлыки здесь.": "Choose the order and which apps to show. You can launch hidden apps and create shortcuts for them here.",
  "Добавить приложение…": "Add application…",
  "Выберите приложение": "Choose an application",
  "Выберите способ запуска, затем укажите EXE-файл в окне Windows.": "Choose a launch mode, then select an EXE in the Windows file picker.",
  "Режим": "Mode",
  "Прокси без блокировки": "Proxy only",
  "Прокси с блокировкой EXE": "Proxy + block direct connections",
  "Менеджер передаёт прокси приложению, но оно может игнорировать настройки. Менеджер не блокирует прямой выход.": "The manager provides proxy settings, but the app may ignore them. Direct connections are not blocked.",
  "Показывать в основном списке": "Show in main list",
  "Выбрать EXE и добавить": "Choose EXE and add",
  "Запустить без показа в списке": "Launch without showing in main list",
  "Создать ярлык без показа": "Create shortcut without showing in main list",
  "Приложение без показа сохранится только в «Управлении».": "The hidden app will still be available in Manage.",
  "Назад": "Back",
  "Закрыть окно?": "Close window?",
  "Окно будет скрыто": "The window will be hidden",
  "Приложение завершится": "The manager will exit",
  "Запомнить выбор": "Remember my choice",
  "Справка": "Help",
  "Для работы No Proxy, No Party необходим JavaScript.": "No Proxy, No Party requires JavaScript.",
  "Справочник ошибок": "Error reference",
  "Состояние соединения": "Connection status",
  "Сверено правил брандмауэра": "Firewall rules checked",
  "Проверить защиту без изменения правил": "Check protection without changing rules",
  "Помощь при ошибке проверки IP": "Help with IP check errors",
  "Причина и решение": "Cause and solution",
  "Проверить IP через активный прокси с помощью IP.SB": "Check your IP through the active proxy using IP.SB",
  "Запросить сведения через активный прокси (IP.SB)": "Look up IP details through the active proxy (IP.SB)",
  "Помощь при ошибке": "Help with this error",
  "Совместимость прежней защиты": "Previous protection compatibility",
  "Проверить совместимость защиты без изменения правил": "Check protection compatibility without changing rules",
  "Помощь по переносу защиты": "Help with migrating protection",
  "Управление, сравнение и перенос профилей": "Manage, compare and transfer profiles",
  "Параметры профиля": "Profile settings",
  "Тип прокси": "Proxy type",
  "Данные входа, если нужны": "Sign-in details, if required",
  "Если требуется": "If required",
  "Очистить пароль при сохранении": "Clear password when saving",
  "Пароль будет удалён при сохранении": "The password will be deleted when you save",
  "Показать пароль": "Show password",
  "Помощь по параметрам прокси": "Help with proxy settings",
  "Почему запуск недоступен": "Why launch is unavailable",
  "Порядок, видимость и запуск приложений": "Application order, visibility and launch",
  "Помощь для Chrome Proxy": "Help for Chrome Proxy",
  "Запустить Chrome Proxy": "Launch Chrome Proxy",
  "Создать ярлык Chrome Proxy": "Create Chrome Proxy shortcut",
  "Создать ярлык на рабочем столе": "Create desktop shortcut",
  "Помощь для ChatGPT": "Help for ChatGPT",
  "Запустить ChatGPT": "Launch ChatGPT",
  "Создать ярлык ChatGPT": "Create ChatGPT shortcut",
  "Помощь для Antigravity": "Help for Antigravity",
  "Запустить Antigravity": "Launch Antigravity",
  "Создать ярлык Antigravity": "Create Antigravity shortcut",
  "Измерить скорость, 1 МБ на прокси": "Measure speed, 1 MB per proxy",
  "Загрузка 1 МБ на каждый прокси": "Downloads 1 MB per proxy",
  "Помощь при сравнении прокси": "Help with comparing proxies",
  "Результаты сравнения": "Comparison results",
  "Помощь с названием профиля": "Help with profile names",
  "Что измеряет диагностика": "What diagnostics measure",
  "Приблизительное время HTTPS-ответа, не ICMP ping": "Approximate HTTPS response time, not ICMP ping",
  "Задержка HTTPS-ответа": "HTTPS response latency",
  "Помощь при ошибке диагностики": "Help with a diagnostic error",
  "Помощь при проверке скорости": "Help with the speed test",
  "Проверить скорость, загрузка 1 МБ через прокси": "Test speed by downloading 1 MB through the proxy",
  "Проверка скорости: загрузка 1 МБ через прокси": "Speed test: downloads 1 MB through the proxy",
  "Помощь с темой": "Help with the theme",
  "Помощь с периодом проверки": "Help with the check interval",
  "Помощь с автозапуском": "Help with starting with Windows",
  "Помощь с режимом запуска": "Help with startup mode",
  "Помощь с закрытием окна": "Help with window close behavior",
  "Последние проверки": "Recent checks",
  "Помощь при очистке истории": "Help with clearing history",
  "Список приложений": "Application list",
  "Помощь при закрытии окна": "Help with closing the window",
  "Помощь при смене языка": "Help with changing the language",
  "Запускать вместе с Windows": "Start with Windows",
  "Режим запуска определяет, будет ли открыто окно менеджера.": "Startup mode determines whether the manager opens a window.",
  "Автоматически подключать прокси при запуске": "Automatically connect the proxy at startup",
  "При запуске менеджер попробует подключить сохранённый профиль после подтверждения защиты.": "At startup, the manager will try to connect using the saved profile after verifying protection.",
  "Помощь с автоматическим подключением": "Help with automatic connection",
  "Создать ярлык…": "Create shortcut…",
  "Язык": "Language",
  "Русский": "Русский"
}));
  window.PM_STATIC_EN = en;
  const records = [];
  const attrs = ["aria-label", "title", "placeholder", "alt"];
  const own = (s) => Object.prototype.hasOwnProperty.call(en, s);
  const make = (node, attr, src, english) => {
    const trimmed = src.trim();
    const prefix = src.slice(0, src.indexOf(trimmed));
    const suffix = src.slice(prefix.length + trimmed.length);
    records.push({ node, attr, ru: src, en: prefix + english + suffix, last: src });
  };
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let t;
  while ((t = walk.nextNode())) {
    const parent = t.parentElement, source = t.nodeValue.trim();
    if (!parent || !own(source) || parent.closest("script,style,textarea")) continue;
    // «Тема» means appearance in Settings, but topic in Help.
    const dest = source === "Тема" && parent.closest("#help-topic-field") ? "Topic" : en[source];
    make(t, null, t.nodeValue, dest);
  }
  for (const el of document.body.querySelectorAll("[aria-label],[title],[placeholder],[alt]")) {
    for (const attr of attrs) {
      const src = el.getAttribute(attr);
      if (src !== null && own(src.trim())) make(el, attr, src, en[src.trim()]);
    }
  }
  window.pmStaticI18n = Object.freeze({
    setLanguage(value) {
      const lang = value === "en" ? "en" : "ru";
      document.documentElement.lang = lang;
      for (const r of records) {
        if (!r.node.isConnected) continue;
        const present = r.attr ? r.node.getAttribute(r.attr) : r.node.nodeValue;
        // Dynamic content belongs to its renderer, even in an original template node.
        if (present !== r.last) continue;
        const next = r[lang];
        if (present !== next) {
          if (r.attr) r.node.setAttribute(r.attr, next);
          else r.node.nodeValue = next;
        }
        r.last = next;
      }
    },
  });
})();
