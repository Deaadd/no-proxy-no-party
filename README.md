# No Proxy, No Party

**Windows 10/11 x64 · Version 1.0.1 · MIT**

[English](#english) · [Русский](#русский)

## English

No Proxy, No Party is a local Windows proxy manager by Deaadd. It runs a managed Xray gateway for ChatGPT Desktop, Google Antigravity, a separate Chrome profile and other local applications you choose.

**AI disclosure.** All application code was written using AI under the author's direction. Review the code and assess the security limitations before using it, especially on a machine with sensitive data or network access.

![Main window](docs/screenshots/main.png)

### Getting started

1. Download the installer and its SHA-256 file from [Releases](https://github.com/Deaadd/no-proxy-no-party/releases). Compare the checksum with PowerShell `Get-FileHash` before running the unsigned installer. Keep `Proxy Manager.exe` and its `runtime` folder together. Windows WebView2 Runtime is required.
2. Open the manager, choose HTTP or SOCKS5, enter your proxy host and port, and optionally enter credentials. Save the profile.
3. For ChatGPT or Antigravity protected mode, close the apps and their background processes first. Select the protection setup action, review the warning and approve the Windows UAC prompt for the same user. Existing conflicting protection can block setup.
4. Connect, then launch the app from the manager or create a managed shortcut. Chrome Proxy uses its own profile. Your regular Chrome profile remains untouched.
5. Disconnect or exit to stop the manager's Xray process. Launched apps remain open. Firewall rules persist until explicitly removed.

Use **Manage** to register additional local executables and control their visibility and order. Each custom app can use proxy-only mode or separately configured firewall protection. Choose the interface language in Settings. Startup with Windows and automatic proxy connection are separate options and are off by default.

### Security and limitations

This tool does not guarantee anonymity or prevent every direct connection.

- Credentials are stored with Windows DPAPI for the current user. They are passed to Xray through stdin, not command-line arguments. A profile copied to another computer requires credentials to be entered again.
- HTTP and SOCKS5 do not inherently encrypt traffic or credentials between the gateway and upstream proxy. Use a trusted upstream. Destination HTTPS remains subject to normal TLS verification.
- Protected mode creates persistent Windows Firewall rules for identified executable paths and, where supported, a ChatGPT package SID. Coverage of full-trust package processes is unproven. Updates, changed paths, unknown helpers, DNS and other processes may fall outside the rules.
- Firewall configuration checks are not live leak tests. Rules can change externally after a successful check. Recheck protection after application, VPN or firewall changes. The manager does not continuously audit the firewall during a session.
- Chrome Proxy uses a separate profile and proxy flags. It has no OS-level kill switch. Proxy-only mode for custom apps depends on the app honoring proxy settings.
- ChatGPT Desktop browser sign-in through Chrome Proxy supports a guarded local OAuth return on ports 1455 and 1457. Only the exact callback and its one-use local success-page redirect to a verified OpenAI client are relayed locally; other loopback requests are blocked by the main gateway. External pages still use the selected upstream. Some different sign-in flows may require additional support.
- The gateway does not intentionally fall back to a direct outbound. A successful TLS probe does not establish that every app feature or account works. Optional IP and speed checks contact IP.SB and Cloudflare respectively when explicitly requested.

To remove protection, close the manager and registered apps and related processes. Run `"Proxy Manager.exe" --remove-own-protection` from the installation folder and approve UAC. The command removes only confirmed rules owned by this manager and its own startup registration. If cleanup reports failure, investigate before deleting the installation. Managed shortcuts and user data can be removed separately. Deleting `%LOCALAPPDATA%\ProxyManager-v1` also removes saved profiles and the managed Chrome session.

### Build from source

This release was built on Windows x64 with Rust (`x86_64-pc-windows-gnu`), MinGW-w64 and WebView2. Extract `xray.exe`, `LICENSE` and `README.md` from the [Xray Windows 64-bit archive](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) into `vendor/xray/`. Verify the archive against [the pinned SHA-256](third-party/NOTICE.md).

From PowerShell in the repository root:

```powershell
./build.ps1 -UseSystemCompiler -CoreOnly
./build.ps1 -UseSystemCompiler
```

The first command runs core tests and builds the core. The second creates a new portable candidate under `dist`. Keep the generated directory intact and verify its `SHA256SUMS.txt` before distribution. A locally prepared toolchain under `.toolchain` can also be used by omitting `-UseSystemCompiler`.

For an installer, install the verified Inno Setup 7.1.1 compiler and pass its path or make `ISCC.exe` available on PATH:

```powershell
./build-installer.ps1 -Payload "dist/<portable-folder>" -Compiler "C:\Path\To\ISCC.exe"
```

The installer build checks the compiler signature and pinned hash and validates the payload manifest. The build scripts do not configure live firewall rules. Synthetic tests are documented in [tests/README.md](tests/README.md).

### Credits and contributing

Project code is available under the [MIT license](LICENSE).

Xray-core is distributed under MPL-2.0. Its source, version and hashes are listed in [third-party/NOTICE.md](third-party/NOTICE.md). That directory also contains Rust dependency license information and Microsoft WebView2 notices. The project is not affiliated with OpenAI, Google, Microsoft or XTLS.

Issues and pull requests are welcome at [Deaadd/no-proxy-no-party](https://github.com/Deaadd/no-proxy-no-party). Include reproduction steps and Windows version, use synthetic proxy details, and remove credentials and personal paths from logs. Prefer fixture tests for changes affecting protection or launch behavior. Do not test firewall changes on a machine where losing connectivity would cause harm.

## Русский

No Proxy, No Party — локальный менеджер прокси для Windows от Deaadd. Он запускает управляемый шлюз Xray для ChatGPT Desktop, Google Antigravity, отдельного профиля Chrome и выбранных локальных приложений.

**Об использовании ИИ.** Весь код приложения написан с использованием ИИ под руководством автора. Перед использованием изучите код и ограничения защиты, особенно на компьютере с конфиденциальными данными или доступом к важным сетям.

![Главное окно](docs/screenshots/main.png)

### Начало работы

1. Скачайте установщик и файл SHA-256 из [Releases](https://github.com/Deaadd/no-proxy-no-party/releases). Установщик без цифровой подписи. Перед запуском сверьте хеш командой PowerShell `Get-FileHash`. Храните `Proxy Manager.exe` вместе с папкой `runtime`. Требуется Windows WebView2 Runtime.
2. Откройте менеджер, выберите HTTP или SOCKS5, укажите сервер и порт прокси, при необходимости введите учётные данные. Сохраните профиль.
3. Для защищённого режима ChatGPT или Antigravity сначала закройте приложения и их фоновые процессы. Выберите настройку защиты, прочитайте предупреждение и подтвердите UAC от имени того же пользователя. Конфликтующая защита может блокировать настройку.
4. Подключитесь и запустите приложение через менеджер или управляемый ярлык. Chrome Proxy использует отдельный профиль. Обычный профиль Chrome остаётся без изменений.
5. Отключение или выход останавливает созданный менеджером процесс Xray. Запущенные приложения остаются открытыми. Правила брандмауэра сохраняются до явного удаления.

В разделе управления можно добавить локальные EXE, изменить их видимость и порядок. Для каждого пользовательского приложения доступны режим только прокси и отдельно настраиваемая защита брандмауэром. Язык меняется в настройках. Автозапуск менеджера и автоподключение независимы и по умолчанию выключены.

### Безопасность и ограничения

В Chrome Proxy локальный возврат входа ChatGPT разрешён только проверенному клиенту OpenAI на портах 1455/1457; прочие обращения к loopback блокируются основным шлюзом. Разрешение на локальную страницу успешного входа одноразовое, только после подтверждённого перенаправления. Внешние страницы по-прежнему используют прокси.

- Учётные данные хранятся с помощью Windows DPAPI для текущего пользователя. Xray получает их через stdin. При переносе профиля на другой компьютер данные нужно ввести заново.
- HTTP и SOCKS5 сами по себе не шифруют трафик и учётные данные между шлюзом и вышестоящим прокси. Используйте доверенный прокси. Для конечных HTTPS-сайтов сохраняется обычная проверка TLS.
- Защищённый режим создаёт постоянные правила Windows Firewall для обнаруженных путей EXE и, где поддерживается, SID пакета ChatGPT. Покрытие full-trust процессов пакета не доказано. Новые пути, неизвестные вспомогательные процессы, DNS и другие процессы могут остаться вне правил.
- Проверка конфигурации брандмауэра не заменяет проверку утечек в реальной сети. Внешние изменения возможны после успешной проверки. После изменений приложений, VPN или брандмауэра проверьте защиту повторно. Постоянной фоновой сверки в течение сеанса нет.
- Chrome Proxy использует отдельный профиль и параметры прокси. Системной блокировки для Chrome нет. Режим только прокси для пользовательских приложений зависит от поддержки настроек самим приложением.
- Шлюз не предусматривает переход на прямое соединение. Успешная TLS-проверка не подтверждает работу всех функций приложения. По явному запросу проверка IP обращается к IP.SB, а замер скорости — к Cloudflare.

Для удаления защиты закройте менеджер, зарегистрированные приложения и связанные процессы. Запустите `"Proxy Manager.exe" --remove-own-protection` из папки установки и подтвердите UAC. Команда удаляет только подтверждённые собственные правила и собственную запись автозапуска. При ошибке очистки выясните причину до удаления программы. Ярлыки и пользовательские данные удаляются отдельно. Удаление `%LOCALAPPDATA%\ProxyManager-v1` также удалит профили и сеанс управляемого Chrome.

### Сборка из исходников

Релиз собран на Windows x64 с Rust (`x86_64-pc-windows-gnu`), MinGW-w64 и WebView2. Сверьте SHA-256 [архива Xray для Windows x64](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) с [эталоном](third-party/NOTICE.md). Извлеките `xray.exe`, `LICENSE` и `README.md` в `vendor/xray/`.

Из корня репозитория в PowerShell:

```powershell
./build.ps1 -UseSystemCompiler -CoreOnly
./build.ps1 -UseSystemCompiler
```

Первая команда запускает тесты и собирает ядро. Вторая создаёт новую portable-сборку в `dist`. Сохраняйте папку целиком и перед распространением проверяйте `SHA256SUMS.txt`. Для подготовленного локального компилятора в `.toolchain` можно убрать `-UseSystemCompiler`.

Для установщика установите проверенный компилятор Inno Setup 7.1.1 и укажите путь к нему или добавьте `ISCC.exe` в PATH:

```powershell
./build-installer.ps1 -Payload "dist/<portable-folder>" -Compiler "C:\Path\To\ISCC.exe"
```

Скрипт проверяет подпись и закреплённый хэш компилятора, а также манифест файлов. Сборка не меняет действующие правила брандмауэра. Синтетические тесты описаны в [tests/README.md](tests/README.md).

### Благодарности и участие

Приложение не гарантирует анонимность и не исключает все прямые подключения. Код проекта доступен по [лицензии MIT](LICENSE).

Xray-core распространяется по MPL-2.0. Исходники, версия и хэши указаны в [third-party/NOTICE.md](third-party/NOTICE.md). В этом каталоге также находятся сведения о лицензиях зависимостей Rust и уведомления Microsoft WebView2. Проект не связан с OpenAI, Google, Microsoft или XTLS.

Предложения и исправления приветствуются в [Deaadd/no-proxy-no-party](https://github.com/Deaadd/no-proxy-no-party). Укажите шаги воспроизведения и версию Windows, используйте синтетические данные прокси и удаляйте из журналов пароли и личные пути. Для изменений защиты и запуска предпочтительны тесты на фикстурах. Не проверяйте правила брандмауэра на компьютере, где потеря сети может привести к ущербу.
