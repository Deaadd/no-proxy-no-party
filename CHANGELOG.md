# Changelog / История изменений

## 1.0.1

- Fixed ChatGPT Desktop's browser sign-in callback through Chrome Proxy.
- The local OAuth return and its one-use local success redirect are handled only by a verified OpenAI client on an approved loopback port. Other loopback requests are rejected locally instead of being sent to the upstream proxy.
- External traffic retains the selected proxy; no changes to regular Chrome or Windows proxy/firewall settings.

- Русский: исправлен возврат из Chrome Proxy при входе в ChatGPT Desktop. Локальные запросы авторизации передаются только проверенному клиенту OpenAI; остальные локальные запросы блокируются. Внешние сайты по-прежнему идут через выбранный прокси.

## 1.0.0

- English: Initial public release of No Proxy, No Party.
- Русский: Первый публичный выпуск No Proxy, No Party.
