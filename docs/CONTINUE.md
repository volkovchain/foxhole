# Промт для продолжения (handoff)

Скопируй текст ниже в новую сессию Claude Code, запущенную в `~/Developer/myshift`.

---

Продолжаем разработку проекта **Foxhole** (рабочее имя; репозиторий `~/Developer/myshift`) —
персональный приватный сервис за Tor: **XMPP-клиент + зашифрованный сейф доступов +
двухпарольная схема** (пароль входа / duress-пароль с необратимым crypto-erase). Один владелец.

**Сначала прочитай:** `README.md` и `docs/` (`01-vision-scope`, `02-threat-model`,
`03-architecture`, `04-crypto-design`, `05-roadmap`). Актуальный план и статус — в
`docs/05-roadmap.md`.

**Текущее состояние** (всё под тестами `-race`, `gofmt -l .` пусто, `go vet` чист):
- **M1** (криптоядро + vault + CLI) — **готово полностью**, включая KAT-тест-векторы крипто
  (`internal/crypto/crypto_kat_test.go`: golden Argon2id, сверка XChaCha20-Poly1305, golden-blob
  `Decrypt`) и fuzz парсера `keystore` + `Decrypt` (`crypto_fuzz_test.go`; парсер выделен в чистый
  `parseKeystore`). Фаззеры прогнаны ≈3.7M итераций без паник.
- **M2** (web-UI-демон за Tor) — готово (сессии, idle-lock, backoff, строгий CSP без JS, CSRF, systemd-песочница в `deploy/`).
- **M3** (чат + E2E) — **готово**: `internal/chat` (store/engine/loopback) + web-UI без JS +
  интеграция в `internal/contour` + duress crypto-erase.
  Реальный транспорт `internal/chat/xmpp` (mellium, Tor SOCKS5, STARTTLS, SASL, presence) —
  **проверен против живого сервера** (ejabberd 26.4.0, clearnet): дозвон, STARTTLS с pin'ом
  сертификата (`Config.TLSConfig`), SASL (SCRAM), bind, presence, приём/отправка 1:1 в обе
  стороны, отказ при неверном пароле, реконнект. (При верификации найден и исправлен реальный
  баг: presence/сообщения слались `Encode` → пустые `to=""`/`from=""` → сервер отклонял
  presence `bad-request`; перешли на `Send(...Wrap)`.) **Не проверен вживую** только маршрут к
  `.onion` через Tor SOCKS5 (Tor не ходит на localhost).
  **E2E OTRv3** — `internal/chat/otr` (coyim/otr3): декоратор `chat.Transport`, по
  `otr3.Conversation` на собеседника, политика **requireEncryption** (открытый текст по сети не
  уходит), долговременный DSA-ключ в `chat.Store` под DEK (→ под duress crypto-erase). Управление
  через интерфейс `chat.Securable`; движок проксирует `StartSecure/EndSecure/SecurityState`.
  UI треда: индикатор шифрования, отпечатки (наш/собеседника), кнопки старт/завершение (без JS).
  Включается вместе с `-transport xmpp` (`web.Config.EnableOTR`). **Проверено:** unit
  (`internal/chat/otr/otr_test.go`, in-memory пара — полный AKE, обмен, шифртекст на проводе,
  отпечатки, авто-старт), httptest OTR-UI (`internal/web/chat_test.go`) и **вживую** поверх
  реального XMPP (`internal/chat/otr/otr_integration_test.go`, отдельная пара аккаунтов).
  В демоне по умолчанию loopback (без OTR); реальный XMPP+OTR — `foxholed -transport xmpp`.
  **Roster/контакты + presence** — `internal/chat/xmpp/roster.go` (mellium `roster`): fetch на
  подключении, roster-push, онлайн/офлайн + статус, входящие запросы подписки (принять/отклонить),
  добавление/удаление, взаимная подписка. Интерфейс `chat.Roster` (движок проксирует; OTR-слой
  делегирует прозрачно). UI: секция «Контакты» на `/chat`. **Проверено вживую** против ejabberd
  (`roster_integration_test.go`) + httptest UI. Контакты НЕ персистятся (источник истины — сервер,
  fetch при подключении); presence эфемерен.
  **SMP-верификация** — сверка личности собеседника общим секретом/вопросом поверх OTR (Socialist
  Millionaire Protocol; `otr3.StartAuthenticate/ProvideAuthenticationSecret`, события `SMPEventHandler`).
  Методы `chat.Securable.StartSMP/ProvideSMPSecret/AbortSMP`; состояние `SecurityState.SMP`
  (none/in-progress/awaiting/success/failure) + хелперы `Verified()/NeedSecret()/...` для шаблона.
  Несовпадение/abort → fail closed (только `SMPSuccess` = «подтверждено»). UI в треде: запустить
  проверку, ответить на запрос, индикатор. **Проверено** unit (успех/провал), вживую поверх XMPP,
  httptest UI.
  **Напоминания о ротации себе** — `internal/reminder` (чистый выбор просроченных/скоро-просроченных
  записей + формат тела со склонениями, без секретов) + `web.Server.CheckRotations` (тикер в
  `foxholed`). Работает только при разблокированной сессии с подключённой учёткой (иначе DEK
  недоступен — сейф не прочитать). Локально всегда: пишет сводку как входящее в чат-тред «с собой»
  (под DEK → под duress crypto-erase); антиспам — не чаще раза в сутки на запись (`RotationRepeat`),
  окно предупреждения — `-rotation-lead` (по умолч. 7 дней). Опционально по флагу
  `-rotation-notify-xmpp` (по умолч. ВЫКЛ) — дублирование по XMPP на свой bare JID для других
  устройств через новый интерфейс `chat.SelfNotifier` (`Engine.NotifySelf`; реализован XMPP-
  транспортом и проброшен OTR-слоем **в обход OTR** — OTR с самим собой невозможен, тело
  нечувствительно). Сетевой путь — явный opt-in владельца (приватность: минимальное тело видит
  XMPP-сервер). **Проверено:** unit (`reminder`, `chat` NotifySelf, `otr` обход), httptest локального
  и сетевого путей с антиспамом (`web`), **вживую** self-notify на второй ресурс через ejabberd
  (`xmpp` `TestLiveNotifySelf`) и **полный путь через живой демон** (процесс + 30s-тикер + curl).

  **Pin CA для XMPP выведен наружу** — флаг демона `-xmpp-cacert <PEM>` (`xmpp.TLSConfigFromCAFile`,
  unit-тесты в `tlsconfig_test.go`) задаёт `Config.TLSConfig` с доверием только этому CA. Это нужно
  серверу с самоподписанным/onion-сертификатом. **Проверено вживую через демон:** без пина подключение
  падает `x509: certificate signed by unknown authority`, с пином — «подключено» (тестовый ejabberd,
  clearnet). Остался только сетевой leg Tor SOCKS5 → `.onion`.
  **Поиск/фильтр по тегам в сейфе** (закрыт пункт M2) — `vault.Filter(query, tag)` и `vault.AllTags()`
  + `/vault?q=&tag=`: строка свободного поиска (подстрока по названию/логину/хосту/заметкам/тегам,
  но НЕ по секрету) и панель кликабельных тегов (точный фильтр, активный помечен `class="tag active"`);
  теги кликабельны в списке и в карточке. Без JS (GET, server-rendered), CSP не ослаблён.
  **Проверено:** unit (`vault.TestFilter`/`TestAllTags`), httptest UI, живой демон (curl + строгий CSP).
  **Поиск по истории чата** — `chat.Store.Search(account, query)` (линейный проход под `s.mu`,
  подстрока без учёта регистра по `Body`/`Peer`/`Nick`, 1:1 и комнаты, сортировка по убыв. времени)
  + `/chat?q=` на едином экране чата (`Selected == "search"`): сниппет вокруг совпадения с безопасной
  подсветкой `<mark>` (части экранированы через `html/template`), ссылка на тред/комнату, лимит 200 +
  пометка об усечении. Только активная учётка. Запрос не логируется, `no-store` уже стоит, в live-поллинг
  не добавлялся. **Проверено:** `chat.TestSearch` (`-race`), httptest `TestChatSearchUI`.

- **M4 (часть 1) — MUC (групповые чаты, XEP-0045) — готово**: `internal/chat/xmpp/muc.go`
  (реализован напрямую на stanza-примитивах: mellium `muc` не трекает участников и его presence-
  обработчик не сосуществует на mux с пользовательским). Заход с разблокировкой instant-room
  (status 201), выход, групповые сообщения (тип groupchat) с ником и определением «своё» по
  отражению (локально при отправке не пишем — сохраняет отражение), тема, участники по presence
  (`muc#user x`), ошибка захода (занятый ник → conflict). Интерфейс `chat.GroupChat` (движок
  проксирует: `JoinRoom/LeaveRoom/SendRoom/SetRoomSubject/RoomOccupants/RoomSubject/Rooms/
  RoomConversations`; OTR-слой делегирует прозрачно — **группы НЕ шифруются**). Комнаты
  персистятся в `chat.dat` под DEK (авто-перезаход на `Connect`, под duress crypto-erase);
  участники/тема эфемерны. UI: секция «Комнаты» на `/chat` + страница `/chat/room` (тема,
  участники, сообщения с никами, отправка, выход) — без JS, строгий CSP. **Проверено:** unit
  (`internal/chat/groupchat_test.go`), httptest (`internal/web` `TestChatRoomsUI`), **вживую
  против ejabberd** (`internal/chat/xmpp/muc_integration_test.go` `TestLiveMUC`) и **через живой
  демон** (curl). При живой проверке найден и исправлен реальный баг: бездетные MUC-presence от
  комнаты оседали в 1:1-roster как «контакт» → `onPresence` теперь отсеивает presence от комнат
  (`transport.isRoom`), регрессия закрыта живым тестом.
- **M4 (часть 2) — OMEMO — ОТЛОЖЕНО (обоснованно)**: спайк (2026-06-28) показал — жизнеспособной
  Go-OMEMO-библиотеки нет (`codeberg.org/mellium/omemo` — заброшенная заглушка 2023). Реализация
  с нуля (Double Ratchet/X3DH + XEP-0384 + PubSub device-list/bundles) крипто-критична и не
  верифицируема здесь → нарушила бы правило честности. Для 1:1 остаётся OTRv3; группы пока без
  E2E (видно в UI комнаты). Решение зафиксировано в docs/05-roadmap.md (M4) — это один из двух
  допустимых исходов критерия M4 («OMEMO либо внедрён, либо явно отложен с обоснованием»).

- **Live-обновления чата — готово**: `internal/web/static/app.js` (self-hosted, go:embed, отдаётся с
  `/app.js`). Входящие появляются в открытом треде/комнате без перезагрузки, отправка через `fetch`
  (поле сохраняет фокус/текст, скролл у низа), счётчики непрочитанного и presence в сайдбаре — на лету.
  Механизм: пассивный поллинг `GET /chat/events` (~4 с), рендер сообщений фрагментами на сервере
  (`msgRow`/`roomMsgRow`), курсор `after=<msgID>` + `Store.MessagesAfter`, дедуп по `data-id` на клиенте.
  Отправка (`/chat/send`, `/chat/room/send`) при `X-Requested-With: fetch` отвечает JSON вместо 303.
  **Прогрессивное улучшение:** без JS — `meta-refresh` в `<noscript>` + POST-формы; вход/сейф без JS.
  CSP ослаблена точечно только на `/chat*` (`script-src/connect-src 'self'`; path-aware в
  `securityHeaders`). **Пассивный поллинг НЕ продлевает idle-lock** (`sessionValidPassive`/
  `requireAuthPassive`/`withSessionJSON`); при блокировке — 401 → на вход. **Проверено:** httptest
  (`TestChatLiveEventsAndAjaxSend`, `TestLivePollDoesNotExtendSession`, `TestCSPRelaxedOnlyOnChat`,
  `TestChatNoJSFallbackIntact`, `chat.TestMessagesAfter`) и **живым демоном** (curl: CSP, `/app.js`,
  AJAX-отправка, поллинг с эхом, дедуп курсором, 401 без сессии). Открытый вопрос «SSE vs long-poll»
  закрыт в пользу поллинга (docs/03 §7).

**Следующие задачи по приоритету:**
1. **M5:** hardening/аудит (см. docs/05) — финальная стадия (аудит крипто/duress, обнуление
   памяти, timing на разблокировке, crypto-erase на реальном носителе, CSP/Tor Browser).
2. (опц.) Прогнать XMPP к реальному `.onion`-серверу через Tor — остался **только** сетевой leg:
   нужен onion-XMPP-сервер + Tor (Tor не ходит на localhost). Флаг pin'а CA (`-xmpp-cacert`) и сам
   SOCKS5-дозвон (`acc.UseTor` + `-tor-socks`) уже на месте и проверены по отдельности.
3. (опц.) **OMEMO** — переоценка, если появится зрелая Go-libsignal/порт (см. решение спайка выше).

**Как воспроизвести живые проверки XMPP + OTR + roster + MUC** (задачи сделаны):
```sh
eval "$(./internal/chat/xmpp/testserver.sh up)"   # ejabberd в docker + аккаунты (alice/bob, otra/otrb, rosa/rosb, muca/mucb) + env (вкл. MUC-домен conference.localhost)
go test -tags integration -race -count=1 ./internal/chat/xmpp/ ./internal/chat/otr/
./internal/chat/xmpp/testserver.sh down            # убрать контейнер
```

**Жёсткие правила проекта:**
- Безопасность важнее фич. Путь входа (`/`, `/login`, `/setup`) — **строго без JavaScript**
  (CSP `default-src 'none'`), это критичный путь ввода паролей до открытия контура; не ослаблять.
  Внутри контура (решение владельца, 2026-07) JS-политика ослаблена ради удобства: единый self-hosted
  `/app.js` (go:embed) на `/vault`, `/links`, `/chat` даёт live-обновления чата, генерацию пароля
  (`crypto.getRandomValues`) и копирование в буфер (с автоочисткой ~25 с); CSP там —
  `script-src/connect-src 'self'` (без inline и внешних origin). Прогрессивное улучшение сохранено:
  без JS всё работает (meta-refresh + POST-формы у чата, ручной ввод/выделение в сейфе). Пассивный
  поллинг `GET /chat/events` НЕ продлевает idle-lock. Дальнейшее ослабление CSP (в т.ч. путь входа) —
  только с явного решения владельца.
- **Честность:** не выдавать непроверенный сетевой код за рабочий. Что нельзя проверить здесь —
  помечать EXPERIMENTAL и оставлять безопасный дефолт (loopback).
- Любой секрет/ключ — только через `memguard`/zeroing. Duress-путь (crypto-erase +
  «реинкарнация» пустого контура) трогать с особой осторожностью; негативные тесты обязательны
  («duress не срабатывает ложно», «исходный пароль не работает после duress»).
- После изменений: `gofmt -l .` пусто, `go vet ./...` и `go test -race -count=1 ./...` зелёные.
  Сетевую интеграцию верифицировать **вживую** (curl + живой демон), а не только `httptest`.
- Общение по-русски. Git: репозиторий пока **не** инициализирован; init/коммит/пуш — только по
  явной просьбе, не в дефолтную ветку.

**Сборка / запуск / проверка:**
```sh
go build ./...
go test -race -count=1 ./...
./foxhole init                                   # CLI: создать контур
./foxholed -addr 127.0.0.1:8765                  # демон (чат = loopback)
./foxholed -transport xmpp -tor-socks 127.0.0.1:9050   # реальный XMPP (clearnet проверен; Tor→.onion — нет)
./foxholed -transport xmpp -xmpp-cacert /path/ca.pem   # pin CA сервера (самоподписанный/onion-сертификат)
# напоминания о ротации: окно предупреждения и (опц.) дублирование по XMPP на свой JID
./foxholed -rotation-lead 168h -rotation-notify-xmpp   # по умолч. lead=7д, notify-xmpp=выкл (только локально)
```
Развёртывание за Tor — `deploy/README.md`.

Следующая задача — **M5** (hardening/аудит, см. docs/05). Опционально: прогон XMPP к `.onion` через
Tor (остался только сетевой leg: нужен onion-XMPP-сервер + Tor; флаг pin'а CA уже есть) и переоценка
OMEMO (когда/если появится зрелая Go-libsignal). M4: MUC сделан и проверен вживую; OMEMO отложен с
обоснованием. Для живых XMPP/MUC-проверок подними сервер через `internal/chat/xmpp/testserver.sh`.
