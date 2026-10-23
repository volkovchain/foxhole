# Разработка и отладка Foxhole

Практическое руководство дополняет архитектуру и модель угроз. Постоянные правила для AI-агентов
находятся в корневом `AGENTS.md`.

## Источники контекста

Читайте документы в таком порядке:

1. `README.md` — текущие возможности, безопасные дефолты и быстрый запуск.
2. `docs/02-threat-model.md` — что защищается и где заканчиваются гарантии.
3. `docs/03-architecture.md` — границы компонентов и потоки данных.
4. `docs/04-crypto-design.md` — формат keystore и duress/crypto-erase.
5. `docs/05-roadmap.md` — статус milestones и ещё не закрытые риски.
6. Код и тесты затронутого пакета — фактический контракт реализации.

`docs/CONTINUE.md` и `docs/CONTINUE-omemo.md` сохраняют контекст прошлых сессий. Они полезны как
история решений, но команды, пути и статус Git в них могут устареть.

## Архитектурная карта изменений

| Если меняется | Начать с | Затем проверить |
|---|---|---|
| Unlock, пароль или duress | `internal/contour/contour.go` | `internal/crypto/keystore.go`, contour + crypto negative tests |
| Формат/шифрование файлов | `internal/crypto` | `vault`, `chat.Store`, миграция и `docs/04-crypto-design.md` |
| Vault record/ротация | `internal/vault` | CLI handlers, web handlers/templates, reminder |
| Закладки | `internal/links` | web handlers/templates, URL validation и encrypted-store tests |
| BTC/XMR wallet | `internal/wallet` | daemon flags, web confirmation/re-auth, node backend и Tor-only deployment |
| Сессия, auth или HTTP route | `internal/web/server.go` | handler, template, CSRF/CSP/session tests |
| 1:1 chat | `internal/chat/engine.go` | store, `secure.go`, OTR wrapper, web thread UI |
| Roster/presence | `internal/chat/roster.go` | XMPP roster callbacks, OTR delegation, web chat UI |
| MUC | `internal/chat/groupchat.go` | XMPP MUC implementation, room store/UI, live test |
| XMPP dial/TLS/Tor | `internal/chat/xmpp/transport.go` | `tlsconfig.go`, integration test, daemon flags |
| Напоминания | `internal/reminder` | `web.CheckRotations`, self-notifier, daemon ticker |
| Deployment/hardening | `deploy/ansible/site.yml` | role defaults/tasks/templates, lint, syntax-check, self-check |

Зависимости направлены от entrypoints к внутренним слоям. `crypto`, `vault` и `contour` не должны
знать о HTTP, XMPP или Ansible. Протокольные возможности расширяются маленькими интерфейсами в
`internal/chat`; OTR делегирует `Roster`, `GroupChat` и `SelfNotifier` внутреннему транспорту.

## Безопасный локальный запуск

Не используй реальный `~/.local/share/foxhole` для экспериментов с login/duress. Создай отдельный
каталог и передай его явно:

```sh
foxhole_dev_dir="$(mktemp -d)"
go run ./cmd/foxhole --help
FOXHOLE_DIR="$foxhole_dev_dir" go run ./cmd/foxhole init
go run ./cmd/foxholed -dir "$foxhole_dev_dir" -addr 127.0.0.1:8765 -transport loopback
```

Открой `http://127.0.0.1:8765`. Loopback transport — безопасный локальный demo-path; OTR для него
намеренно выключен. Для XMPP используй отдельные тестовые учётки и pinned test CA.

Демон должен отказать при внешнем bind. Быстрая регрессия:

```sh
go run ./cmd/foxholed -dir "$foxhole_dev_dir" -addr 0.0.0.0:8765
```

Ожидается немедленная ошибка до открытия listener.

## Проверки Go

Полный локальный gate:

```sh
gofmt -l .
go build ./...
go vet ./...
go test -race -count=1 ./...
```

`gofmt -l .` не должен печатать файлов. Для быстрого цикла запускай пакет и один тест:

```sh
go test -race -count=1 ./internal/chat/...
go test -race -count=1 -run '^TestUnlockDuressReincarnates$' -v ./internal/contour
go test -race -count=1 -run '^TestChatFlow$' -v ./internal/web
```

В ограниченной среде системный Go cache может быть read-only:

```sh
GOCACHE=/tmp/foxhole-go-cache go test -race -count=1 ./...
```

`internal/web` использует `httptest.NewServer`, поэтому suite требует право открыть локальный socket.

### Fuzz и криптографические проверки

KAT и обычные negative tests входят в полный suite. Для отдельного fuzz-прогона:

```sh
go test ./internal/crypto -run '^$' -fuzz '^FuzzParseKeystore$' -fuzztime 30s
go test ./internal/crypto -run '^$' -fuzz '^FuzzDecrypt$' -fuzztime 30s
```

Новый бинарный parser обязан иметь fuzz target и никогда не паниковать на произвольном input.
Изменение криптопримитива требует опубликованных test vectors/KAT, а не только round-trip теста.

## Отладка

Delve установлен не во всех окружениях; при наличии:

```sh
dlv test ./internal/contour -- -test.run '^TestUnlockDuressReincarnates$' -test.v
dlv debug ./cmd/foxholed -- -dir "$foxhole_dev_dir" -addr 127.0.0.1:8765 -transport loopback
```

Для race/deadlock сначала сузь пакет, но финально вернись к полному `-race` suite. Особенно следи за:

- порядком `Engine.Disconnect()` -> ожидание `wg` -> `Session.Close()`;
- сетевыми операциями вне `web.Server.mu`;
- копиями секретных byte slices и их zeroing на каждом error path;
- атомарностью save после изменения store;
- закрытием каналов и отменой context при XMPP reconnect/close.

HTTP-регрессии лучше воспроизводить через `httptest` с полным handler, а не прямым вызовом handler:
так проверяются middleware, cookie, CSRF и security headers. Для ручной проверки заголовков:

```sh
curl -I http://127.0.0.1:8765/
```

В ответе должны сохраниться path-aware CSP, `Cache-Control: no-store`, `X-Frame-Options: DENY` и
`X-Content-Type-Options: nosniff`: auth-пути не допускают scripts, а авторизованные страницы —
только self-hosted `/app.js` без inline и внешних origin.

## Живая XMPP-интеграция

Обычный `go test ./...` не включает файлы с build-tag `integration`. Локальный ejabberd поднимается
Docker-скриптом, который печатает тестовые переменные:

```sh
eval "$(./internal/chat/xmpp/testserver.sh up)"
go test -tags integration -race -count=1 ./internal/chat/xmpp/ ./internal/chat/otr/
./internal/chat/xmpp/testserver.sh down
```

`down` удаляет контейнер `foxhole-xmpp-test`. Не запускай его, если одноимённый контейнер нужен для
другой сессии. Живая проверка покрывает STARTTLS/SASL, 1:1, reconnect, OTR/SMP, roster/presence и MUC.
Tor -> `.onion` остаётся отдельным сетевым leg и требует настоящего onion-XMPP endpoint.
Для него укажи `FOXHOLE_XMPP_TOR_SOCKS=127.0.0.1:<SOCKS-порт>` вместе с onion в
`FOXHOLE_XMPP_ADDR`/`FOXHOLE_XMPP_DOMAIN`, pinned CA в `FOXHOLE_XMPP_CACERT` и временными
учётками. В XMPP и OTR integration tests этот параметр включает настоящий Tor; без него
сохраняется локальный testserver. Tor-клиенту нужен отдельный client-auth сервера.
Такой прогон выполнен 2026-10-23 против ejabberd 26.09 на сервере lifebackend.
Учётки для тестов создаются временно и удаляются после прогона; пароль владельца не используется.

После протокольной фичи нужен также путь через живой `foxholed` (HTTP -> engine -> wrapper -> XMPP),
потому что unit/transport tests не обнаруживают ошибки конфигурации daemon и session lifecycle.

## Ansible

Безопасные статические проверки не подключаются к серверу:

```sh
cd deploy/ansible
ansible-lint
ansible-playbook --syntax-check site.yml -i inventory/hosts.yml
```

`ansible-playbook --check`, `--tags verify` и обычный apply уже обращаются к целевому хосту. Делай это
только по явной просьбе и сначала сверяй inventory, `lockdown_clearnet_ssh`, LUKS и onion-доступ.
Нельзя включать `lockdown_clearnet_ssh` до подтверждённого SSH через onion: это anti-lockout инвариант.

Скрипты `build-foxholed.sh` и `import-onion-keys.sh` создают артефакты/секретные vault-файлы; их запуск
не является частью обычного lint. Не раскрывай содержимое Ansible Vault или onion private keys.

## Чеклист фичи

- Граница слоя и новая модель данных определены до handler/template кода.
- Безопасный default не изменился незаметно; opt-in явно назван.
- Есть positive, negative и persistence/restart tests; concurrency затронута — есть `-race` прогон.
- Duress удаляет новый секретный материал, а normal/wrong-password paths не срабатывают ложно.
- Web-форма имеет POST + CSRF, серверную валидацию и не требует JavaScript.
- Сетевой plaintext невозможен там, где контракт требует E2E; MUC без E2E маркируется честно.
- README/docs обновлены в том же изменении и не обещают непроверенный interoperability leg.
- `gofmt`, build, vet, race suite зелёные; для deploy также lint и syntax-check.
