# Foxhole: руководство для агентов

## С чего начинать

- Общайся с владельцем по-русски. Имена Go API и протокольные термины оставляй на английском.
- Перед изменением прочитай `README.md`, соответствующий документ из `docs/01..05` и тесты рядом с кодом.
- Текущее поведение подтверждают код и тесты. `docs/CONTINUE*.md` — исторические handoff-промты;
  проверяй их утверждения по репозиторию, а не принимай как источник истины.
- Не переходи автоматически к следующему milestone из roadmap: выполняй задачу пользователя.
- В начале работы проверь `git status --short`; не перезаписывай чужие изменения.

## Карта проекта

| Путь | Ответственность |
|---|---|
| `cmd/foxhole` | Интерактивный CLI над `contour` и `vault` |
| `cmd/foxholed` | Loopback-only HTTP-демон, конфигурация транспорта и graceful shutdown |
| `internal/crypto` | Argon2id, XChaCha20-Poly1305, keystore, atomic write и secure delete |
| `internal/contour` | Единый lifecycle: init, normal unlock, duress/reincarnation, закрытие DEK |
| `internal/vault` | Зашифрованный CRUD, версии секретов, ротация и поиск |
| `internal/links` | Зашифрованные закладки, теги, поиск и URL-валидация |
| `internal/wallet` | Зашифрованные BTC/XMR wallet state и безопасные domain-операции |
| `internal/pwgen`, `internal/nickgen`, `internal/otp` | Генераторы и TOTP без сетевых зависимостей |
| `internal/chat` | Зашифрованный store, engine и интерфейсы транспорта/roster/MUC/E2E |
| `internal/chat/otr` | OTRv3-декоратор для 1:1, SMP и хранение ключа под DEK |
| `internal/chat/xmpp` | Mellium XMPP transport, STARTTLS, Tor SOCKS5, roster и MUC |
| `internal/web` | Server-rendered UI, auth, CSRF, CSP, idle-lock и HTTP-тесты |
| `internal/reminder` | Чистая логика выбора и форматирования напоминаний |
| `deploy/ansible` | Tor-only deployment и hardening хоста |

Основные потоки:

```text
CLI/HTTP -> contour.Session -> vault/chat/links/wallet stores -> internal/crypto
web -> chat.Engine -> OTR (только 1:1 XMPP) -> XMPP -> Tor SOCKS5
foxholed shutdown/idle-lock -> Engine.Disconnect barrier -> Session.Close -> DEK destroy
```

Подробная матрица изменений и команды отладки находятся в `docs/DEVELOPMENT.md`.

## Инварианты безопасности

- Безопасность важнее удобства. Не ослабляй модель угроз без явного решения владельца.
- `foxholed` слушает только loopback. Не добавляй bind на `0.0.0.0`, `::` или clearnet-публикацию.
- Auth-пути `/`, `/login`, `/setup` работают без JavaScript под строгим CSP. Внутри открытого
  контура допустим только self-hosted `/app.js` как progressive enhancement; server-rendered fallback,
  CSRF на каждом state-changing POST, `no-store` и безопасные cookie обязательны.
- Duress-пароль необратимо уничтожает реальный контур и открывает засеянный decoy (legacy v1 — пустой). Никогда не запускай этот
  путь вручную на реальном каталоге; тесты используют только `t.TempDir()` или отдельный `/tmp`.
- Login и duress слоты должны оставаться неразличимыми по формату и максимально по таймингу.
  При изменении unlock всегда проверяй оба слота до ветвления.
- Долгоживущий DEK хранится в `memguard.LockedBuffer`; временные ключи и пароли затираются.
  Не логируй пароли, DEK, содержимое vault/chat, XMPP credentials или CSRF/session tokens.
- Персистентные файлы с секретами пишутся через `crypto.WriteFileAtomic` с правами `0600`.
- `chat.Engine.Disconnect()` — барьер перед уничтожением DEK. Любая новая горутина, читающая
  `chat.Store`, должна входить в `Engine.wg`, корректно отменяться и завершаться до `Session.Close()`.
- Реальный XMPP использует STARTTLS и при необходимости pinned CA. Не добавляй plaintext fallback.
- Для 1:1 XMPP действует OTR fail-closed. MUC сейчас не имеет E2E; это должно быть явно видно в UI.
- Не объявляй сетевую/криптографическую функцию готовой без живой interoperability-проверки.
  Непроверенное оставляй opt-in/EXPERIMENTAL с безопасным дефолтом.

## Рабочий цикл

Перед правкой найди существующий интерфейс и ближайшие тесты через `rg`. Предпочитай малые изменения
в текущем слое; не протаскивай HTTP/XMPP детали в `crypto`, `vault` или `contour`.

Минимальная проверка Go-изменения:

```sh
gofmt -l .                       # вывод должен быть пустым
go build ./...
go vet ./...
go test -race -count=1 ./...
```

Если системный Go cache недоступен в песочнице, используй `GOCACHE=/tmp/foxhole-go-cache`.
Тесты `internal/web` открывают локальный `httptest`-socket и могут требовать соответствующего
разрешения песочницы. Не трактуй запрет socket как падение продукта.

Проверяй затронутый слой до полного suite:

- crypto/contour: KAT, negative tests, fuzz/parser safety и duress reincarnation;
- vault/chat store: round-trip persistence, wrong-DEK и concurrent access (`-race`);
- web: route/method, auth, CSRF, security headers, idle-lock и server-rendered HTML;
- XMPP/OTR/roster/MUC: unit tests плюс build-tag `integration` против живого ejabberd;
- Ansible: `ansible-lint` и `ansible-playbook --syntax-check` из `deploy/ansible`.

Интеграционный ejabberd создаёт и удаляет Docker-контейнер. Запускай его только когда задача
затрагивает сетевой путь или пользователь просит полную проверку; команды есть в
`docs/DEVELOPMENT.md` и `internal/chat/xmpp/testserver.sh`.

## Стиль изменений

- Следуй обычному Go: `gofmt`, маленькие интерфейсы у потребителя, явные ошибки, table-driven tests
  там, где это упрощает негативные сценарии. Пользовательские сообщения и комментарии — по-русски.
- Сохраняй форматы `keystore.bin`, `vault.dat`, `chat.dat`, `links.dat` и `wallet.dat` совместимыми. Изменение формата требует
  версии, миграции/явного отказа, corrupted-input tests и обновления `docs/04-crypto-design.md`.
- Новая фича должна пройти сквозной путь: модель/store -> domain API -> transport/handler -> template
  или CLI -> позитивные и негативные тесты -> документация текущего статуса.
- Не редактируй embedded assets как сгенерированные: HTML и CSS в `internal/web` являются исходниками.
- Не коммить, не пушь, не публикуй onion-сервис и не запускай Ansible против хоста без явной просьбы.
- Не помещай реальные секреты, onion private keys, контурные data-файлы или integration credentials
  в репозиторий. Проверяй новые пути на соответствие `.gitignore`.

## Критерий завершения

Изменение завершено, когда поведение и угроза понятны, тесты пропорциональны риску, документация не
обещает непроверенного, `gofmt`/build/vet/race suite зелёные, а для deploy-изменений также зелёны
lint и syntax-check. Если живую проверку выполнить нельзя, явно укажи, какой leg остался непроверенным.
