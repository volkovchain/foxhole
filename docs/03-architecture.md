# 03 — Архитектура

## 1. Форм-фактор

Один **always-on демон** на доверенном сервере владельца, опубликованный как **Tor v3
hidden service**. Владелец взаимодействует через **web UI**, открываемый в Tor Browser по
onion-адресу. Клиент тонкий: ничего не хранит, держит лишь cookie сессии.

Почему web UI, а не нативный клиент: доступ из любого устройства через Tor Browser без
установки и без следов — ключевое требование ([01](01-vision-scope.md)). Цена — нужно держать
JS-поверхность минимальной (см. §6).

## 2. Компоненты

```
┌──────────────────────────── Демон Foxhole (Go) ────────────────────────────┐
│                                                                                 │
│  ┌────────────┐   ┌──────────────┐   ┌───────────────┐   ┌──────────────────┐  │
│  │  Web UI /  │   │  Session /   │   │  Vault engine │   │  Crypto / Keystore│  │
│  │  HTTP API  │──▶│  Auth        │──▶│  (CRUD,       │──▶│  (KDF, AEAD,      │  │
│  │  (templates│   │  (login/     │   │  версии,      │   │   wrap/unwrap,    │  │
│  │   + min JS)│   │   duress,    │   │  напоминания) │   │   crypto-erase)   │  │
│  └────────────┘   │   idle TO)   │   └───────┬───────┘   └─────────┬────────┘  │
│        ▲          └──────────────┘           │                     │           │
│        │                                     ▼                     ▼           │
│  ┌─────┴───────┐                    ┌──────────────────┐   ┌──────────────┐    │
│  │  XMPP-движок│◀───────────────────│  Encrypted store │   │ memguard     │    │
│  │  (roster,   │   creds из сейфа   │  (BoltDB/SQLite, │   │ (mlock'd RAM,│    │
│  │  чаты, MUC, │                    │   AEAD per-record│   │  DEK/KEK,    │    │
│  │  E2E)       │                    │   + keystore.bin)│   │  обнуление)  │    │
│  └──────┬──────┘                    └──────────────────┘   └──────────────┘    │
└─────────┼───────────────────────────────────────────────────────────────────┘
          │ XMPP over Tor SOCKS5
          ▼
   XMPP-серверы (clearnet или .onion)
```

- **Web UI / HTTP API** — server-rendered страницы + минимальный JS; авторизованные эндпоинты
  для сейфа и чата; long-poll/SSE для входящих XMPP-сообщений (предпочтительно SSE, fallback poll).
- **Session / Auth** — приём пароля входа/duress, выдача и инвалидция сессии, idle-timeout,
  backoff/лимит попыток. Именно здесь распознаётся duress и запускается crypto-erase.
- **Vault engine** — CRUD доступов, версионирование, вычисление напоминаний о ротации, поиск.
- **Crypto / Keystore** — единственный владелец ключей: вывод KEK из пароля, обёртка/разворот
  DEK, шифрование/дешифрование записей, crypto-erase. Детали — [04](04-crypto-design.md).
- **XMPP-движок** — подключение через Tor SOCKS5, roster/presence, 1:1 и MUC, E2E (OTR→OMEMO),
  кэш истории (шифруется тем же DEK). Учётки XMPP берёт из сейфа.
- **Encrypted store** — данные на диске: per-record AEAD-ciphertext + маленький `keystore.bin`.
- **memguard** — защищённые буферы для DEK/KEK/паролей (mlock, обнуление).

## 3. Потоки данных

### 3.1 Разблокировка (вход)
1. Владелец открывает onion (после прохождения onion client-auth на уровне Tor).
2. Вводит пароль → `Session/Auth` → `Crypto`: `KEK = Argon2id(pw, salt)`.
3. Попытка развернуть слот входа. Успех → DEK в mlock'd память, открывается сессия.
   Совпал слот duress → **crypto-erase** → показывается пустой/новый контур.
   Иначе → backoff, ошибка.

### 3.2 Работа с сейфом
UI → API → `Vault engine` → дешифровка нужных записей через `Crypto` (DEK из памяти сессии).
Запись секрета → новая версия + обновление `next_rotation_due`.

### 3.3 XMPP
При первой разблокировке `XMPP-движок` берёт учётки из сейфа, поднимает соединение через
Tor SOCKS5, синхронизирует roster, подписывается на сообщения. Входящие → шифруются DEK →
в store → пушатся в UI через SSE. Напоминания о ротации могут отправляться себе как XMPP-сообщение.

### 3.4 Выход / idle / duress
Logout или idle-timeout → DEK/KEK обнуляются, сессия инвалидируется, требуется повторный вход.
Duress → keystore уничтожается, RAM-ключи обнуляются (см. [04](04-crypto-design.md)).

## 4. Развёртывание

- **Tor hidden service v3** + **client authorization** (приватный ключ клиента — сетевой
  второй фактор; без него onion не отвечает на rendezvous).
- Onion-ключи уже сгенерированы (каталог `myshift…onion`). Публикацию делаем через `torrc`
  (`HiddenServiceDir`) или программно (`bine`); решить в M2.
- Демон слушает только loopback; наружу — только через Tor. Никакого clearnet-bind.
- Hardening сервера: swap off (или зашифрован), гибернация off, `mlock` разрешён демону,
  выделенный непривилегированный пользователь, systemd-sandbox (`ProtectSystem`,
  `NoNewPrivileges`, `MemoryDenyWriteExecute` и т.п.). Желательно поверх FDE-тома.

## 5. Стек

Предлагается **Go** (совпадает со стеком владельца, один статический бинарь, сильная
crypto-stdlib, простая интеграция с Tor). Подтвердить в M0.

| Слой | Кандидат | Заметки |
|------|----------|---------|
| Язык/рантайм | **Go** | один бинарь, легко sandbox-ить |
| KDF | `golang.org/x/crypto/argon2` (Argon2id) | параметры в заголовке keystore |
| AEAD | `golang.org/x/crypto/chacha20poly1305` (XChaCha20-Poly1305) | 24-байтный nonce, удобно |
| Защищённая память | `github.com/awnumar/memguard` | mlock, guard pages, обнуление |
| Хранилище | BoltDB (`go.etcd.io/bbolt`) или SQLite | app-layer AEAD поверх; per-record шифрование |
| XMPP | `mellium.im/xmpp` | современная либа; либо опираться на наработки CoyIM |
| E2E (MVP) | `github.com/coyim/otr3` (OTRv3) | зрелее, чем OMEMO в Go |
| E2E (цель) | OMEMO | спайк по зрелости в Go — риск, см. [05](05-roadmap.md) |
| Tor | `torrc` HiddenService и/или `github.com/cretz/bine` | публикация onion + SOCKS5 dial |
| Web UI | `net/http` + `html/template` + минимум JS (или HTMX) | строгий CSP, всё self-contained |
| Push в UI | SSE (fallback: long-poll) | для входящих сообщений |

## 6. Ограничения web UI под Tor Browser

- Минимум JS; критичные функции (вход, просмотр сейфа) должны работать при максимально
  ужесточённых настройках. Чат реально требует немного JS для live-обновлений — это
  осознанный компромисс, держим поверхность узкой.
- Строгий **CSP**, никаких внешних ресурсов (CDN/шрифты/аналитика). Всё inline/self-hosted.
- Никаких уникальных идентификаторов, кэш-busting'а, fingerprinting-приёмов.
- Cookie сессии: `HttpOnly`, `SameSite=Strict`, короткий TTL, привязка к idle-timeout.

## 7. Открытые архитектурные вопросы

- Публикация onion: `torrc` vs `bine` (M2).
- Store: BoltDB vs SQLite (зависит от объёма истории XMPP и потребности в поиске).
- SSE vs long-poll под ужесточённым Tor Browser — проверить в спайке UI.
- Один процесс vs разделение «crypto-хранитель ключей» в отдельный процесс/привилегию
  (усложняет, но сужает поверхность утечки DEK). Решить после M1.
