# Развёртывание приватного XMPP (Jabber) сервера для себя

Инструкция по развёртыванию одноюзерного XMPP-сервера с упором на приватность.
Софт — **Prosody**: лёгкий, современный, читаемый конфиг, хорошие privacy-дефолты.
База — Debian 12 / Ubuntu 24.04 на VPS.

> Замечание: всё ниже — для легального self-hosting и приватной личной связи.
> Отключение федерации и логов — стандартные privacy-меры, а не средство
> сокрытия злоупотреблений.

## Два варианта развёртывания

| Вариант | Плюсы | Минусы |
|---|---|---|
| **A. Только Tor (.onion)** | Нет DNS, нет домена, нет реального IP, метаданные не текут в клирнет | Нужен Tor у всех собеседников; медленнее |
| **B. Клирнет + свой домен + Let's Encrypt** | Совместимо с любым клиентом/сервером | Домен и IP видны, есть метаданные соединений |

Для «максимально приватно и один пользователь» рекомендуется **A (Tor onion service)**,
при желании — гибрид (A+B). Ниже общая база и отдельные блоки по вариантам.

---

## 0. Анонимный сервер

- VPS, оплаченный криптой (Monero) у провайдера без KYC (Njalla, 1984, Cockbox и т.п.),
  либо self-hosted дома за Tor.
- Никогда не заходи на панель провайдера/сервер без Tor/VPN, если цель — анонимность.
- Отдельная почта для регистрации, не связанная с личностью.

---

## 1. Базовая подготовка и харденинг

```bash
apt update && apt full-upgrade -y
apt install -y ufw fail2ban unattended-upgrades

# firewall: по умолчанию всё закрыто
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp            # SSH (или свой порт)
# порты XMPP открываем ТОЛЬКО для варианта B (клирнет), см. ниже
ufw enable

systemctl enable --now fail2ban
```

SSH — только по ключу (`/etc/ssh/sshd_config`):

```
PasswordAuthentication no
PermitRootLogin prohibit-password
```

`systemctl restart ssh`

---

## 2. Установка Prosody

Из официального репозитория Prosody (свежее, чем в дистрибутиве):

```bash
apt install -y extrepo
extrepo enable prosody
apt update
apt install -y prosody lua-dbi-sqlite3
```

Community-модули (OMEMO работает и без них, но полезно):

```bash
apt install -y mercurial
hg clone https://hg.prosody.im/prosody-modules/ /opt/prosody-modules
```

---

## 3. Конфиг Prosody с упором на приватность

Замени `/etc/prosody/prosody.cfg.lua`:

```lua
-- /etc/prosody/prosody.cfg.lua

-- Один пользователь: создадим вручную, регистрация закрыта наглухо
admins = { "you@example.onion" }   -- или your clearnet JID

-- Подключаем community-модули
plugin_paths = { "/opt/prosody-modules" }

modules_enabled = {
    "roster";
    "saslauth";
    "tls";
    "dialback";
    "disco";
    "carbons";        -- синхронизация между устройствами
    "pep";            -- нужно для OMEMO (хранение ключей)
    "private";
    "blocklist";
    "vcard4";
    "vcard_legacy";
    "version";
    "ping";
    "smacks";         -- устойчивость соединения (мобильники)
    "csi_simple";     -- экономия батареи
    "mam";            -- архив сообщений (см. настройку ниже)
    "bookmarks";
    "limits";
}

-- ЖЁСТКО отключаем всё, что течёт наружу или собирает данные
modules_disabled = {
    "s2s";            -- НЕТ федерации → нет метаданных с другими серверами (вариант A)
    "announce";
    "welcome";
    "motd";
}

-- Регистрация через клиента запрещена полностью
allow_registration = false

-- Требуем шифрование ВЕЗДЕ
c2s_require_encryption = true
s2s_require_encryption = true
s2s_secure_auth = true

-- === Минимизация данных ===
-- Архив сообщений: либо совсем выключить, либо короткий срок
archive_expires_after = "1w"       -- MAM хранит max 1 неделю; "0" чтобы не хранить
default_archive_policy = false     -- по умолчанию НЕ архивировать, пока клиент не попросит

-- Логи в никуда (только консоль, без файлов с IP/JID)
log = {
    { levels = { min = "warn" }, to = "console" };
}

-- Хранилище — локальный SQLite
storage = "sql"
sql = { driver = "SQLite3", database = "prosody.sqlite" }

-- Лимиты (анти-абьюз)
limits = {
    c2s = { rate = "10kb/s"; };
}

-- Для варианта A (Tor): слушаем только локалхост
-- interfaces = { "127.0.0.1" }

VirtualHost "example.onion"     -- ИЛИ твой домен для варианта B
```

> Отключение `s2s` (федерации) — самый сильный privacy-рычаг. Ты не сможешь писать
> пользователям на других серверах, но и ни один чужой сервер не увидит метаданные
> твоего. Если общаешься с кем-то на другом сервере — убери `s2s` из
> `modules_disabled` и смирись с метаданными s2s.

---

## 4. Вариант A: Tor onion service

```bash
apt install -y tor
```

В `/etc/tor/torrc`:

```
HiddenServiceDir /var/lib/tor/xmpp/
HiddenServicePort 5222 127.0.0.1:5222
HiddenServicePort 5269 127.0.0.1:5269
```

```bash
systemctl restart tor
cat /var/lib/tor/xmpp/hostname     # это твой xxxx.onion — он и есть домен сервера
```

- В конфиге Prosody `VirtualHost` = этот `.onion`.
- Раскомментируй `interfaces = { "127.0.0.1" }` — Prosody слушает только локалхост,
  Tor проксирует.
- Порты XMPP в `ufw` **не открываем** — наружу ничего не торчит.
- TLS: для .onion сертификат Let's Encrypt не выдаст. Tor даёт транспортное шифрование
  и аутентификацию по onion-адресу, а поверх — OMEMO (E2EE). Сгенерируй self-signed:

  ```bash
  prosodyctl cert generate example.onion
  ```

  Клиенты (Conversations, Gajim, Monal) умеют работать с XMPP-over-Tor и принимать
  сертификат onion-хоста.

---

## 5. Вариант B: клирнет + Let's Encrypt

DNS-записи для домена:

```
A     example.com        -> IP
SRV   _xmpp-client._tcp.example.com  5 0 5222 example.com.
SRV   _xmpp-server._tcp.example.com  5 0 5269 example.com.
```

Открой порты:

```bash
ufw allow 5222/tcp   # c2s
ufw allow 5269/tcp   # s2s (только если федерация нужна)
```

Сертификат:

```bash
apt install -y certbot
certbot certonly --standalone -d example.com
prosodyctl --root cert import /etc/letsencrypt/live/example.com
# автообновление: добавь deploy-hook, перезапускающий prosody
```

---

## 6. Создаём единственного пользователя

```bash
prosodyctl adduser you@example.onion      # запросит пароль
systemctl enable --now prosody
prosodyctl check                          # проверка конфига и TLS
```

---

## 7. Клиент и сквозное шифрование (обязательно)

Сервер обеспечивает приватность метаданных; **содержимое** защищает E2EE на клиенте:

- **Android:** Conversations (в настройках включи «Connect via Tor» через Orbot для
  варианта A). OMEMO включается автоматически.
- **iOS/macOS:** Monal или Siskin.
- **Desktop:** Gajim + плагин OMEMO, прокси SOCKS5 `127.0.0.1:9050` для Tor.

Всегда включай **OMEMO** в чате — тогда даже ты сам на сервере видишь только шифротекст.

---

## 8. Чек-лист приватности

- ✅ Регистрация закрыта (`allow_registration = false`) — только твой аккаунт.
- ✅ Федерация выключена (`s2s`) — нет метаданных с чужими серверами (вариант A).
- ✅ Логи не пишутся на диск (`min = "warn"`, только консоль), нет истории IP/JID.
- ✅ MAM короткий/выключенный — сервер не копит переписку.
- ✅ Обязательное TLS на всех соединениях.
- ✅ Tor onion — нет реального IP, нет DNS, транспорт скрыт.
- ✅ OMEMO — контент недоступен даже владельцу сервера.
- ✅ Firewall закрывает всё лишнее; наружу (вар. A) не открыт ни один порт.

---

## 9. Обслуживание

```bash
# обновления (unattended-upgrades делает это сам)
apt update && apt full-upgrade -y
prosodyctl check                      # после изменений конфига
journalctl -u prosody --since today   # разовая диагностика (в память, не в файл)
```
