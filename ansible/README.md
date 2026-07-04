# Ansible: приватный XMPP (Jabber) сервер

Разворачивает одноюзерный XMPP-сервер на **Prosody** с упором на приватность.
Соответствует ручной инструкции [`docs/xmpp-private-server.md`](../docs/xmpp-private-server.md).

Поддерживает два режима (переключаются переменной `xmpp_mode`):

- **`tor`** (по умолчанию) — onion service, Prosody слушает только `127.0.0.1`,
  наружу не открыт ни один порт, self-signed сертификат. Onion-адрес генерируется
  автоматически и становится доменом сервера.
- **`clearnet`** — свой домен + сертификат Let's Encrypt, порты 5222/5269.

## Что делает роль

- Базовый харденинг: `ufw` (deny incoming), `fail2ban`, `unattended-upgrades`, SSH.
- Устанавливает Prosody из официального репозитория (`extrepo`).
- Приватный конфиг: федерация (`s2s`) выключена, регистрация закрыта, обязательное TLS,
  логи только в journald (без файлов с IP/JID), короткий срок MAM.
- Режим `tor`: ставит Tor, поднимает onion service, генерирует сертификат.
- Режим `clearnet`: certbot standalone + импорт сертификата + хук автообновления.
- Создаёт единственного пользователя (идемпотентно).

Модули только для чата/OMEMO (`carbons`, `pep`, `smacks`, `csi_simple`, `mam`,
`bookmarks` — входят в ядро Prosody 0.12+). File-upload не включён.

## Требования

- Целевой хост: Debian 12 / Ubuntu 24.04, доступ по SSH с sudo.
- Локально: Ansible + коллекция `community.general`:

  ```bash
  ansible-galaxy collection install community.general
  ```

## Запуск

```bash
cp inventory.ini.example inventory.ini      # впишите адрес сервера
# пароль пользователя не храните в inventory — передайте отдельно:
ansible-playbook playbook.yml -i inventory.ini \
    -e "xmpp_password=$(openssl rand -base64 24)"
```

Для `clearnet` дополнительно укажите домен (в inventory или `-e`):

```bash
ansible-playbook playbook.yml -i inventory.ini \
    -e xmpp_mode=clearnet -e xmpp_domain=xmpp.example.com \
    -e letsencrypt_email=admin@example.com \
    -e "xmpp_password=$(openssl rand -base64 24)"
```

По завершении playbook выведет JID (`you@<домен-или-onion>`). Onion-адрес также
можно посмотреть на сервере: `cat /var/lib/tor/xmpp/hostname`.

## После установки

Включите **OMEMO** в клиенте (Conversations / Gajim / Monal) — сквозное шифрование
содержимого. Для режима `tor` настройте клиент на подключение через Tor (Orbot /
SOCKS5 `127.0.0.1:9050`).

## Основные переменные (`roles/xmpp/defaults/main.yml`)

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `xmpp_mode` | `tor` | `tor` \| `clearnet` |
| `xmpp_domain` | `""` | домен (clearnet); авто для tor |
| `xmpp_user` | `you` | имя пользователя |
| `xmpp_password` | — | **задать через vault / `-e`** |
| `xmpp_disable_federation` | `true` | выключить s2s |
| `xmpp_archive_expires_after` | `1w` | срок MAM (`0` — не хранить) |
| `ssh_port` | `22` | порт SSH для ufw |
| `letsencrypt_email` | `""` | e-mail для LE (clearnet) |
