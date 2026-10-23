# Foxhole на сервере lifebackend

Развёртывание: 2026-10-23, Ubuntu 24.04, `lifebackend@85.137.95.114`.
Сценарий: `shared-host.yml`, инвентори: `inventory/hosts-lifebackend.yml`.

## Доступ владельца

В Tor Browser открыть:

```text
http://myshiftgg43ckmg2szoutdr5t3lyr7zf7bnjns427lzxn4rrybssusid.onion/
```

Client-auth находится **на машине владельца** в
`deploy/ansible/out/lifebackend/foxhole.auth_private` (каталог 0700, файл 0600, исключён из Git).
Для запроса авторизации Tor Browser нужен последний компонент строки после `:`, то есть
52-символьный приватный ключ. Файл целиком предназначен для `ClientOnionAuthDir` системного Tor.
Не публиковать и не пересылать ключ в чат.

Контур намеренно не инициализирован: владелец задаёт пароль входа и отдельный duress-пароль
на странице «Новый контур». Duress-пароль уничтожает реальные данные, это не второй пароль входа.
XMPP-аккаунт затем настраивается в UI. Кошельки остаются с безопасными offline/opt-in дефолтами.

## Фактическая конфигурация

- `foxholed.service`: отдельный пользователь `foxhole`, данные `/var/lib/foxhole` (0700),
  listener `127.0.0.1:8765`, XMPP через Tor SOCKS `127.0.0.1:9050`, idle-lock 15 минут.
- Сохранён существующий onion-адрес; client-auth включён, приватная часть только на контроллере.
- Systemd: запрет внешнего egress, `LimitCORE=0`, `LimitMEMLOCK=infinity`, ограничение syscall,
  read-only система, отдельный `/tmp`; AppArmor enforcing.
- Swap выключен, zram service и sleep/hibernate targets замаскированы; NTP синхронизирован.
- **Без LUKS по явному разрешению владельца.** Контур шифруется самим Foxhole; дополнительной
  защиты диска и onion-ключей через LUKS нет.
- Nginx, PostgreSQL, landing, learning-runner, firewall, DNS и SSH не перенастраивались.
- BTC/XMR-ноды не установлены; денежные операции BTC/XMR этим развёртыванием не проверены.
- Приватный Jabber ejabberd 26.09: `127.0.0.1:5222`, отдельный onion с client-auth,
  STARTTLS обязателен, CA закреплён в `/etc/foxhole/jabber-ca.pem`. Нет федерации,
  открытой регистрации, MAM, offline queue или истории MUC; создание аккаунтов через администратора.
  Erlang distribution ограничен `127.0.0.1:5210`, исходящая сеть ejabberd — только loopback.

## Подключение Jabber

2026-10-23 адрес заменён по просьбе владельца на новый с префиксом **`jab`**.
Прежний `bcso…onion` больше не публикуется. Пароль `fox` сохранён; для отдельного клиента
нужно заменить JID, Tor client-auth файл и доверенный сертификат на актуальные из `out/lifebackend/`.
Веб-адрес Foxhole остался прежним.

На новом адресе проверены вход `fox` с прежним паролем, подключение из HTTP UI,
отказ Tor-клиенту без ключа и HTTP 200 веб-интерфейса на прежнем onion.
Повторный полный integration-прогон на `jab…` встретил сетевые таймауты подключения
в 15 секунд и таймаут OTR handshake; этот прогон не зелёный. SMP и self-notify прошли,
но заметно медленнее. Первоначальный успешный полный прогон ниже относится к прежнему адресу.
Отдельная проверка OTR с лимитом ожидания 60 секунд прошла: handshake занял **12,334 секунды**,
зашифрованные сообщения доставлены в обе стороны. На новом адресе также повторно подтверждены
доставка онлайн-сообщения и отсутствие доставки сообщения, отправленного офлайн-получателю.

После создания своего контура открыть **Настройки → XMPP**, добавить и подключить:

```text
JID: fox@jabo65eqsz7ft7dbwwo5jjkbi6ytwytfe7xfc3idjutsxlv2ylcm42qd.onion
Сервер: jabo65eqsz7ft7dbwwo5jjkbi6ytwytfe7xfc3idjutsxlv2ylcm42qd.onion
Порт: 5222
```

Пароль сгенерирован случайно и сохранён только зашифрованным в
`out/lifebackend/jabber-secrets.enc.json` (sops + ключ age владельца). Чтобы скопировать его
в буфер на машине владельца, из корня репозитория:

```sh
sops -d --extract '["owner_password"]' deploy/ansible/out/lifebackend/jabber-secrets.enc.json | wl-copy
```

Демону Foxhole уже настроены Tor client-auth и доверие CA. Для отдельного XMPP-клиента нужны
локальный Tor SOCKS, `out/lifebackend/jabber.auth_private` в `ClientOnionAuthDir` и доверие к
`out/lifebackend/jabber-ca.pem`. Проверку имени onion и STARTTLS не отключать.
Клиент должен поддерживать OTRv3 для переписки с Foxhole; OMEMO в Foxhole пока нет.

Без offline queue оба участника должны быть онлайн; история Foxhole остаётся в зашифрованном
контуре. Групповые комнаты `имя@conference.<домен Jabber>` не имеют E2E и не хранят серверную
историю. Приглашённым создаются отдельные аккаунты и отдельные Tor client-auth ключи;
ключ владельца и доступ к web-контуру им не передаются. Детали — [JABBER.md](JABBER.md).

После первой публикации onion возможна задержка появления Tor descriptor в сети. Во время
развёртывания первая попытка подключения превысила HTTP write timeout (30 секунд);
повторная после публикации успешно завершилась. В дополнительных проверках встречался
единичный обрыв XMPP handshake, повторный прогон прошёл. При таком обрыве обновить страницу чата:
проверить статус соединения и при необходимости повторить подключение.

## Проверки

- `gofmt`, `go build ./...`, `go vet ./...`, `go test -race -count=1 ./...` — успешно.
- Integration tests XMPP/OTR против временного ejabberd — успешно; контейнер удалён.
- При первоначальной установке integration tests `-race` через Tor → onion ejabberd 26.09: STARTTLS/SASL,
  обмен в обе стороны, неверный пароль, reconnect, roster, MUC, OTR/SMP и self-notify — успешно.
  Временные аккаунты удалены. HTTP UI → engine → серверный Tor → onion → pinned STARTTLS → SASL
  также прошёл в отдельном временном контуре под установленными systemd sandbox и AppArmor.
- Пароль реального аккаунта `fox` проверен через Tor и pinned TLS без вывода секрета.
- Синтетическое сообщение офлайн-получателю не пришло после его входа; новое сообщение
  онлайн-получателю доставилось. Серверная offline queue отключена и проверена вживую.
- Jabber недоступен независимому Tor без client-auth: SOCKS error 244. Публичные порты
  5222/5210/5269/5280/5443/4369 недоступны; STARTTLS обязателен, без pinned CA TLS отвергается.
- `ansible-lint`, syntax-check `shared-host.yml` и `jabber.yml` — успешно.
- Статический бинарь Go 1.26.6; SHA-256 на сервере совпал с локальной сборкой:
  `8a6af3e3d143428b9c6a8a2100e868ec6fa46c498627c4d32bcc75409a199918`.
- Через отдельный клиент Tor с client-auth: HTTP 200, страница «Новый контур».
- Через независимый Tor без ключа: SOCKS error 244 (0xF4), HTTP недоступен.
- Порты 8765 и 9050 недоступны снаружи; оба слушают только loopback.
- На сервере, в отдельном временном контуре под тем же systemd sandbox и AppArmor:
  setup, CSRF rejection, login, vault CRUD, отсутствие plaintext в `vault.dat`, ссылки,
  страницы vault/chat/wallet/settings, mlock, сохранность после рестарта, повторный вход и logout.
  Временный контур удалён; реальный не создавался.
- После исправления AppArmor-профиля повторный запуск и smoke не дали новых DENIED.
- Существующие сервисы активны; HTTPS для `chtoesli-school.ru`, `chtoeslicode.ru`,
  `chtoeslikids.ru` отвечает HTTP 200.

## Обновление

После проверки изменений собрать бинарь и применить этот же playbook:

```sh
deploy/ansible/scripts/build-foxholed.sh
cd deploy/ansible
ansible-playbook shared-host.yml -i inventory/hosts-lifebackend.yml --ask-become-pass
```

Исходные onion-ключи берутся из защищённого `~/onion-keys/`, в репозиторий не копируются.
Не применять `site.yml` к этому хосту: его общий hardening рассчитан на выделенный сервер.
После обновления повторить loopback/onion smoke и проверить ошибки AppArmor.

Сертификат Jabber действителен до **2029-01-25 05:24:29 UTC**. SHA-256 fingerprint:
`74:00:00:A4:B1:DC:6C:D5:37:44:A2:1B:B7:77:8C:73:9F:B5:5E:B5:E7:61:26:9C:D1:5B:71:86:3E:4A:ED:FB`.
