# Foxhole — развёртывание и хардненг через Ansible

Идемпотентное, `ansible-lint`-чистое развёртывание Foxhole за Tor с хардненгом хостовой ОС
(Debian 12 / Ubuntu 24.04 LTS) под модель угроз [`../../docs/02-threat-model.md`](../../docs/02-threat-model.md).
Автоматизирует и **усиливает** ручную процедуру из [`../README.md`](../README.md).

> **Главный инвариант:** сервис достижим ТОЛЬКО как Tor v3 hidden service + client-auth.
> `foxholed` слушает только loopback; clearnet-листенера нет. DEK живёт в RAM → swap/гибернация/
> core-dumps off, mlock, короткий idle-lock. Duress = crypto-erase; бэкапов данных контура нет.

Приватный Jabber устанавливается отдельным `jabber.yml` после Foxhole: Tor-only,
закрытая регистрация, без федерации и хранения сообщений. См. [JABBER.md](JABBER.md).

## Что делает (роли)

| Роль | Назначение |
|------|-----------|
| `baseline_hardening` | sysctl, SSH (ключи/без-root/современные алгоритмы), swap+гибернация off, core dumps off, `/tmp` noexec, unattended security-upgrades, AppArmor enforcing, chrony(NTS), blacklist модулей, пиннинг DNS |
| `firewall` | nftables default-deny на вход; egress только то, что нужно Tor/apt/chrony; loopback; валидация ruleset перед применением |
| `tor_onion` | Tor из официального `deb.torproject.org`; hardened torrc (`Sandbox 1`, `NoExec 1`); restore onion-ключей; onion client-auth; **SSH onion** + client-auth |
| `foxholed` | сервис-юзер, **assert LUKS**, доставка статического бинаря (+sha256), расширенная systemd-песочница, AppArmor-профиль |
| `monero_node` (opt-in) | `monerod` + `monero-wallet-rpc` как отдельные захардненные сервисы; **egress только через Tor** (onion-only), RPC на loopback; assert LUKS; провенанс бинарников (GPG+sha256); AppArmor |
| `bitcoin_node` (opt-in) | `bitcoind`, egress только через Tor (`-onlynet=onion`); для BTC-бэкенда **neutrino НЕ нужен** — только путь «свой узел» |
| `audit_monitoring` | auditd (правила на секреты/конфиги), journald-хардненг, контроль MTA/телеметрии, AIDE (опц.), **пост-деплой self-check** (в т.ч. анти-leak нод) |

## Предусловия

**На билдере** (может быть этой же машиной): `go` той же версии, что в `go.mod`.

**На контроллере** (ваша машина): `ansible-core >= 2.15`, `openssl` (x25519), `base32`, и коллекции:

```sh
cd deploy/ansible
ansible-galaxy collection install -r requirements.yml
```

**На сервере** (bootstrap): свежий Debian 12 / Ubuntu 24.04, доступ по SSH-ключу под
непривилегированным пользователем с `sudo`, и **LUKS-том под `/var/lib/foxhole`** (или весь
диск) — роль `foxholed` упадёт без него (можно осознанно отключить `require_luks=false`).

## Порядок развёртывания

### 0. Собрать бинарь (на билдере, вне сервера)

```sh
deploy/ansible/scripts/build-foxholed.sh     # → roles/foxholed/files/foxholed (+ .sha256)
```

### 1. Импортировать onion-ключи (в vault)

```sh
deploy/ansible/scripts/import-onion-keys.sh   # шифрует ~/onion-keys/<addr>.onion/* через ansible-vault
# спросит vault-пароль; на выходе — только $ANSIBLE_VAULT-шифр, плейнтекст в git не попадёт
```

Не хотите сохранять адрес — поставьте `onion_restore_keys: false` (Tor сгенерирует новый).

### 2. Инвентори и переменные

- Отредактируйте `inventory/hosts.yml`: `ansible_host`, `ansible_user` (не root).
- Просмотрите `inventory/group_vars/all/main.yml` — безопасные дефолты задокументированы.
- (Опц.) секреты в vars: `cp inventory/group_vars/all/vault.yml.example vault.yml && ansible-vault encrypt vault.yml`.

### 3. Первый прогон (bootstrap по clearnet, SSH ещё открыт)

`lockdown_clearnet_ssh` по умолчанию `false` — поднимет SSH-onion, **не** закрывая clearnet.

```sh
ansible-playbook site.yml --ask-vault-pass --diff
```

### 4. Проверить доступ через SSH-onion

После прогона в `out/` на контроллере появятся приватные client-auth ключи:

- `out/foxhole.auth_private` → для Tor Browser (web-UI), вводится при первом обращении к onion;
- `out/ssh.auth_private` → положите в локальный Tor `ClientOnionAuthDir`, затем проверьте:

```sh
# системный tor: добавить строку из out/ssh.auth_private в ClientOnionAuthDir, перезапустить tor
ssh -o ProxyCommand='ncat --proxy 127.0.0.1:9050 --proxy-type socks5 %h %p' \
    <admin>@<ssh-onion-адрес>.onion
```

Адреса onion — в `out/*.auth_private` и в выводе плейбука. **Убедитесь, что вход через onion
работает, прежде чем закрывать clearnet.**

### 5. Lockdown (закрыть clearnet-SSH)

В `group_vars/all/main.yml` поставьте `lockdown_clearnet_ssh: true`, обновите `inventory/hosts.yml`
на onion-доступ (пример ProxyCommand — в комментариях файла) и прогоните снова:

```sh
ansible-playbook site.yml --ask-vault-pass --diff
```

Теперь sshd слушает только loopback и nftables не пускает clearnet-22. Доступ — только через Tor.

## Сервер с существующими приложениями

`site.yml` рассчитан на выделенный хост: он меняет firewall, SSH, DNS и общую политику ОС.
Для сервера, где уже работают другие приложения, используйте `shared-host.yml`:

```sh
ansible-playbook shared-host.yml -i inventory/hosts-lifebackend.yml --ask-become-pass
```

Этот сценарий устанавливает Tor и Foxhole с systemd-песочницей и AppArmor, отключает swap
и гибернацию, но не меняет nginx, PostgreSQL, SSH, DNS и firewall. На сервере должно хватать
RAM для существующей нагрузки без swap. SSH-onion и крипто-ноды в этом сценарии выключены.
Он предполагает, что системный Tor ещё не используется другими приложениями: роль управляет
`/etc/tor/torrc` целиком.

До запуска нужны собранный бинарь, onion-ключи и LUKS под
каталогами данных **и onion-ключей**. Проверка шифрования выполняется до установки пакетов.
Исключение `require_luks=false` допустимо только по явному решению владельца; по умолчанию
проверка включена. Пароли sudo/Vault вводятся локально в терминале, не в чат.
`onion_keys_source_dir` позволяет брать ключи из защищённого каталога контроллера напрямую:
инвентори `hosts-lifebackend.yml` использует существующий `~/onion-keys/myshift….onion`.
Для общего сценария с Vault-файлами выполните шаг 1 выше и добавьте `--ask-vault-pass`.

Client-auth для `hosts-lifebackend.yml` сохраняется в `out/lifebackend/`. HTTP-проверка в конце
плейбука подтверждает loopback и защитные заголовки; готовность публикации отдельно проверяется
через Tor с client-auth и без него. Первый контур создаёт владелец через Tor Browser.

## Крипто-ноды кошелька (опционально; prompts/08, 09)

Для горячих кошельков (раздел «Кошелёк» в UI) нужен источник данных о блокчейне. По умолчанию
роли нод **выключены** (`deploy_monero_node: false`, `deploy_bitcoin_node: false`).

- **XMR — нужна нода.** Включите `deploy_monero_node: true`. Роль поднимает `monerod` +
  `monero-wallet-rpc` как отдельные захардненные systemd-сервисы: egress `monerod` наружу — только
  через **выделенный Tor SocksPort** (stream isolation, `IsolateDestAddr`), RPC — на loopback;
  `monero-wallet-rpc` говорит лишь с `monerod` по loopback, а его драйвит `foxholed` (флаг
  `-monero-rpc` проставляется автоматически). Задайте `monero_network` (совпадает с сетью
  кошелька; старт — `stagenet`) и **реальные onion-пиры** в `monero_onion_peers` (без них monerod
  может ходить к DNS-сидам). Точные анти-leak-флаги сверяйте с офиц. гайдом getmonero «Tor».
- **BTC — ноды НЕ нужно** при бэкенде `neutrino` (дефолт): `foxholed` сам ходит к пирам через Tor
  SOCKS. Роль `bitcoin_node` (`deploy_bitcoin_node: true`) — только для пути «свой полный узел»
  (`bitcoind -onlynet=onion`, с `-blockfilterindex/-peerblockfilters` под neutrino). Флаги — по
  офиц. `doc/tor.md` Bitcoin Core.

**Диск:** `monerod` full ~сотни ГБ (pruned меньше — `monero_pruned: true`), `bitcoind` — тоже
большой (индекс фильтров добавляет). Data-dir нод обязаны лежать на **LUKS** (роль это ассертит).

**Бинарники (провенанс, ВНЕ сервера):** положите проверенные по GPG+sha256 бинарники в
`roles/monero_node/files/` и `roles/bitcoin_node/files/` (см. их `files/README.md`), запишите
`monero.sha256` / `bitcoin.sha256` — роли сверяют их при доставке (как `foxholed.sha256`).

**RPC-креды** (`monero-wallet-rpc --rpc-login`) — через Vault (`vault_monero_rpc_user/pass`,
см. `vault.yml.example`). Пусто = RPC без аутентификации (защита только loopback+firewall).
⚠ Заданный пароль виден в `ps`/юните root'у — компромисс single-owner.

**Анти-leak (весь смысл):** проверяйте ФАКТИЧЕСКИ, не только по конфигу — `sudo foxhole-selfcheck`
ассертит, что у нод нет прямых (не-loopback) TCP-соединений и нет UDP:53 (DNS); плюс тройная
защита: systemd `IPAddressAllow=localhost` (нода физически не откроет clearnet-сокет), nftables
`meta skuid <node> drop` (belt-and-suspenders), и egress-only-Tor флаги демона.

## Проверка

```sh
ansible-playbook site.yml --check --diff --ask-vault-pass   # dry-run, без изменений
ansible-playbook site.yml --tags verify --ask-vault-pass    # только self-check (assert'ы)
ssh ... <onion> 'sudo foxhole-selfcheck'                    # standalone-скрипт на сервере
```

Ручные проверки на сервере: `sudo ss -ltnp` (только 127.0.0.1:8765), `aa-status`,
`sudo nft list ruleset`, `swapon --show` (пусто), открыть onion в Tor Browser с client-auth.

## Чеклист хардненга ↔ модель угроз

- **Только Tor + client-auth, loopback-bind** — нет clearnet-поверхности (docs/02 §6).
- **swap/гибернация/core off, mlock** — DEK не утекает из RAM на диск (docs/02 §5.1, docs/04 §8).
- **LUKS (assert)** — изъятие выключенного сервера даёт только ciphertext (docs/02, docs/04 §6).
- **systemd-песочница + AppArmor** — сужение поверхности доверенного демона.
- **nftables default-deny + egress-allowlist** — наружу только Tor/обновления/время.
- **auditd на onion-ключ и keystore** — детект попыток доступа к секретам.
- **Tor-only SSH** — административная поверхность тоже за onion + client-auth.
- **Крипто-ноды egress-only-Tor** (если включены) — тройная защита от clearnet/DNS-leak: systemd
  `IPAddressAllow=localhost` + nftables owner-drop + onion-only флаги; проверяется self-check'ом (prompts/09).

## Заметки и компромиссы

- **AppArmor-профиль** ставится в `complain` (логирует, не ломает). Проверьте
  `journalctl -k | grep -i 'apparmor.*foxholed'` на DENIED, затем `foxholed_apparmor_enforce=true`.
- **`MemoryDenyWriteExecute=yes`** совместим со статическим Go (без JIT). Несовместимость —
  `foxholed_mdwe=false`.
- **`/tmp` noexec** изредка ломает редкие postinst-скрипты; при проблеме `harden_tmp=false`.
- **DNS**: при `firewall_strict_egress` egress на 53 пускается только к `dns_servers`; роль
  закрепляет их в systemd-resolved. Если резолвер иной — `firewall_dns_any=true`.
- **Параметры ядра** (`zswap.enabled=0`, `apparmor=1 security=apparmor`) ставятся через GRUB и
  требуют **перезагрузки** хоста для применения (плейбук не перезагружает сам). zram-своп
  маскируется. swap/гибернация и так off; mlock защищает DEK от любого свопа независимо.
- **`Sandbox 1` Tor** на некоторых ядрах мешает старту — тогда `tor_sandbox=false` (с обоснованием).
- **`PrivateUsers`** в юните намеренно НЕ включён — конфликтует с `CAP_IPC_LOCK`/mlock.
- **Бэкапов данных контура нет** (конфликт с duress crypto-erase, docs/04 §7). Onion-ключ —
  отдельная сущность; здесь восстанавливается из вашего vault-шифра.

## Секреты

- Единственный секрет под Ansible — приватный **onion-ключ** (vault-шифрованный файл в
  `roles/tor_onion/files/onion/`). XMPP-учётки вводятся в web-UI и живут под DEK — Ansible их не трогает.
- Приватные **client-auth** ключи генерируются и кладутся ТОЛЬКО на контроллер (`out/`, 0700) —
  на сервере хранится лишь публичная часть. `out/` не коммитится.
