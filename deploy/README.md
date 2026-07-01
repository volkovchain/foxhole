# Развёртывание Foxhole за Tor

Демон `foxholed` слушает **только loopback** и публикуется как **Tor v3 hidden service**.
Владелец открывает onion-адрес в Tor Browser. Ниже — самодостаточная процедура для Linux.

> Модель угроз и её пределы — в [../docs/02-threat-model.md](../docs/02-threat-model.md).
> Главное: сервер доверенный (это машина владельца); защищаемся от сети, принуждения и
> изъятия выключенного/заблокированного сервера, **не** от изъятия в момент разблокировки.

> 🤖 **Автоматизированный путь (рекомендуется): Ansible.** Идемпотентное развёртывание +
> хардненг хостовой ОС (Debian/Ubuntu) под модель угроз — в [`ansible/`](./ansible/README.md):
> nftables default-deny, Tor-only SSH, systemd-песочница + AppArmor, swap/гибернация/core off,
> auditd, restore onion-ключей, пост-деплой self-check. Ручная процедура ниже остаётся как
> референс и для не-Debian систем.

## 1. Сборка и установка бинаря

```sh
go build -o foxholed ./cmd/foxholed
sudo install -m 0755 foxholed /usr/local/bin/foxholed
```

## 2. Пользователь и каталог данных

```sh
sudo useradd --system --home /var/lib/foxhole --shell /usr/sbin/nologin foxhole
sudo install -d -o foxhole -g foxhole -m 0700 /var/lib/foxhole
```

В `/var/lib/foxhole` лягут `keystore.bin` (обёрнутый DEK) и `vault.dat` (зашифрованные данные).

## 3. systemd

```sh
sudo install -m 0644 deploy/foxholed.service /etc/systemd/system/foxholed.service
sudo systemctl daemon-reload
sudo systemctl enable --now foxholed
journalctl -u foxholed -e        # должно быть «слушает http://127.0.0.1:8765 (loopback)»
```

## 4. Tor hidden service

Положите **ваши существующие onion-ключи** в `HiddenServiceDir`, чтобы сохранить адрес
(каталог `myshift…onion` в репозитории — это и есть имя хоста):

```sh
sudo install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor/foxhole
# hs_ed25519_secret_key, hs_ed25519_public_key, hostname → в /var/lib/tor/foxhole/
sudo chown -R debian-tor:debian-tor /var/lib/tor/foxhole
sudo chmod 0700 /var/lib/tor/foxhole
```

Добавьте конфиг из [`torrc.example`](./torrc.example) в `/etc/tor/torrc`, затем
`sudo systemctl restart tor`. Адрес — в `/var/lib/tor/foxhole/hostname`.

### 4.1 Авторизация клиента (сетевой второй фактор)

Без приватного ключа клиента onion **не отвечает** — знание адреса бесполезно.

```sh
# Сгенерировать пару x25519 (нужен openssl с поддержкой x25519):
openssl genpkey -algorithm x25519 -out /tmp/k.pem
PRIV=$(openssl pkey -in /tmp/k.pem        -outform DER | tail -c 32 | base32 | tr -d '=')
PUB=$( openssl pkey -in /tmp/k.pem -pubout -outform DER | tail -c 32 | base32 | tr -d '=')
shred -u /tmp/k.pem

# Сервер: разрешить этого клиента
echo "descriptor:x25519:$PUB" | sudo tee /var/lib/tor/foxhole/authorized_clients/owner.auth
sudo chown debian-tor:debian-tor /var/lib/tor/foxhole/authorized_clients/owner.auth
sudo systemctl restart tor

# Клиент (машина с Tor Browser / системным tor): приватный ключ.
# ONION — 56-символьное имя без «.onion».
echo "<ONION>:descriptor:x25519:$PRIV" > "<ClientOnionAuthDir>/foxhole.auth_private"
```

Для системного tor `ClientOnionAuthDir` задаётся в torrc клиента. Для Tor Browser приватный
ключ можно ввести при первом обращении к onion (всплывёт запрос авторизации).

## 5. Hardening хоста (важно для модели угроз)

- **Swap:** ключи держатся в `mlock`-памяти, но подстрахуйтесь — `sudo swapoff -a`
  (и уберите из `/etc/fstab`) **либо** используйте зашифрованный swap. Иначе секреты могут
  утечь в своп.
- **Гибернация/сон:** отключите — образ памяти попадает на диск:
  `sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target`.
- **FDE:** держите `/var/lib/foxhole` (и весь диск) на full-disk-encryption томе. Тогда
  даже остаточные блоки `keystore.bin` после crypto-erase зашифрованы ключом тома
  (см. [../docs/04-crypto-design.md](../docs/04-crypto-design.md) §6).
- **Бэкапы:** по умолчанию их **нет** — это осознанный выбор (бэкап пережил бы duress
  crypto-erase). Если делаете — понимаете риск; см. docs/04 §7.

## 6. Первый запуск

Откройте onion-адрес в Tor Browser → страница «Новый контур» → задайте **два разных**
пароля (вход и duress) → войдите паролём входа.

> ⚠️ Ввод **duress-пароля** необратимо уничтожает контур (crypto-erase) и подменяет его
> пустым под тем же паролём — без подтверждения. Это защита от принуждения, а не «корзина».

## 7. Проверка изоляции

```sh
sudo ss -ltnp | grep foxholed     # ТОЛЬКО 127.0.0.1:8765, никаких 0.0.0.0/::
```

Демон по умолчанию отказывается стартовать на не-loopback адресе.
