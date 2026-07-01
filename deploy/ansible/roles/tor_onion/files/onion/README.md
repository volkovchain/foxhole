# onion-ключи (ansible-vault-зашифрованы)

Сюда `scripts/import-onion-keys.sh` кладёт **зашифрованные ansible-vault** файлы:

- `hostname`
- `hs_ed25519_public_key`
- `hs_ed25519_secret_key`  ← приватный ключ onion-адреса

Эти файлы — ansible-vault-шифр (начинаются с `$ANSIBLE_VAULT;`), поэтому их безопасно
коммитить. При деплое `ansible.builtin.copy` авто-дешифрует их и кладёт в `HiddenServiceDir`.

**Плейнтекст-ключи сюда не кладём.** `.gitignore` дополнительно страхует от попадания
незашифрованного `hs_ed25519_secret_key` в git.

Если предпочитаете НОВЫЙ адрес — установите `onion_restore_keys: false`; тогда эти файлы
не нужны, Tor сгенерирует свежий onion при первом старте.
