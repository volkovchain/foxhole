#!/usr/bin/env bash
# Импорт onion-ключей в роль tor_onion с шифрованием через ansible-vault.
# Плейнтекст-ключи в репозиторий НЕ попадают: на выходе — только vault-шифр.
# Значения ключей НЕ печатаются.
#
# Использование:
#   scripts/import-onion-keys.sh [SRC_DIR]
# где SRC_DIR — каталог с hostname / hs_ed25519_public_key / hs_ed25519_secret_key.
# По умолчанию: ~/onion-keys/<addr>.onion (берётся единственный *.onion, если он один).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANSIBLE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
DEST_DIR="$ANSIBLE_DIR/roles/tor_onion/files/onion"

SRC_DIR="${1:-}"
if [ -z "$SRC_DIR" ]; then
  shopt -s nullglob
  candidates=("$HOME"/onion-keys/*.onion)
  if [ "${#candidates[@]}" -eq 1 ]; then
    SRC_DIR="${candidates[0]}"
  else
    echo "ОШИБКА: укажите SRC_DIR явно (в ~/onion-keys найдено ${#candidates[@]} каталогов)." >&2
    exit 1
  fi
fi

if ! command -v ansible-vault >/dev/null 2>&1; then
  echo "ОШИБКА: ansible-vault не найден." >&2
  exit 1
fi

files=(hostname hs_ed25519_public_key hs_ed25519_secret_key)
for f in "${files[@]}"; do
  if [ ! -f "$SRC_DIR/$f" ]; then
    echo "ОШИБКА: нет $SRC_DIR/$f" >&2
    exit 1
  fi
done

mkdir -p "$DEST_DIR"
echo "Источник : $SRC_DIR"
echo "Назначение: $DEST_DIR (ansible-vault-шифр)"
echo "Введите/подтвердите vault-пароль (тот же, что для прогона плейбука)."

for f in "${files[@]}"; do
  # Шифруем НАПРЯМУЮ из источника в назначение (--output): плейнтекст в DEST_DIR
  # не появляется ни на миг (нет окна между cp и encrypt).
  ansible-vault encrypt --output "$DEST_DIR/$f" "$SRC_DIR/$f" >/dev/null
  if head -c 15 "$DEST_DIR/$f" | grep -q '\$ANSIBLE_VAULT'; then
    echo "  зашифрован: $f"
  else
    echo "ОШИБКА: $f не зашифрован — удаляю во избежание утечки." >&2
    shred -u "$DEST_DIR/$f" 2>/dev/null || rm -f "$DEST_DIR/$f"
    exit 1
  fi
done

echo "Готово. Зашифрованные ключи можно коммитить. Плейнтекст в репозиторий не попал."
