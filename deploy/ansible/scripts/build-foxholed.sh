#!/usr/bin/env bash
# Воспроизводимая сборка статического бинаря foxholed НА БИЛДЕРЕ (вне сервера).
# Кладёт бинарь и его sha256 в roles/foxholed/files/ для доставки через Ansible.
#
#   CGO_ENABLED=0  → один статический бинарь, без зависимостей рантайма (меньше поверхности).
#   -trimpath      → убирает локальные пути (воспроизводимость).
#   -buildid=      → пустой build-id (воспроизводимость).
#
# Использование:  scripts/build-foxholed.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANSIBLE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANSIBLE_DIR/../.." && pwd)"
OUT_DIR="$ANSIBLE_DIR/roles/foxholed/files"
OUT_BIN="$OUT_DIR/foxholed"

if ! command -v go >/dev/null 2>&1; then
  echo "ОШИБКА: go не найден в PATH." >&2
  exit 1
fi

want="$(awk '/^go [0-9]/{print $2}' "$REPO_ROOT/go.mod")"
have="$(go env GOVERSION | sed 's/^go//')"
echo "go.mod требует: ${want:-?} · локально: ${have}"

mkdir -p "$OUT_DIR"
echo "Сборка foxholed (CGO_ENABLED=0, статический)…"
cd "$REPO_ROOT"
CGO_ENABLED=0 go build \
  -trimpath \
  -buildvcs=false \
  -ldflags='-s -w -buildid=' \
  -o "$OUT_BIN" \
  ./cmd/foxholed

# Проверка статичности.
if command -v file >/dev/null 2>&1; then
  file "$OUT_BIN" | grep -q 'statically linked' \
    && echo "OK: бинарь статический" \
    || { echo "ВНИМАНИЕ: бинарь НЕ статический — проверьте CGO_ENABLED=0" >&2; }
fi

# Контрольная сумма (формат sha256sum; basename → совместимо с `sha256sum -c`).
( cd "$OUT_DIR" && sha256sum "$(basename "$OUT_BIN")" > foxholed.sha256 )
echo "sha256: $(cut -d' ' -f1 "$OUT_DIR/foxholed.sha256")"
echo "Готово: $OUT_BIN (+ foxholed.sha256). Бинарь в git не коммитится (.gitignore)."
