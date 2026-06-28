#!/usr/bin/env bash
# testserver.sh — поднять ЖИВОЙ XMPP-сервер (ejabberd в контейнере) для интеграционных
# тестов транспорта (transport_integration_test.go, build-tag `integration`).
#
# Зачем: транспорт internal/chat/xmpp написан по API mellium, но протокольное поведение
# (STARTTLS, SASL, presence, маршрутизация 1:1) проверяется только против настоящего сервера.
# Этот скрипт даёт такой сервер локально, без внешних аккаунтов и без Tor.
#
# Использование:
#   eval "$(./internal/chat/xmpp/testserver.sh up)"     # поднять + экспортировать FOXHOLE_XMPP_*
#   go test -tags integration -race -count=1 ./internal/chat/xmpp/
#   ./internal/chat/xmpp/testserver.sh down              # остановить и удалить контейнер
#
# Требования: docker (без sudo). На Fedora bind-mount сертификата идёт с меткой SELinux :Z.
set -euo pipefail

NAME="foxhole-xmpp-test"
IMAGE="ejabberd/ecs"
DOMAIN="localhost"
HOSTPORT="127.0.0.1:5222"
USER_A="alice"; PASS_A="s3cret-alice"
USER_B="bob";   PASS_B="s3cret-bob"
# Отдельная пара для OTR-тестов — чтобы пакеты xmpp и otr можно было гонять параллельно
# без пересечения сообщений на общем сервере.
USER_C="otra";  PASS_C="s3cret-otra"
USER_D="otrb";  PASS_D="s3cret-otrb"
# Ещё пара — для roster-тестов (меняют подписки), чтобы не задевать остальные.
USER_E="rosa";  PASS_E="s3cret-rosa"
USER_F="rosb";  PASS_F="s3cret-rosb"
# И пара для MUC-тестов (групповые чаты).
USER_G="muca";  PASS_G="s3cret-muca"
USER_H="mucb";  PASS_H="s3cret-mucb"
# Доменная часть MUC-сервиса ejabberd по умолчанию: conference.<DOMAIN>.
MUC_DOMAIN="conference.localhost"
CERTDIR="${TMPDIR:-/tmp}/foxhole-xmpp-test-certs"

log() { echo "[testserver] $*" >&2; }

gen_cert() {
  mkdir -p "$CERTDIR"
  if [[ -f "$CERTDIR/localhost.crt" && -f "$CERTDIR/server.pem" ]]; then return; fi
  log "генерирую самоподписанный сертификат для $DOMAIN (SAN: DNS:$DOMAIN,IP:127.0.0.1)"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$CERTDIR/localhost.key" -out "$CERTDIR/localhost.crt" \
    -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN,IP:127.0.0.1" \
    -days 30 2>/dev/null
  cat "$CERTDIR/localhost.key" "$CERTDIR/localhost.crt" > "$CERTDIR/server.pem"
  chmod 644 "$CERTDIR"/*.pem "$CERTDIR"/*.crt "$CERTDIR"/*.key
}

up() {
  gen_cert
  if docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
    log "контейнер $NAME уже запущен"
  else
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    log "запускаю $IMAGE как $NAME на $HOSTPORT"
    docker run -d --name "$NAME" \
      -p "${HOSTPORT}:5222" \
      -v "$CERTDIR/server.pem":/home/ejabberd/conf/server.pem:ro,Z \
      "$IMAGE" >/dev/null
    log "ожидаю готовности ejabberd..."
    for i in $(seq 1 60); do
      if docker exec "$NAME" ejabberdctl status 2>/dev/null | grep -q "is started"; then break; fi
      if ! docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
        log "контейнер упал:"; docker logs "$NAME" >&2; exit 1
      fi
      sleep 2
    done
    log "ejabberd готов; регистрирую пользователей"
    docker exec "$NAME" ejabberdctl register "$USER_A" "$DOMAIN" "$PASS_A" >&2 2>&1 || true
    docker exec "$NAME" ejabberdctl register "$USER_B" "$DOMAIN" "$PASS_B" >&2 2>&1 || true
    docker exec "$NAME" ejabberdctl register "$USER_C" "$DOMAIN" "$PASS_C" >&2 2>&1 || true
    docker exec "$NAME" ejabberdctl register "$USER_D" "$DOMAIN" "$PASS_D" >&2 2>&1 || true
    docker exec "$NAME" ejabberdctl register "$USER_E" "$DOMAIN" "$PASS_E" >&2 2>&1 || true
    docker exec "$NAME" ejabberdctl register "$USER_F" "$DOMAIN" "$PASS_F" >&2 2>&1 || true
    docker exec "$NAME" ejabberdctl register "$USER_G" "$DOMAIN" "$PASS_G" >&2 2>&1 || true
    docker exec "$NAME" ejabberdctl register "$USER_H" "$DOMAIN" "$PASS_H" >&2 2>&1 || true
  fi
  # stdout — только переменные для eval:
  cat <<EOF
export FOXHOLE_XMPP_ADDR=$HOSTPORT
export FOXHOLE_XMPP_DOMAIN=$DOMAIN
export FOXHOLE_XMPP_CACERT=$CERTDIR/localhost.crt
export FOXHOLE_XMPP_USER_A=$USER_A
export FOXHOLE_XMPP_PASS_A=$PASS_A
export FOXHOLE_XMPP_USER_B=$USER_B
export FOXHOLE_XMPP_PASS_B=$PASS_B
export FOXHOLE_XMPP_OTR_USER_A=$USER_C
export FOXHOLE_XMPP_OTR_PASS_A=$PASS_C
export FOXHOLE_XMPP_OTR_USER_B=$USER_D
export FOXHOLE_XMPP_OTR_PASS_B=$PASS_D
export FOXHOLE_XMPP_ROS_USER_A=$USER_E
export FOXHOLE_XMPP_ROS_PASS_A=$PASS_E
export FOXHOLE_XMPP_ROS_USER_B=$USER_F
export FOXHOLE_XMPP_ROS_PASS_B=$PASS_F
export FOXHOLE_XMPP_MUC_USER_A=$USER_G
export FOXHOLE_XMPP_MUC_PASS_A=$PASS_G
export FOXHOLE_XMPP_MUC_USER_B=$USER_H
export FOXHOLE_XMPP_MUC_PASS_B=$PASS_H
export FOXHOLE_XMPP_MUC_DOMAIN=$MUC_DOMAIN
EOF
}

down() {
  log "останавливаю и удаляю $NAME"
  docker rm -f "$NAME" >/dev/null 2>&1 || true
}

case "${1:-up}" in
  up)   up ;;
  down) down ;;
  *) echo "usage: $0 {up|down}" >&2; exit 2 ;;
esac
