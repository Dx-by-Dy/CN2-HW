#!/usr/bin/env bash
# Живая демонстрация посредника M поверх TLS 1.3 (задание 2 + задание 5), без
# захвата трафика. Два сценария на loopback с ключами alice/bob/mallory:
#   relay-tamper — M портит байт записи TLS, получатель отвечает bad_record_mac;
#   decrypt      — M завершает TLS с каждой стороной своим ключом; обе стороны
#                  видят предупреждение о смене ключа (CHANGED), после согласия
#                  M читает открытый текст.
# Запуск из каталога TLS:  bash mitm/tls_demo.sh
set -u

here="$(cd "$(dirname "$0")" && pwd)"
bin="$here/../target/release"
out="$(mktemp -d)"
keys="$out/keys"
fifos="$out/fifos"
mkdir -p "$keys" "$fifos"
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$out"' EXIT
trap '' PIPE

export SECURECHAT_PASSWORD=secret
B_PORT=47701
M_PORT=47702
KEX=x25519

for who in alice bob mallory; do
    "$bin/keygen" "$who" "$keys/$who.key" >/dev/null
done

say() { echo "$2" >&"$1" 2>/dev/null || true; }
pause() { sleep "${1:-0.5}"; }
reset_trust() { rm -f "$keys"/*.known; }

# Сервер bob (--tls), команды и ответы TOFU — через дескриптор 3.
start_server() {
    rm -f "$fifos/srv"; mkfifo "$fifos/srv"
    "$bin/server" "$B_PORT" -n bob -k "$keys/bob.key" --tls --bind 127.0.0.1 \
        <"$fifos/srv" >"$out/$1.server.log" 2>&1 &
    SERVER=$!
    exec 3>"$fifos/srv"
    pause
}

# Клиент alice (--tls) к порту $2, дескриптор 4.
start_client() {
    rm -f "$fifos/cli"; mkfifo "$fifos/cli"
    "$bin/client" -n alice -k "$keys/alice.key" --tls --kex "$KEX" 127.0.0.1 "$2" \
        <"$fifos/cli" >"$out/$1.client.log" 2>&1 &
    CLIENT=$!
    exec 4>"$fifos/cli"
    pause 1
}

finish() {
    say 4 "/quit"; pause
    say 3 "/quit"; pause
    exec 3>&- 4>&-
    wait "$CLIENT" 2>/dev/null || true
    kill "${MITM:-}" 2>/dev/null || true
    wait "$SERVER" 2>/dev/null || true
    wait "${MITM:-}" 2>/dev/null || true
    MITM=
}

echo "### Scenario 1: relay mode tampers with a TLS record (ClientHello)"
reset_trust
start_server relay
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --tls --auto \
    relay --dump-limit 0 --rule 'c2s:1:flip body+10' >"$out/relay.m.log" 2>&1 &
MITM=$!
pause
start_client relay "$M_PORT"
pause 1.5
finish
echo "  client result:"
grep -iE "handshake failed|bad record|decrypt error|session established" "$out/relay.client.log" | sed 's/^/    /'
echo "  M dumped these TLS records (type / detail):"
grep -iE "^\[relay\].*TLS " "$out/relay.m.log" | sed 's/^/    /' | head

echo
echo "### Scenario 2: decrypt mode — M terminates TLS with each side"
reset_trust
# Шаг 1: alice и bob знакомятся напрямую, запоминают настоящие ключи.
start_server decrypt-direct
start_client decrypt-direct "$B_PORT"
say 3 "yes"; pause; say 4 "yes"; pause 1
say 4 "direct hello"; pause
finish
echo "  after direct meeting: alice knows bob, bob knows alice"

# Шаг 2: alice идёт через M; M представляется bob'ом клиенту и alice'ой серверу.
start_server decrypt
: >"$keys/mallory.key.known"
rm -f "$fifos/m"; mkfifo "$fifos/m"
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --tls --auto \
    decrypt -n mallory -k "$keys/mallory.key" --client-name alice --kex "$KEX" \
    >"$out/decrypt.m.log" 2>&1 <"$fifos/m" &
MITM=$!
exec 5>"$fifos/m"
pause
start_client decrypt "$M_PORT"
# bob видит alice с ключом M (CHANGED); M впервые видит bob (TOFU);
# alice видит bob с ключом M (CHANGED). Все соглашаются, чтобы M увидел текст.
say 3 "yes"; pause; say 5 "yes"; pause; say 4 "yes"; pause 1
say 4 "secret for Bob"; pause
say 3 "secret for Alice"; pause
finish
exec 5>&-

echo "  alice's view of 'bob' (should warn CHANGED):"
grep -iE "CHANGED|impersonating|Secure session established" "$out/decrypt.client.log" | sed 's/^/    /'
echo "  bob's view of 'alice' (should warn CHANGED):"
grep -iE "CHANGED|impersonating" "$out/decrypt.server.log" | sed 's/^/    /'
echo "  plaintext M read while relaying:"
grep -iE "plaintext:" "$out/decrypt.m.log" | sed 's/^/    /'
echo
echo "Logs in: $out  (removed on exit)"
