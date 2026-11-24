#!/bin/bash
# Захват трафика A <-> M <-> B для сверки дампа M с Wireshark (задание 2).
#
#   mitm/capture.sh [outdir]          (по умолчанию mitm/dumps)
#
# Root не нужен: всё запускается в своём сетевом пространстве имён
# (unshare --user --net), там tcpdump слушает свой loopback. Сценарии:
#
#   relay         M в режиме 1 без правок: рукопожатие и сообщения в обе стороны.
#   relay-tamper  M в режиме 1 с правилом c2s:3:flip ct+1: порча первой записи Data.
#   decrypt       сначала alice знакомится с bob напрямую, затем идёт через M в
#                 режиме 2 и получает предупреждение о смене ключа bob.
#   tls-relay, tls-relay-tamper, tls-decrypt — то же поверх TLS 1.3 (флаг --tls
#                 у всех участников). У tls-relay-tamper портится байт ClientHello,
#                 и рукопожатие срывается.
#
# На каждый сценарий: <name>.pcap (открыть в Wireshark), <name>.m.log (вывод M),
# <name>.client.log, <name>.server.log и <name>.match.txt — сверка дампа M с
# пакетами захвата (wireshark_match.py для своего протокола, tls_match.py для TLS).
# Для сценариев TLS ещё <name>.keys — секреты сессий (NSS Key Log), которыми
# расшифровывается захват. Ключи создаются заново во временном каталоге, пароль
# фиктивный.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
out=$(realpath -m "${1:-$here/dumps}")
bin=$root/target/release

if [ -z "${CAPTURE_IN_NETNS:-}" ]; then
    (cd "$root" && cargo build --release -q -p common -p client -p server -p mitm)
    mkdir -p "$out"
    exec env CAPTURE_IN_NETNS=1 unshare --user --map-root-user --net "$0" "$out"
fi

ip link set lo up
export SECURECHAT_PASSWORD=capture
B_PORT=47501
M_PORT=47502
KEX=x25519
# Пусто для своего протокола, "--tls" для сценариев TLS. Добавляется всем трём
# участникам; для TLS ещё задаётся SSLKEYLOGFILE, чтобы захват расшифровывался.
TLS=""
keys=$(mktemp -d)
fifos=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$keys" "$fifos"' EXIT

for who in alice bob mallory; do
    "$bin/keygen" "$who" "$keys/$who.key" >/dev/null
done

# Запись в FIFO участника; участник мог уже закрыться (например, после порчи кадра).
trap '' PIPE
say() { echo "$2" >&"$1" 2>/dev/null || true; }

# Задержки с запасом на Argon2id при загрузке ключа и на вывод вопросов TOFU.
pause() { sleep "${1:-0.4}"; }

start_capture() {
    tcpdump -Z root -i lo -U -s 0 -w "$out/$1.pcap" \
        "tcp port $B_PORT or tcp port $M_PORT" 2>/dev/null &
    TCPDUMP=$!
    pause 0.5
}

stop_capture() {
    pause 0.3
    kill "$TCPDUMP"
    wait "$TCPDUMP" 2>/dev/null || true
}

# Сервер bob читает команды и ответы TOFU из FIFO (дескриптор 3).
start_server() {
    rm -f "$fifos/srv"
    mkfifo "$fifos/srv"
    "$bin/server" "$B_PORT" -n bob -k "$keys/bob.key" --bind 127.0.0.1 $TLS \
        <"$fifos/srv" >"$out/$1.server.log" 2>&1 &
    SERVER=$!
    exec 3>"$fifos/srv"
    pause
}

# Клиент alice к порту $2 (дескриптор 4).
start_client() {
    rm -f "$fifos/cli"
    mkfifo "$fifos/cli"
    "$bin/client" -n alice -k "$keys/alice.key" --kex "$KEX" $TLS 127.0.0.1 "$2" \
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

reset_trust() { rm -f "$keys"/*.known; }

# --- Режим 1 без правок.
reset_trust
start_capture relay
start_server relay
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --auto \
    relay --dump-limit 0 >"$out/relay.m.log" 2>&1 &
MITM=$!
pause
start_client relay "$M_PORT"
say 3 "yes"; pause; say 4 "yes"; pause 0.8
say 4 "Hello, Bob!"; pause
say 3 "Hi, Alice!"; pause
say 4 "second message"; pause
finish
stop_capture

# --- Режим 1, порча шифртекста первой записи Data от клиента.
reset_trust
start_capture relay-tamper
start_server relay-tamper
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --auto \
    relay --dump-limit 0 --rule 'c2s:3:flip ct+1' >"$out/relay-tamper.m.log" 2>&1 &
MITM=$!
pause
start_client relay-tamper "$M_PORT"
say 3 "yes"; pause; say 4 "yes"; pause 0.8
say 4 "Hello, Bob!"; pause
finish
stop_capture

# --- Режим 2: знакомство напрямую, затем через M.
reset_trust
start_capture decrypt
start_server decrypt-direct
start_client decrypt-direct "$B_PORT"
say 3 "yes"; pause; say 4 "yes"; pause 0.8
say 4 "direct hello"; pause
finish

start_server decrypt
: >"$keys/mallory.key.known"
rm -f "$fifos/m"
mkfifo "$fifos/m"
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --auto \
    decrypt -n mallory -k "$keys/mallory.key" <"$fifos/m" >"$out/decrypt.m.log" 2>&1 &
MITM=$!
exec 5>"$fifos/m"
pause
start_client decrypt "$M_PORT"
# bob видит alice с ключом M: CHANGED. M впервые видит bob: TOFU.
# alice видит bob с ключом M: CHANGED. Все соглашаются, чтобы M увидел текст.
say 3 "yes"; pause; say 5 "yes"; pause; say 4 "yes"; pause 0.8
say 4 "secret for Bob"; pause
say 3 "secret for Alice"; pause
finish
exec 5>&-
stop_capture

# ======================= Те же сценарии поверх TLS 1.3 =======================
# Все три участника с --tls; секреты сессий пишутся в $out/<name>.keys (формат
# NSS Key Log), чтобы захват расшифровывался в Wireshark и tls_match.py.
TLS="--tls"

# --- TLS, режим 1 без правок.
reset_trust
export SSLKEYLOGFILE="$out/tls-relay.keys"; : >"$SSLKEYLOGFILE"
start_capture tls-relay
start_server tls-relay
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --tls --auto \
    relay --dump-limit 0 >"$out/tls-relay.m.log" 2>&1 &
MITM=$!
pause
start_client tls-relay "$M_PORT"
say 3 "yes"; pause; say 4 "yes"; pause 0.8
say 4 "Hello, Bob!"; pause
say 3 "Hi, Alice!"; pause
finish
stop_capture

# --- TLS, режим 1, порча байта ClientHello: рукопожатие срывается.
reset_trust
export SSLKEYLOGFILE="$out/tls-relay-tamper.keys"; : >"$SSLKEYLOGFILE"
start_capture tls-relay-tamper
start_server tls-relay-tamper
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --tls --auto \
    relay --dump-limit 0 --rule 'c2s:1:flip body+10' >"$out/tls-relay-tamper.m.log" 2>&1 &
MITM=$!
pause
start_client tls-relay-tamper "$M_PORT"
say 3 "yes"; pause; say 4 "yes"; pause 0.8
finish
stop_capture

# --- TLS, режим 2: знакомство напрямую, затем через M.
reset_trust
export SSLKEYLOGFILE="$out/tls-decrypt.keys"; : >"$SSLKEYLOGFILE"
start_capture tls-decrypt
start_server tls-decrypt-direct
start_client tls-decrypt-direct "$B_PORT"
say 3 "yes"; pause; say 4 "yes"; pause 0.8
say 4 "direct hello"; pause
finish

start_server tls-decrypt
: >"$keys/mallory.key.known"
rm -f "$fifos/m"
mkfifo "$fifos/m"
"$bin/mitm" --port "$M_PORT" --server "127.0.0.1:$B_PORT" --tls --auto \
    decrypt -n mallory -k "$keys/mallory.key" --client-name alice --kex "$KEX" \
    <"$fifos/m" >"$out/tls-decrypt.m.log" 2>&1 &
MITM=$!
exec 5>"$fifos/m"
pause
start_client tls-decrypt "$M_PORT"
say 3 "yes"; pause; say 5 "yes"; pause; say 4 "yes"; pause 0.8
say 4 "secret for Bob"; pause
say 3 "secret for Alice"; pause
finish
exec 5>&-
stop_capture
unset SSLKEYLOGFILE

# Сверка дампа M с захватом: <name>.match.txt.
status=0
for name in relay relay-tamper decrypt; do
    python3 -I "$here/wireshark_match.py" --server-port "$B_PORT" --mitm-port "$M_PORT" \
        "$out/$name.pcap" "$out/$name.m.log" >"$out/$name.match.txt" || status=1
    echo "$name: $(tail -n 1 "$out/$name.match.txt")"
done
# Записи TLS: сверка дампа M, расшифровка захвата по keylog (tls_match.py).
for name in tls-relay tls-relay-tamper tls-decrypt; do
    python3 -I "$here/tls_match.py" --server-port "$B_PORT" --mitm-port "$M_PORT" \
        --keylog "$out/$name.keys" "$out/$name.pcap" "$out/$name.m.log" \
        >"$out/$name.match.txt" || status=1
    echo "$name: $(tail -n 1 "$out/$name.match.txt")"
done
echo "Files are in $out"
exit $status
