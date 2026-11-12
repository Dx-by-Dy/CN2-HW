#!/bin/sh
# Запуск команды в отдельном сетевом пространстве имён с заданным MTU loopback.
# Root не нужен: пространство имён пользователя даёт CAP_NET_ADMIN внутри него.
#
#   bench/netns.sh <mtu> [offload|no-offload] [--] command [args...]
#
# no-offload выключает TSO/GSO/GRO: каждый сегмент MSS проходит стек отдельно,
# как у сетевой карты без аппаратной разгрузки. MTU 1500 даёт MSS 1448
# (1500 - 20 IP - 20 TCP - 12 метка времени). Первой строкой вывода печатается
# описание сети, чтобы файл результатов говорил сам за себя.
set -eu
if [ $# -lt 2 ]; then
    echo "usage: $0 <mtu> [offload|no-offload] [--] command [args...]" >&2
    exit 2
fi
mtu=$1
shift
offload=on
case "$1" in
    offload) shift ;;
    no-offload) offload=off; shift ;;
esac
[ "${1:-}" = "--" ] && shift
exec unshare --user --map-root-user --net sh -c '
    ip link set lo mtu "$0" up
    ethtool -K lo tso "$1" gso "$1" gro "$1" >/dev/null
    echo "Network: netns loopback, MTU $0, TSO/GSO/GRO $1"
    shift
    exec "$@"' "$mtu" "$offload" "$@"
