#!/bin/sh
# Перебор параметров стенда на двух сетях:
#   lo64k   — loopback с MTU 65536 и включёнными TSO/GSO/GRO (как по умолчанию);
#   mtu1500 — loopback с MTU 1500 (MSS 1448) без разгрузки.
# Обе сети — в своём пустом netns: там нет правил файрвола хоста (nftables,
# conntrack), которые добавляют около 3 мкс к кругу, так что сравнение честное.
# Результаты: bench/results/<эксперимент>-<сеть>.txt (полный вывод bench).
#
#   bench/sweep.sh [runtime] [batch] [read_buffer] [burst_gap] [queue]
#   (без аргументов — все эксперименты)
set -eu
cd "$(dirname "$0")/.."
cargo build --release -p bench
B=$PWD/target/release/bench
OUT=bench/results
mkdir -p "$OUT"

run() {
    name=$1
    shift
    echo "== $name (lo64k): $*"
    bench/netns.sh 65536 offload "$B" "$@" >"$OUT/$name-lo64k.txt"
    echo "== $name (mtu1500): $*"
    bench/netns.sh 1500 no-offload "$B" "$@" >"$OUT/$name-mtu1500.txt"
}

runtime() {
    grid="--layout shared,split --workers 1,2,4,0"
    run runtime-stream stream $grid
    run runtime-pingpong pingpong $grid
    run runtime-handshake handshake --suite x25519 --parallel 12 --count 2000 $grid
}

batch() {
    grid="--layout split --workers 0 --batch 4K,8K,16K,32K,64K,128K,256K"
    run batch-stream-64 stream --size 64 --count 1000000 $grid
    run batch-stream-1k stream --size 1024 $grid
    run batch-stream-16k stream --size 16384 --count 50000 $grid
}

read_buffer() {
    grid="--layout split --workers 0 --read-buffer 4K,8K,16K,32K,64K,128K,256K"
    run read-stream-64 stream --size 64 --count 1000000 $grid
    run read-stream-1k stream --size 1024 $grid
    run read-stream-16k stream --size 16384 --count 50000 $grid
}

# Порог пачки: при 0 пачек не бывает (всё быстрым путём), при большом пороге
# одиночные сообщения пинг-понга тоже считаются пачкой и идут через очередь.
burst_gap() {
    grid="--layout split --workers 1,0 --burst-gap 0,1,2,5,10,20,50,100"
    run gap-stream stream $grid
    run gap-pingpong pingpong $grid
}

queue() {
    grid="--layout split --workers 0 --queue 16,64,256,1024,4096"
    run queue-stream-64 stream --size 64 --count 1000000 $grid
    run queue-stream-1k stream --size 1024 $grid
}

[ $# -eq 0 ] && set -- runtime batch read_buffer burst_gap queue
for experiment in "$@"; do
    "$experiment"
done
