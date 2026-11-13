#!/bin/sh
# Перебор параметров стенда. Все замеры — в своём пустом netns: там нет правил
# файрвола хоста (nftables, conntrack), которые добавляют около 3 мкс к кругу.
# Стенд везде один: у клиента и сервера свои рантаймы (split), по половине
# логических ядер на каждый, если эксперимент не перебирает --workers.
#
# Сети (NETS, по умолчанию "mtu1500 mtu1500-nooff"):
#   lo64k          — MTU 65536, TSO/GSO/GRO включены (loopback по умолчанию);
#   lo64k-nooff    — MTU 65536, разгрузка выключена;
#   mtu1500        — MTU 1500 (MSS 1448), разгрузка включена: Ethernet с TSO/GRO;
#   mtu1500-nooff  — MTU 1500, разгрузка выключена: каждый сегмент проходит стек отдельно;
#   host           — loopback хоста как есть, с файрволом (только для сравнения).
# Эксперимент network перебирает все сети сам.
# Результаты: bench/results/<эксперимент>-<сеть>.txt (полный вывод bench).
#
# Эксперимент final — лучшая конфигурация на loopback хоста с работающим
# файрволом: самое близкое к боевым условиям, что есть без второй машины.
#
#   bench/sweep.sh [baseline] [network] [runtime] [batch] [read_buffer] [burst_gap] [queue]
#                  [crypto] [final]
#   (без аргументов — все эксперименты)
set -eu
cd "$(dirname "$0")/.."
cargo build --release -p bench
B=$PWD/target/release/bench
OUT=bench/results
mkdir -p "$OUT"
NETS=${NETS:-mtu1500 mtu1500-nooff}

# Выполнить bench в сети $1, вывод в $OUT/$2-$1.txt.
on() {
    net=$1
    name=$2
    shift 2
    echo "== $name ($net): $*"
    case $net in
        lo64k) set -- 65536 offload "$@" ;;
        lo64k-nooff) set -- 65536 no-offload "$@" ;;
        mtu1500) set -- 1500 offload "$@" ;;
        mtu1500-nooff) set -- 1500 no-offload "$@" ;;
        host)
            { echo "Network: host loopback (firewall active)"; "$B" "$@"; } >"$OUT/$name-$net.txt"
            return
            ;;
        *) echo "unknown network '$net'" >&2; exit 2 ;;
    esac
    mtu=$1
    offload=$2
    shift 2
    bench/netns.sh "$mtu" "$offload" -- "$B" "$@" >"$OUT/$name-$net.txt"
}

# Выполнить bench во всех сетях из NETS.
run() {
    for net in $NETS; do
        on "$net" "$@"
    done
}

# Сводка задания 3: все замеры по умолчанию и параллельные рукопожатия.
baseline() {
    run baseline-all all
    run baseline-parallel handshake --parallel 12 --count 3000
}

# Влияние MTU, разгрузки и файрвола: каждая переменная меняется по отдельности.
network() {
    for net in host lo64k lo64k-nooff mtu1500 mtu1500-nooff; do
        on "$net" net-stream-64 stream --size 64 --count 1000000
        on "$net" net-stream-1k stream --size 1024
        on "$net" net-stream-16k stream --size 16384 --count 50000
        on "$net" net-pingpong pingpong --workers 1,6
        on "$net" net-handshake handshake --suite x25519 --parallel 12 --count 3000
    done
}

runtime() {
    grid="--workers 1,2,4,6"
    run runtime-stream stream $grid
    run runtime-pingpong pingpong $grid
    run runtime-handshake handshake --suite x25519 --parallel 12 --count 3000 $grid
}

batch() {
    grid="--batch 4K,8K,16K,32K,64K,128K,256K"
    run batch-stream-64 stream --size 64 --count 1000000 $grid
    run batch-stream-1k stream --size 1024 $grid
    run batch-stream-16k stream --size 16384 --count 50000 $grid
}

read_buffer() {
    grid="--read-buffer 4K,8K,16K,32K,64K,128K,256K"
    run read-stream-64 stream --size 64 --count 1000000 $grid
    run read-stream-1k stream --size 1024 $grid
    run read-stream-16k stream --size 16384 --count 50000 $grid
}

# Порог пачки: при 0 пачек не бывает (всё быстрым путём), при большом пороге
# одиночные сообщения пинг-понга тоже считаются пачкой и идут через очередь.
burst_gap() {
    grid="--workers 1,6 --burst-gap 0,1,2,5,10,20,50,100"
    run gap-stream stream $grid
    run gap-pingpong pingpong $grid
}

queue() {
    grid="--queue 16,64,256,1024,4096"
    run queue-stream-64 stream --size 64 --count 1000000 $grid
    run queue-stream-1k stream --size 1024 $grid
}

# Параллельная криптография пачки (--crypto-threads; при нескольких потоках пачка
# и буфер чтения 512K, очередь 1024): одно соединение, размер пачки и очередь
# при 6 потоках, задержка, однопоточные рантаймы и нагрузка — 6 и 12 одновременных
# потоков сообщений (все ядра заняты) и параллельные рукопожатия.
crypto() {
    grid="--crypto-threads 1,2,4,6,8,12"
    run crypto-stream-64 stream --size 64 --count 3000000 $grid
    run crypto-stream-1k stream --size 1024 --count 1000000 $grid
    run crypto-stream-16k stream --size 16384 --count 100000 $grid
    run crypto-stream-1k-ct stream --size 1024 --count 1000000 --workers 1 --crypto-threads 1,2,4,6
    run crypto-batch-1k stream --size 1024 --count 1000000 --crypto-threads 6 \
        --batch 64K,256K,512K,1M --read-buffer 64K,512K,1M
    run crypto-queue-64 stream --size 64 --count 3000000 --crypto-threads 6 --queue 256,1024,4096
    run crypto-pingpong pingpong --workers 1,6 --crypto-threads 1,6
    grid="--crypto-threads 1,2,4,6"
    run crypto-load6-1k stream --size 1024 --count 2000000 --parallel 6 $grid
    run crypto-load12-1k stream --size 1024 --count 3000000 --parallel 12 $grid
    run crypto-handshake handshake --suite x25519 --parallel 12 --count 3000 --crypto-threads 1,6
}

# Лучшая конфигурация (параметры по умолчанию) с файрволом хоста. Задержка — и
# с однопоточным рантаймом, как у программы client.
final() {
    on host final-all all
    on host final-parallel handshake --parallel 12 --count 3000
    on host final-pingpong pingpong --workers 1,6
    # Параллельная криптография на итоговом стенде: по умолчанию для 6 потоков
    # (пачка 512K) и с прежними пачкой, буфером и очередью — для сводки по этапам.
    on host final-crypto stream --count 1000000 --crypto-threads 1,6
    on host final-crypto-64k stream --count 1000000 --crypto-threads 6 \
        --batch 64K --read-buffer 64K --queue 256
}

[ $# -eq 0 ] && set -- baseline network runtime batch read_buffer burst_gap queue crypto final
for experiment in "$@"; do
    "$experiment"
done
