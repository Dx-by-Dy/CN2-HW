# Защита: порядок показа и команды

Шпаргалка для показа лабораторной 4. Порядок такой: задача → чат (задание 1) → протокол
по схемам → посредник (задание 2) → Wireshark → замеры (задание 3) → TLS (задание 5). Все команды выполняются
из каталога `TLS/`, «T1», «T2», «T3» — отдельные терминалы.

1. [Подготовка](#0-подготовка)
2. [Задание 1: ключи, доверие, чат](#1-задание-1-ключи-доверие-чат)
3. [Протокол по схемам](#2-протокол-по-схемам)
4. [Задание 2, режим 1: дамп и порча кадров](#3-задание-2-режим-1-дамп-и-порча-кадров)
5. [Задание 2, режим 2: предупреждение о смене ключа](#4-задание-2-режим-2-предупреждение-о-смене-ключа)
6. [Wireshark и сверка с дампом M](#5-wireshark-и-сверка-с-дампом-m)
7. [Задание 3: замеры и профили](#6-задание-3-замеры-и-профили)
8. [Задание 5: TLS 1.3 через OpenSSL](#7-задание-5-tls-13-через-openssl)
9. [Что сказать в конце](#8-что-сказать-в-конце)

## 0. Подготовка

Сделать заранее, до начала показа:

```sh
cd TLS
cargo build --release
export SECURECHAT_PASSWORD=secret   # во всех терминалах; без него пароль спрашивается
rm -f keys/*.known                  # чистый старт: никто никого не знает

# если ключей ещё нет:
mkdir -p keys
target/release/keygen alice   keys/alice.key
target/release/keygen bob     keys/bob.key
target/release/keygen mallory keys/mallory.key
# для задания 5 — те же пользователи в стандартном формате (PKCS#8 PEM + X.509)
target/release/keygen alice   keys/alice.pem --format pem
target/release/keygen bob     keys/bob.pem   --format pem
```

`mallory` — ключ посредника M. Файл закрытого ключа устроен так: Argon2id → HKDF → AES-256-CTR +
HMAC-SHA-512 ([README: ключи пользователя](README.md#ключи-пользователя)).

## 1. Задание 1: ключи, доверие, чат

**Файл ключа защищён паролем.** При неверном пароле расшифровка не начинается,
не сходится имитовставка:

```sh
target/release/client 127.0.0.1 5000 -n alice -k keys/alice.key -p wrong
# [!] key file error: wrong password or corrupted private key file
```

**Первое соединение и TOFU** (как `known_hosts` в SSH):

```sh
# T1 — сервер bob
target/release/server 5000 -n bob -k keys/bob.key
# T2 — клиент alice
target/release/client 127.0.0.1 5000 -n alice -k keys/alice.key --kex x25519
```

- Обе стороны показывают отпечаток ключа собеседника и спрашивают `Trust this key?`. Ответить `yes`.
- Журнал показывает этапы: TCP, ClientHello/ServerHello, обмен ключами, подтверждение
  личности, `Secure session established`.
- Строки из T2 появляются в T1 и обратно. `/quit` в T2 закрывает сессию.
- Повторный запуск T2: вопроса уже нет, ключ совпал с сохранённым.
- Другие обмены ключами: `--kex mlkem768` (постквантовый), `--kex hybrid` (по умолчанию).

**Бонус: много клиентов и `/connect`.**

```sh
# T2 — снова alice, T3 — второй клиент
target/release/client 127.0.0.1 5000 -n alice   -k keys/alice.key
target/release/client 127.0.0.1 5000 -n mallory -k keys/mallory.key
# в T1:
/list
/to mallory hello
```

Чтобы показать подключение сервера к серверу, сначала закрыть клиент alice. Затем в T2
запустить `target/release/server 5001 -n alice -k keys/alice.key`, а в T1 выполнить
`/connect 127.0.0.1:5001`. Все команды сервера перечислены в
[README: команды сервера](README.md#команды-сервера).

## 2. Протокол по схемам

Здесь удобнее показывать README, а не терминал:

- [Архитектура](README.md#архитектура) — крейты и задачи;
- [Кадры](README.md#кадры) и [жизненный цикл соединения](README.md#жизненный-цикл-соединения);
- [Рукопожатие](README.md#рукопожатие) — диаграмма последовательности;
- [Выработка ключей](README.md#выработка-ключей) — H = SHA-512(ClientHello‖ServerHello)
  служит солью HKDF, у каждого направления свои ключи. Идентификатор сессии — Rc‖Rs;
- [Доверие к ключам](README.md#доверие-к-ключам) — TOFU;
- [Путь сообщения](README.md#путь-сообщения) — одно сообщение с четырёх точек зрения.

Тот же путь сообщения по шагам, со сверкой с настоящим кодом и атаками в конце:

```sh
cargo run --release -q --example trace_message -p common
```

Последний шаг — атаки: CTR без MAC позволяет сделать из `Bob` `Box`, а с MAC подделка,
повтор и перенос записи в другую сессию отклоняются
([README: взгляд атакующего](README.md#2-взгляд-атакующего)).

## 3. Задание 2, режим 1: дамп и порча кадров

Схема: A подключается к M (47502), M подключается к B (47501). Подробно режим описан в
[mitm/README: режим 1](mitm/README.md#режим-1-relay-дамп-и-правка-кадров).

```sh
# T1 — B
target/release/server 47501 -n bob -k keys/bob.key --bind 127.0.0.1
# T2 — M, спрашивает о каждом кадре
target/release/mitm --port 47502 --server 127.0.0.1:47501 relay
# T3 — A идёт к M, а не к B
target/release/client 127.0.0.1 47502 -n alice -k keys/alice.key --kex x25519
```

- На каждый кадр M выводит таблицу полей со смещениями и hex-дамп. Enter пересылает кадр без изменений.
- Кадры по порядку: `#1 c2s` ClientHello, `#1 s2c` ServerHello, `#2 c2s` и `#2 s2c` — записи Auth.
- Отправить строку из T3. Когда в T2 появится `#3 c2s Record Data`, ввести `flip ct+1`. У bob
  будет `MAC verification failed`, обе стороны разорвут соединение и напишут причину.
- Любой кадр рукопожатия ломается так же, например `flip kex` на `#1 c2s`. Почему ошибка
  именно MAC, а не подписи, объяснено в
  [таблице правок](mitm/README.md#что-ломается-на-какой-правке).
- Команда `?` выводит список действий: `d` — выбросить, `dup` — повторить, `set`/`xor`/`text` — правка байт.

## 4. Задание 2, режим 2: предупреждение о смене ключа

Перед этим alice и bob должны знать настоящие ключи друг друга, то есть сначала пройти
шаг 1 при чистом `keys/*.known`.

```sh
# T1 — B
target/release/server 47501 -n bob -k keys/bob.key --bind 127.0.0.1
# T2 — M со своим ключом
target/release/mitm --port 47502 --server 127.0.0.1:47501 decrypt -n mallory -k keys/mallory.key
# T3 — A
target/release/client 127.0.0.1 47502 -n alice -k keys/alice.key --kex x25519
```

Порядок ответов:

1. T1: bob видит `WARNING: the public key of 'alice' ... has CHANGED!` — ответить `yes`.
2. T2: M впервые видит bob — ответить `yes`.
3. T3: alice видит `has CHANGED` для bob. Ответ `no` → `peer 'bob' is not trusted`, соединение
   закрыто, атака раскрыта. Ответ `yes` → атака удалась: в T2 видны сообщения открытым текстом,
   их можно изменить (`text новое`).

Почему подмену видно, объяснено в
[mitm/README: режим 2](mitm/README.md#режим-2-decrypt-предупреждение-о-смене-ключа).
После ответа `yes` у alice сохранён ключ M под именем bob. Вернуть чистое состояние:
`rm -f keys/*.known`.

## 5. Wireshark и сверка с дампом M

Готовые захваты шести сценариев (три на своём протоколе, три на TLS) лежат в
[`mitm/dumps/`](mitm/dumps/). Правило сверки:
**смещение X в дампе M = байт 0x42 + X в «Packet Bytes»**, где 0x42 = Ethernet 14 + IPv4 20 +
TCP 32 ([подробно](mitm/README.md#как-найти-кадр-m-в-wireshark)).

```sh
wireshark mitm/dumps/relay.pcap &          # фильтр: tcp.stream eq 0 && tcp.len > 0
less mitm/dumps/relay.m.log                # дамп M
cat  mitm/dumps/relay.match.txt            # кадр M → номер пакета в Wireshark
cat  mitm/dumps/relay-tamper.match.txt     # No. 23 и No. 24 различаются одним байтом
cat  mitm/dumps/decrypt.match.txt          # в ServerHello на плече A↔M стоит ключ M
```

Что показать:

- `relay`: ClientHello в No. 4 и в дампе M `#1 c2s` — одни и те же байты. Таблица соответствия
  приведена в [mitm/README](mitm/README.md#соответствие-из-matchtxt).
- `relay-tamper`: принятый и отправленный кадр различаются ровно в том байте, который правил M.
- `decrypt`: шифртексты на двух плечах разные, длины одинаковые (n + 78), ключи в Hello подменены.

**То же для TLS.** Сценарии `tls-*` снимаются с `--tls`; рядом лежит `<name>.keys` — секреты
сессий, по которым захват расшифровывается (Wireshark: Preferences → Protocols → TLS, или
`tls_match.py`). Разбор — в [mitm/README](mitm/README.md#tls-захват-и-расшифровка-по-keylog).

```sh
cat mitm/dumps/tls-relay.match.txt          # записи TLS на входе и выходе M совпадают байт в байт
cat mitm/dumps/tls-relay-tamper.match.txt   # правка ClientHello → следующим кадром Alert
cat mitm/dumps/tls-decrypt.match.txt        # расшифровано: CN=bob с ключом M, 'secret for Bob'
```

Перезахват без sudo, около 25 с:

```sh
mitm/capture.sh
```

Ключи при этом создаются заново, поэтому байты и отпечатки в README перестанут совпадать.
Номера пакетов обычно остаются прежними.

## 6. Задание 3: замеры и профили

Методика описана в [bench/README: методика](bench/README.md#методика): один процесс,
5 прогонов после разогрева, среднее, выборочная дисперсия, отклонение, CV. Итоговые таблицы
лежат в [`bench/results/`](bench/results/).

```sh
# Лучший результат: поток 1 КиБ, 1 поток против 6 потоков криптографии.
# Около 460 тыс./с против 1,15 млн сообщений/с (~1,1 ГиБ/с).
target/release/bench stream --crypto-threads 1,6

# Полный набор: (а) соединения/с на трёх обменах ключами, (б) поток, круг, запись в памяти. ~30 с
target/release/bench

# (а) 12 клиентов параллельно: ~22 тыс. соединений/с на X25519
target/release/bench handshake --parallel 12 --count 3000

# время круга «сообщение — эхо» с однопоточным рантаймом, как у client: ~25 мкс
target/release/bench pingpong --workers 1
```

Что показать:

- [Сводная таблица](README.md#производительность) и
  [результаты по сетям](bench/README.md#результаты).
- Куда уходит время, по [flamegraph](bench/README.md#профилирование): поток упирается в
  HMAC-SHA-512 (84 %), пинг-понг — в ядро (`write` 49 %).

  ```sh
  xdg-open bench/profiles/stream.svg
  xdg-open bench/profiles/pingpong.svg
  ```

- [Почему 84 % на HMAC](README.md#почему-84--на-hmac-sha-512-три-независимых-подтверждения) и
  [параллельная криптография пачки](bench/README.md#параллельная-криптография-пачки) — почему
  она ускоряет одно соединение в 2,5 раза, но по умолчанию выключена.

## 7. Задание 5: TLS 1.3 через OpenSSL

Те же задания 1–3, но канал — стандартный TLS 1.3 (OpenSSL 3.5): флаг `--tls`. Описание и
соответствие требованиям — в [`tls/README.md`](tls/README.md#соответствие-заданию).

**Ключи в стандартном формате.** Их читает сам OpenSSL:

```sh
openssl asn1parse -in keys/alice.pem | head -12   # PBES2, scrypt, aes-256-cbc
openssl x509 -in keys/alice.pem.crt -noout -subject -issuer   # CN=alice, самоподписанный
```

**Чат поверх TLS.** Секреты сессий пишутся в файл для Wireshark:

```sh
# T1 — сервер bob
SSLKEYLOGFILE=/tmp/keys.log target/release/server 5000 -n bob -k keys/bob.pem --tls
# T2 — клиент alice, гибридный обмен X25519MLKEM768
target/release/client 127.0.0.1 5000 -n alice -k keys/alice.pem --tls --kex hybrid
```

Обратить внимание на этапы в выводе: `TLS handshake complete: TLSv1.3, cipher
TLS_AES_256_GCM_SHA384, key exchange group X25519MLKEM768`, сертификат собеседника и вопрос о
доверии (тот же TOFU, тот же файл `.known`), затем Ready и идентификатор сессии
`random_c ‖ random_s`. `/quit` закрывает сессию `close_notify`.

**Смена ключа и отказ.** В T2 снова alice, но с ключом другого формата, `keys/alice.key`:

```sh
target/release/client 127.0.0.1 5000 -n alice -k keys/alice.key --tls
```

Со своим файлом `.known` эта alice bob еще не знает, поэтому сначала подтверждает его ключ
(`yes`). У bob имя то же, а ключ другой, и он получает предупреждение `has CHANGED`. Ответ `no`
рвет соединение у обоих, и alice видит причину: `peer aborted the connection: peer 'alice' is
not trusted`.

**Стандартный клиент.** К серверу подключается `openssl s_client` с ключом alice. Сервер
проверяет его так же, как своего клиента:

```sh
openssl s_client -connect 127.0.0.1:5000 -cert keys/alice.pem.crt -key keys/alice.pem \
    -groups MLKEM768 -sigalgs ed25519 -brief
```

**Wireshark.** При захвате на `lo` без файла ключей открыты только ClientHello и ServerHello.
С `/tmp/keys.log` (Preferences → Protocols → TLS → (Pre)-Master-Secret log filename) видны
Certificate с `CN=alice`/`CN=bob` и кадры чата внутри записей:
`10 00000011 secret-message-42`.

**Замеры (задание 3 для TLS).** Около 30 с:

```sh
cargo run --release -p bench -- --protocol securechat,tls
```

Что сказать по [таблице](tls/README.md#производительность):

- Рукопожатие TLS в 2,2 раза медленнее (1444 против 3168 соединений/с на X25519). Главная
  статья — Ed25519 в OpenSSL (проверка подписи 74 мкс): в профиле подписи и проверки занимают
  206 мкс на рукопожатие против 89 мкс у ed25519-dalek. Еще примерно четверть — X.509 и машина
  состояний TLS. ML-KEM в OpenSSL почти бесплатен: на нем разрыв меньше.
- Поток TLS в 2,4 раза быстрее: 1,08 млн против 454 тыс. сообщений/с. Здесь AES-256-GCM на
  AES-NI (0,22 мкс на КиБ) вместо HMAC-SHA-512 (1,6 мкс), криптография — меньше 10 % профиля.
- Профили: `xdg-open bench/profiles/tls-handshake-x25519.svg`, сводка —
  [`summary-tls.md`](bench/profiles/summary-tls.md).

**Посредник поверх TLS (задание 2 для TLS).** Оба режима M работают с флагом
`--tls`. Быстрый сценарий без захвата и готовые захваты:

```sh
bash mitm/tls_demo.sh                        # быстрый прогон, без захвата
cat mitm/dumps/tls-decrypt.match.txt         # захват расшифрован: CN=bob с ключом M
```

**Интерактивный показ TLS relay** (аналог [раздела 3](#3-задание-2-режим-1-дамп-и-порча-кадров)):

```sh
# T1 — B
target/release/server 47501 -n bob -k keys/bob.pem --tls --bind 127.0.0.1
# T2 — M (записи TLS вместо кадров)
target/release/mitm --port 47502 --server 127.0.0.1:47501 --tls relay
# T3 — A
target/release/client 127.0.0.1 47502 -n alice -k keys/alice.pem --tls --kex x25519
```

- На каждую запись M показывает поля `type`, `ver`, `len`, `body` и hex-дамп. Открыты только
  `#1 c2s` ClientHello и `#1 s2c` ServerHello (`0x16 Handshake`), дальше ChangeCipherSpec
  и зашифрованные `ApplicationData`: сертификаты с именами M не видит.
- Ввести `flip body+10` на `#1 c2s` (ClientHello): рукопожатие срывается, у клиента
  `decryption failed or bad record mac`, у сервера алерт `bad record mac`. Причина та же, что
  у собственного протокола: ключи рукопожатия выводятся из хеша `ClientHello ‖ ServerHello`.

**Интерактивный показ TLS decrypt** (аналог [раздела 4](#4-задание-2-режим-2-предупреждение-о-смене-ключа)):

`alice.pem` и `bob.pem` уже знают друг друга после «Чата поверх TLS» выше:

```sh
# T1 — B
target/release/server 47501 -n bob -k keys/bob.pem --tls --bind 127.0.0.1
# T2 — M: --client-name обязателен (имя в TLS зашифровано)
target/release/mitm --port 47502 --server 127.0.0.1:47501 --tls \
    decrypt -n mallory -k keys/mallory.key --client-name alice --kex x25519
# T3 — A
target/release/client 127.0.0.1 47502 -n alice -k keys/alice.pem --tls --kex x25519
```

Порядок ответов тот же, что в [разделе 4](#4-задание-2-режим-2-предупреждение-о-смене-ключа):
T1 `yes`, T2 `yes`, T3 `yes`/`no`. Результат одинаковый: `yes` → M читает открытый
текст, `no` → `peer 'bob' is not trusted`. Отличие: M сначала соединяется с B (чтобы
узнать имя сервера из его сертификата), а потом принимает A. Если M уже видел bob в
разделе 4, в T2 будет не вопрос о новом ключе, а `has CHANGED`: у `bob.pem` другой ключ,
чем у `bob.key`. Ответ тот же, `yes`.

Что сказать ([mitm/README: TLS](mitm/README.md#tls-13-задание-5)):

- без доверенного центра сертификации TLS защищает от посредника ровно настолько,
  насколько пользователь проверяет ключ собеседника — то же, что у собственного протокола;
- в TLS имена зашифрованы после ServerHello, поэтому M не может подсмотреть имя клиента
  на проводе и задаёт его флагом `--client-name`;
- порча любого байта записи ломает тег AES-GCM так же, как HMAC-SHA-512 в
  собственном протоколе.

## 8. Что сказать в конце

- Сделаны задания 1–3 и бонусы: много клиентов и `/connect`, ML-KEM-768 и гибрид. Задание 5:
  задания 1–3 на TLS 1.3 через OpenSSL (чат, посредник M, замеры), хранение ключей обобщено
  (собственный формат и PKCS#8 PEM + X.509).
- Ограничения протокола: имена и открытые ключи передаются открыто, как сертификаты в TLS 1.2.
  Длина сообщения видна, потому что дополнения нет.
- Тесты: `cargo test --workspace --release` (рукопожатие, порча каждого сообщения и байта
  записи, посредник, TLS, форматы ключей). Список проверок — в [README: тесты](README.md#тесты).
