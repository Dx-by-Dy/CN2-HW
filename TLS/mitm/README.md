# Приложение-посредник M (задание 2)

Посредник встаёт между клиентом A и сервером B. A подключается не к B, а к M,
а M сам подключается к B. У M два режима.

| Режим | Что делает | Что проверяет |
|-------|------------|----------------|
| `relay` | Передаёт сырые кадры в обе стороны и по каждому выводит дамп. Перед пересылкой можно изменить любые байты, повторить или выбросить кадр. | Устойчивость всех этапов к модификации: хеш рукопожатия H входит в соль HKDF и в подписи, HMAC покрывает каждую запись. |
| `decrypt` | Поднимает свою защищённую сессию с A и с B, представляясь каждой стороне её собеседником, но со своим ключом Ed25519. Сообщения проходят через M в открытом виде. | Работоспособность предупреждения TOFU о смене ключа. |

Оба режима работают и с собственным протоколом, и с TLS 1.3 — флаг `--tls`
(см. [TLS 1.3 (задание 5)](#tls-13-задание-5)).

Все примеры ниже идут на loopback с фиктивными пользователями `alice` и `bob`
и ключом посредника `mallory`. Файлы известных ключей лежат рядом с ключами
(`<key>.known`).

## Запуск

Команды выполняются из корня workspace (каталог с `Cargo.toml`, где лежит
`mitm/`), каждая в своём терминале:

```sh
export SECURECHAT_PASSWORD=secret     # иначе пароль спросят интерактивно
mkdir -p keys

# Ключи сторон и посредника.
cargo run --release -q -p common --bin keygen -- alice   keys/alice.key
cargo run --release -q -p common --bin keygen -- bob     keys/bob.key
cargo run --release -q -p common --bin keygen -- mallory keys/mallory.key

# Сервер B.
cargo run --release -q -p server -- 47501 -n bob -k keys/bob.key --bind 127.0.0.1

# Посредник M, режим 1...
cargo run --release -q -p mitm -- --port 47502 --server 127.0.0.1:47501 relay
# ...или режим 2.
cargo run --release -q -p mitm -- --port 47502 --server 127.0.0.1:47501 \
    decrypt -n mallory -k keys/mallory.key

# Клиент A подключается не к B (47501), а к M (47502).
cargo run --release -q -p client -- -n alice -k keys/alice.key 127.0.0.1 47502
```

Без `--auto` M спрашивает оператора о каждом кадре или сообщении. С `--auto`
вопросов нет, применяются только правила `--rule`.

## Режим 1 (relay): дамп и правка кадров

На каждый кадр M выводит заголовок, таблицу полей со смещениями от начала кадра
и hex-дамп первых `--dump-limit` байт (по умолчанию 64, 0 — весь кадр). Затем
спрашивает, что с кадром сделать. Пустой ввод — переслать как есть.

```
[relay] #2 client -> server (c2s): Record Auth seq 0, 174 bytes
    offset  len   field                     value
         0  1     frame type                0x10 Record [type]
         1  4     payload length            169 [len]
         5  1     record type (clear)       1 Auth [rtype]
         6  8     sequence number (clear)   0 [seq]
        14  96    ciphertext (AES-256-CTR)  1c91c039...  [ct]
       110  64    HMAC-SHA-512 tag          c5f370dc...  [mac]
    0000  10 00 00 00 a9 01 00 00  00 00 00 00 00 00 1c 91  |................|
    ...
    [relay c2s #2] action (Enter=forward, ?=help):
```

Команды оператора:

```
Enter, f       forward unchanged
d              drop
dup            forward twice (replay)
flip AT        invert the lowest bit at AT
xor AT HEX     XOR bytes starting at AT with HEX (e.g. xor ct 1a)
set AT HEX     overwrite bytes starting at AT with HEX
text AT STR    overwrite bytes starting at AT with ASCII STR
```

`AT` — смещение от начала кадра (`20`, `0x14`) или ключ поля из таблицы со
сдвигом (`ct`, `ct+3`, `mac`, `name`, `seq+7`, `kex+100`). Несколько команд
объединяются через `;`: `flip ct; dup`.

Правила для автоматических прогонов: `--rule WAY:N:COMMAND`. `WAY` — `c2s` или
`s2c`, `N` — номер кадра в этом направлении, с 1. Например, `--rule 'c2s:3:flip ct+1'`
на третьем кадре от клиента к серверу инвертирует младший бит второго байта шифртекста.

### Что ломается на какой правке

Каждую строку можно воспроизвести, запустив M с `--auto relay --rule '<правка>'` и
отправив с клиента одно сообщение. Строка `c2s:3:flip ct+1` записана в захвате
[`dumps/relay-tamper.pcap`](dumps/relay-tamper.pcap) (сверка — [`relay-tamper.match.txt`](dumps/relay-tamper.match.txt)), строка `c2s:1:flip kex`
проверяется тестом `relay_tampering_with_handshake_breaks_the_connection`.

| Правка | Где обнаружено | Причина |
|--------|----------------|---------|
| `c2s:1:flip kex` — бит доли обмена ключами в ClientHello | сервер, запись Auth клиента: `MAC verification failed` | у сторон разные общие секреты, значит и разные ключи записей |
| `c2s:1:flip key` — бит открытого ключа клиента | сервер, запись Auth клиента: `MAC verification failed` | ClientHello входит в H, а H — соль HKDF: ключи сторон расходятся |
| `s2c:1:flip name` — имя сервера в ServerHello | сервер, запись Auth клиента: `MAC verification failed` | то же: у клиента другой H |
| `c2s:2:flip ct` — байт шифртекста записи Auth клиента | сервер: `MAC verification failed` | HMAC покрывает шифртекст |
| `c2s:3:flip ct+1` — байт шифртекста первой записи Data | сервер: `MAC verification failed`, сессия разорвана | то же для сообщений |
| `s2c:2:flip mac` — бит тега записи Auth сервера | клиент: `MAC verification failed` | тег не сходится |

Обнаружившая сторона отправляет Alert с причиной и рвёт соединение. Другая сторона
пишет в журнал `peer aborted the connection: ...`.

Порча ClientHello и ServerHello ловится уже на MAC записи Auth, до проверки
подписи. Подпись лежит внутри зашифрованной записи Auth, а при другом H у
сторон другие ключи. Подпись по H нужна против посредника, который подменяет
доли обмена и сам вычисляет ключи обоих плеч: MAC он пересчитать может, а
подписать чужим ключом Ed25519 новый H — нет.

## Режим 2 (decrypt): предупреждение о смене ключа

M принимает от клиента первый ClientHello, читает из него имя клиента и набор
алгоритмов и сразу подключается к настоящему серверу, представляясь этим
именем. В обоих рукопожатиях M подписывает своим ключом Ed25519, переименованным
через `Identity::renamed`: на пути к серверу — в имя клиента, на пути к клиенту —
в имя сервера. После обоих рукопожатий у M два набора сессионных ключей, и он
пересылает открытые сообщения туда и обратно.

**Почему подмена сразу видна.** Ключ Ed25519 стороны передаётся в ClientHello
или ServerHello, и подпись проверяется именно им. Если собеседник уже знает
настоящий ключ, через M ему предъявят ключ M, отпечатки не совпадут, и консоль
выведет предупреждение. Пример из [`dumps/decrypt.client.log`](dumps/decrypt.client.log):

```
WARNING: the public key of 'bob' (127.0.0.1:47502) has CHANGED!
  saved:     SHA512:e3:76:43:4a:18:b3:ec:da:3e:a2:1a:3d:ed:ae:fa:d6   # настоящий bob
  presented: SHA512:5a:67:86:e7:98:4d:7e:0f:d6:81:7b:e5:43:cf:53:04   # mallory
  Someone may be impersonating this user (man-in-the-middle attack).
  Accept the new key and replace the saved one? [yes/no]
```

Сервер видит то же самое про `alice` ([`dumps/decrypt.server.log`](dumps/decrypt.server.log)).
Если ответить `yes`, атака удаётся, и M видит сообщения: так записан
[`dumps/decrypt.m.log`](dumps/decrypt.m.log). Если ответить `no`, рукопожатие
заканчивается `handshake failed, connection closed: peer 'bob' is not trusted`,
и соединение закрывается.

Команды для открытых сообщений в режиме 2 (правило, например, `--rule 's2c:2:text pwned'`):

```
Enter, f           forward unchanged
d                  drop
dup                forward twice
text STR           replace with STR
append STR         append STR
xor N HEX          XOR bytes starting at byte N with HEX
```

## TLS 1.3 (задание 5)

Флаг `--tls` переводит обе роли посредника на TLS 1.3 (крейт `tls`). Те же
пользователи и файлы `.known`, но на проводе — записи TLS, а канал поднимает
OpenSSL. Быстрый сценарий без захвата трафика:

```sh
bash mitm/tls_demo.sh      # из каталога TLS; нужны release-сборки
```

Он проходит оба режима с ключами `alice`/`bob`/`mallory` и печатает итог: ответ
стороны на порчу записи и предупреждения о смене ключа с открытым текстом,
который увидел M. Версия с захватом трафика и расшифровкой — `mitm/capture.sh`
(см. [Анализ в Wireshark](#анализ-в-wireshark)).

Вручную — те же команды, что в [запуске](#запуск), с `--tls` у всех трех программ:

```sh
cargo run --release -q -p server -- 47501 -n bob -k keys/bob.key --bind 127.0.0.1 --tls
cargo run --release -q -p mitm -- --port 47502 --server 127.0.0.1:47501 --tls relay
cargo run --release -q -p client -- -n alice -k keys/alice.key --tls --kex x25519 127.0.0.1 47502
```

Сценарий запускает сервер, посредника и клиента в фоне и отвечает им через FIFO, поэтому его
нужно запускать в обычном терминале.

### Режим 1 (relay) поверх TLS

M пересылает записи TLS и по каждой выводит дамп: тип содержимого, версия, длина и фрагмент.
Поля для правок: `type`, `ver`, `len`, `body` (фрагмент целиком). Начало сессии с `--kex x25519`
(начало `dumps/tls-relay.m.log`, вывод обрезан как при `--dump-limit 32`):

```
[relay] #1 client -> server (c2s): TLS Handshake ClientHello, 175 bytes (170-byte fragment)
    offset  len   field                     value
         0  1     content type              0x16 Handshake [type]
         1  2     legacy record version     0x0301 [ver]
         3  2     fragment length           170 [len]
         5  170   handshake message         010000a60303f731a078160b... (170 bytes) [body]
    0000  16 03 01 00 aa 01 00 00  a6 03 03 f7 31 a0 78 16  |............1.x.|
    0010  0b 54 19 be 7b 9f 27 7b  e2 22 45 f4 b3 28 b0 85  |.T..{.'{."E..(..|
    ... 143 more bytes (use --dump-limit 0 for the whole frame)
```

Вся сессия alice — bob через M (сценарий `tls-relay` из [захвата](#tls-захват-и-расшифровка-по-keylog)). OpenSSL кладет каждое сообщение рукопожатия в свою запись;
содержимое зашифрованных записей определено по длине: фрагмент = сообщение + байт типа + тег
GCM 16 байт.

| M | Запись | Фрагмент | Что внутри |
|---|--------|----------|------------|
| c2s #1 | Handshake | 170 | ClientHello (открыт): `random`, доля X25519, группы, подписи |
| s2c #1 | Handshake | 122 | ServerHello (открыт): `random`, доля X25519 |
| s2c #2, c2s #2 | ChangeCipherSpec | 1 | байт `01` для совместимости со старыми промежуточными узлами, протоколу не нужен |
| s2c #3 | ApplicationData | 35 | EncryptedExtensions |
| s2c #4 | ApplicationData | 32 | CertificateRequest |
| s2c #5 | ApplicationData | 314 | Certificate `CN=bob` |
| s2c #6 | ApplicationData | 89 | CertificateVerify: подпись Ed25519, 64 байта |
| s2c #7 | ApplicationData | 69 | Finished: HMAC-SHA-384, 48 байт |
| c2s #3, #4, #5 | ApplicationData | 318, 89, 69 | Certificate `CN=alice`, CertificateVerify, Finished |
| c2s #6, s2c #8 | ApplicationData | 22 | кадр Ready (5 байт) после проверки доверия |
| c2s #7, s2c #9 | ApplicationData | 33, 32 | кадр Data `Hello, Bob!` и ответ `Hi, Alice!` |
| c2s #8, s2c #10 | ApplicationData | 19 | алерт `close_notify` |

До первого сообщения пользователя проходит 14 записей: 12 записей рукопожатия TLS и 2 кадра
Ready. Откуда столько:

- взаимная аутентификация: в обычном HTTPS нет CertificateRequest, а также Certificate и
  CertificateVerify клиента, у нас они обязательны;
- OpenSSL не объединяет сообщения рукопожатия в одну запись, хотя TLS это разрешает. Поэтому
  EncryptedExtensions…Finished сервера идут пятью записями, а не одной;
- ChangeCipherSpec — режим совместимости с промежуточными узлами (RFC 8446, приложение D.4),
  OpenSSL включает его по умолчанию (`SSL_OP_ENABLE_MIDDLEBOX_COMPAT`);
- Ready — шаг собственного протокола поверх TLS: обе стороны подтверждают доверие к ключу
  собеседника.

В Wireshark пакетов больше, чем записей: M пересылает каждую запись отдельно. Например, сервер
отдал s2c #1–#7 одним пакетом (No. 11 на плече M ↔ B), а клиенту они приходят семью пакетами
(No. 13–25 на плече A ↔ M), см. `dumps/tls-relay.match.txt`.

Отличия от собственного протокола видны сразу:

- после ServerHello все записи имеют тип `ApplicationData`. Настоящий тип (рукопожатие, данные,
  алерт) лежит внутри шифртекста, поэтому сертификаты и имена посреднику не видны;
- правка любого байта зашифрованной записи ломает тег AES-GCM. Получатель отвечает алертом
  `bad record mac` и рвет соединение; это проверяет тест `modified_record_is_rejected` в крейте
  `tls`;
- номера записей зависят от того, как OpenSSL нарезал сообщения, поэтому правило с номером
  надежно только для ClientHello: это всегда `c2s:1`.

**Правка ClientHello.** `--rule 'c2s:1:flip body+10'` меняет байт в `random` клиента
(`dumps/tls-relay-tamper.m.log`):

```
[relay] #1 client -> server (c2s): TLS Handshake ClientHello, 175 bytes (170-byte fragment)
    rule c2s:1 applies
    edited: offset 15: 7d -> 7c
    forwarded (edited)
...
[relay] #2 client -> server (c2s): TLS Alert, 7 bytes (2-byte fragment)
```

Клиент: `decryption failed or bad record mac`, сервер: `ssl/tls alert bad record mac` (алерт 20).
Ключи рукопожатия TLS 1.3 выводятся из хеша `ClientHello ‖ ServerHello`, а он у сторон разный.
Поэтому клиент не может расшифровать даже первую зашифрованную запись сервера. Это тот же
механизм, что H в соли HKDF у собственного протокола: правка Hello обнаруживается на первой
защищенной записи, еще до проверки подписи. Сценарий проверяет тест
`tls_relay_tampering_breaks_the_handshake`.

### Режим 2 (decrypt) поверх TLS

M завершает TLS-канал с каждой стороной своим ключом Ed25519, представляясь ей
её собеседником:

```sh
target/release/mitm --port 47502 --server 127.0.0.1:47501 --tls --auto \
    decrypt -n mallory -k keys/mallory.key --client-name alice --kex x25519
```

**Чем отличается от собственного протокола.** Там имя клиента лежит в открытом
ClientHello, и M читает его, прежде чем решить, кем представиться серверу. В
TLS 1.3 сертификаты (а с ними и имена) передаются **зашифрованными** после
ServerHello, поэтому M не может подсмотреть имя клиента на проводе. Отсюда два
следствия:

- имя, которым M притворяется перед сервером, задаётся флагом `--client-name`
  (без него `--tls` завершится с ошибкой), а `--kex` выбирает группу, которую M
  предлагает серверу;
- порядок обратный: M сначала завершает рукопожатие с сервером B (и узнаёт его
  имя из сертификата), и только потом — с клиентом A, представляясь этим именем.

Дальше как в собственном протоколе: у M своя пара ключей, поэтому обе стороны,
если уже знали настоящий ключ собеседника, получают предупреждение
`WARNING: the public key of ... has CHANGED`. Согласие открывает M доступ к
открытому тексту, отказ закрывает соединение.

## Анализ в Wireshark

### Захват

```sh
mitm/capture.sh            # из корня workspace; результат в mitm/dumps/, около 25 с
```

Скрипт: [`capture.sh`](capture.sh), сверка: [`wireshark_match.py`](wireshark_match.py)
для своего протокола и [`tls_match.py`](tls_match.py) для TLS.

Root не нужен: скрипт запускает себя в своём сетевом пространстве имён
(`unshare --user --net`), поднимает там loopback и пишет его tcpdump'ом. Затем по
очереди проходят шесть сценариев с новыми ключами `alice`, `bob`, `mallory`: три
на своём протоколе и три на TLS (`tls-relay`, `tls-relay-tamper`, `tls-decrypt`).
Клиент работает с `--kex x25519`, чтобы записи рукопожатия были короткими.

| Сценарий | Что происходит |
|----------|----------------|
| `relay` | M в режиме 1 без правок: рукопожатие, `Hello, Bob!`, ответ `Hi, Alice!`, `second message`, закрытие |
| `relay-tamper` | то же с правилом `c2s:3:flip ct+1`: M меняет байт шифртекста первой записи Data, B отвечает Alert `MAC verification failed` |
| `decrypt` | alice сначала знакомится с bob напрямую (`tcp.stream 0`), затем идёт через M в режиме 2: обе стороны получают предупреждение CHANGED, после согласия M читает `secret for Bob` и `secret for Alice` |
| `tls-relay` | `relay` поверх TLS: рукопожатие TLS 1.3, `Hello, Bob!`, ответ `Hi, Alice!`, `close_notify` |
| `tls-relay-tamper` | правило `c2s:1:flip body+10`: M меняет байт ClientHello, рукопожатие срывается (`bad record mac`) |
| `tls-decrypt` | `decrypt` поверх TLS с `--client-name alice`: те же знакомство напрямую, предупреждения CHANGED и сообщения |

На каждый сценарий в [`dumps/`](dumps/) лежат:

- `<name>.pcap` — открыть в Wireshark;
- `<name>.m.log` — вывод M (`--dump-limit 0`: hex-дамп кадра целиком);
- `<name>.client.log`, `<name>.server.log` — журналы A и B;
- `<name>.match.txt` — сверка дампа M с пакетами (`wireshark_match.py` или, для
  TLS, `tls_match.py`);
- для сценариев TLS ещё `<name>.keys` — секреты сессий для расшифровки захвата.

### Как найти кадр M в Wireshark

Протокол свой, поэтому Wireshark показывает полезную нагрузку TCP как `Data`.
Каждый кадр протокола здесь уходит одним `write` и попадает в один TCP-сегмент,
поэтому кадр начинается с первого байта полезной нагрузки. В панели
«Packet Bytes» перед ней 0x42 = 66 байт заголовков: Ethernet 14 (на loopback
MAC-адреса нулевые), IPv4 20, TCP 32 (20 + 12 байт опции метки времени).
Поэтому **смещение X в дампе M соответствует байту 0x42 + X пакета в Wireshark**.

Пример: ClientHello из `relay.m.log` (M #1 c2s) и пакет No. 4 из `relay.pcap`
(`tcpdump --number -xx -r relay.pcap` даёт те же строки, что «Packet Bytes»):

```
M:          0000  01 00 00 00 4d 01 01 00  05 61 6c 69 63 65 00 20   |....M....alice. |
                  ^type ^len=77    ^ver ^suite ^len=5 "alice"        ^len=32 ключа
Wireshark:  0x0040:  70a9 0100 0000 4d01 0100 0561 6c69 6365          (0x42 = байт 0 кадра)
            0x0050:  0020 7cf2 6cfa ...                               (ключ Ed25519)
```

Полезные фильтры. Байты в срезе записываются в hex, как в `wireshark-filter(4)`:

| Фильтр | Что показывает |
|--------|----------------|
| `tcp.stream eq 0` / `tcp.stream eq 1` | плечо A ↔ M / плечо M ↔ B (в `decrypt` плечи — 1 и 2, а 0 — прямое соединение) |
| `tcp.len > 0` | только сегменты с данными |
| `tcp.payload[0] == 01` / `02` | ClientHello / ServerHello |
| `tcp.payload[0] == 10 && tcp.payload[5] == 02` | записи Data (`[5]` — тип записи: 01 Auth, 02 Data, 03 Close) |
| `tcp.payload[0] == 7f` | Alert |

«Follow TCP Stream» → «Show as: Hex Dump» показывает поток одного плеча
целиком. Кадры в нём идут подряд в том же порядке, что `#1, #2, …` у M
в этом направлении.

### Соответствие (из `*.match.txt`)

`wireshark_match.py` собирает потоки TCP из pcap, режет их на кадры (тип + длина)
и ищет каждый кадр из вывода M. Номера пакетов (No.) и `tcp.stream` совпадают с
Wireshark. Для `relay.pcap`:

| M | Кадр | Принят M (No.) | Отправлен M (No.) | Байты |
|---|------|----------------|-------------------|-------|
| #1 c2s | ClientHello `alice`, 82 B | 4 (stream 0) | 9 (stream 1) | совпадают |
| #1 s2c | ServerHello `bob`, 80 B | 11 (stream 1) | 13 (stream 0) | совпадают |
| #2 c2s | Record Auth seq 0, 174 B | 15 | 17 | совпадают |
| #2 s2c | Record Auth seq 0, 174 B | 19 | 21 | совпадают |
| #3 c2s | Record Data seq 1, 89 B (`Hello, Bob!`, 11 + 78) | 23 | 24 | совпадают |
| #3 s2c | Record Data seq 1, 88 B (`Hi, Alice!`, 10 + 78) | 27 | 29 | совпадают |
| #4 c2s | Record Data seq 2, 92 B (`second message`, 14 + 78) | 31 | 33 | совпадают |
| #5 c2s | Record Close seq 3, 78 B | 35 | 38 | совпадают |

В `relay-tamper.pcap` всё так же до M #3 c2s. Пакеты 23 (принят) и 24
(отправлен) различаются ровно в одном байте: смещение 15 кадра, то есть байт
0x51 пакета, `27 → 26`. Это и есть правка M (`edited: offset 15: 27 -> 26`). Далее
B отправляет Alert «MAC verification failed» (No. 25 → 28), а A — свой Alert
(No. 31 → 34).

В `decrypt.pcap` побайтного совпадения нет и быть не должно: у каждого плеча
свои сессионные ключи. Совпадает структура. Открытый текст M длины n — это запись
Data длины n + 78 на обоих плечах, с тем же номером и разными шифртекстами:
`secret for Bob` (14 B) → No. 41 на stream 1 и No. 42 на stream 2, обе по 92 B.
Подмену ключа видно прямо в пакетах: в ServerHello на stream 0 (напрямую) и
stream 2 (M ↔ B) ключ `bob` один и тот же, а в ServerHello на stream 1 (A ↔ M) под
именем `bob` стоит ключ M. Это тот отпечаток, который клиент выводит в строке
`presented:` предупреждения CHANGED (`decrypt.client.log`).

Повторный запуск `capture.sh` создаёт новые ключи, поэтому байты и отпечатки
меняются. Номера пакетов обычно остаются прежними, но сверку стоит брать из
свежего `*.match.txt`.

### TLS: захват и расшифровка по keylog

Сценарии `tls-relay`, `tls-relay-tamper`, `tls-decrypt` — то же самое поверх
TLS 1.3. Все три участника запускаются с `--tls`, а секреты сессий пишутся в
`<name>.keys` (формат NSS Key Log). В Wireshark их подключают в
Preferences → Protocols → TLS → (Pre)-Master-Secret log filename, и записи
`ApplicationData` расшифровываются. Сверку и расшифровку делает
[`tls_match.py`](tls_match.py) (на `cryptography`, набор зафиксирован —
`TLS_AES_256_GCM_SHA384`): он режет потоки на записи TLS, в режиме `relay`
сверяет их байты с дампом M, а в режиме `decrypt` по keylog расшифровывает оба
плеча.

**`tls-relay`** — M честно пересылает записи. Как и у своего протокола, байты
каждой записи на входе и выходе M совпадают (из `tls-relay.match.txt`):

```
M #1 c2s TLS Handshake ClientHello, 175 B
    received: tcp.stream 0 No. 7 (packet byte 0x42), bytes identical
    sent:     tcp.stream 1 No. 9 (packet byte 0x42), bytes identical
M #1 s2c TLS Handshake ServerHello, 127 B
    received: tcp.stream 1 No. 11 (packet byte 0x42), bytes identical
    sent:     tcp.stream 0 No. 13 (packet byte 0x42), bytes identical
```

Открытыми на проводе остаются только ClientHello и ServerHello (тип `Handshake`),
дальше всё — `ApplicationData`. Смещение `0x42` то же, что у своего протокола:
66 байт заголовков Ethernet/IP/TCP.

**`tls-relay-tamper`** — правило `c2s:1:flip body+10` меняет байт ClientHello:

```
M #1 c2s TLS Handshake ClientHello, 175 B
    received: tcp.stream 0 No. 5 (packet byte 0x42), bytes identical
    sent:     tcp.stream 1 No. 9 (packet byte 0x42), differs: offset 15: 7d -> 7c  (M: edited: offset 15: 7d -> 7c)
...
M #2 c2s TLS Alert, 7 B
```

После правки клиент и сервер получают разные ключи рукопожатия, и следующим
кадром от клиента идёт `Alert` вместо данных — рукопожатие сорвано.

**`tls-decrypt`** — M завершает TLS с каждой стороной. Побайтного совпадения
плеч нет (у них разные ключи), но по keylog `tls_match.py` расшифровывает оба и
достаёт из рукопожатия сертификаты, а из данных — кадры протокола (из
`tls-decrypt.match.txt`):

```
leg A <-> M (tcp.stream 1):
    c2s Certificate: CN=alice, key SHA512:7d:0f:dc:77:...  # настоящий ключ alice
    c2s Data frame: 'secret for Bob'
    s2c Certificate: CN=bob, key SHA512:37:11:d1:4f:...    # имя bob, но ключ M
leg M <-> B (tcp.stream 2):
    c2s Certificate: CN=alice, key SHA512:37:11:d1:4f:...  # имя alice, тот же ключ M
    s2c Certificate: CN=bob, key SHA512:92:1b:e4:9b:...    # настоящий ключ bob
```

Один и тот же ключ M (`37:11…`) предъявлен клиенту под именем `bob` и серверу
под именем `alice`. Он же стоит в строке `presented:` предупреждения CHANGED у
обеих сторон, а в строке `saved:` — настоящие ключи: `92:1b…` в
`tls-decrypt.client.log` и `7d:0f…` в `tls-decrypt.server.log`. Открытый текст
`secret for Bob` / `secret for Alice`, расшифрованный из захвата, совпадает с тем,
что M записал в `tls-decrypt.m.log`.

## Тесты

`cargo test -p mitm` прогоняет:

- `parses_and_applies_edits`, `field_offsets_resolve_in_records` — разбор команд
  правки и ссылок на поля (`ct+1`, `seq+7`);
- `hello_fields_point_at_their_bytes` — таблица полей указывает на реальные
  байты кадра;
- `hexdump_limits_output` — `--dump-limit` обрезает hex-дамп и сообщает, сколько
  байт пропущено;
- `relay_without_edits_is_transparent` — через M (релей, авто-режим без правил)
  клиент и сервер обмениваются сообщениями;
- `relay_tampering_with_handshake_breaks_the_connection` — порча доли обмена в
  ClientHello через правило `c2s:1:flip kex` ломает рукопожатие;
- `decrypt_mode_sees_plaintext_and_passes_it_through` — в режиме 2 клиент видит
  имя `bob`, но отпечаток — отпечаток M; правило `c2s:2:text pwned` заменяет
  второе сообщение клиента и сервер отвечает `pwned`.

Те же сценарии поверх TLS (`--tls`):

- `tls_relay_without_edits_is_transparent` — M честно пересылает записи TLS,
  рукопожатие и обмен сообщениями проходят насквозь;
- `tls_relay_tampering_breaks_the_handshake` — правка байта в ClientHello
  (`c2s:1:flip body+10`) срывает рукопожатие;
- `tls_decrypt_sees_plaintext_and_passes_it_through` — M завершает TLS с каждой
  стороной, клиент видит имя `bob` с отпечатком M, правило подменяет сообщение.
