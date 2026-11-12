# Приложение-посредник M (задание 2)

Посредник встаёт между клиентом A и сервером B: A подключается не к B, а к M,
а M сам подключается к B. У M два режима.

| Режим | Что делает | Что проверяет |
|-------|------------|----------------|
| `relay` | Передаёт сырые кадры в обе стороны, по каждому выводит дамп. Можно менять любые байты перед пересылкой, повторять и выбрасывать кадры. | Устойчивость всех этапов к модификации: подпись покрывает H, HMAC покрывает запись. |
| `decrypt` | Поднимает свою защищённую сессию с A и B, представляясь каждой стороне её собеседником, но со своим ключом Ed25519. Записи приходят на M в открытом виде. | Работоспособность предупреждения TOFU о смене ключа. |

Все тесты ведутся на loopback с фиктивными `alice`, `bob`, и ключом посредника
`mallory`. Файлы `.known` лежат рядом с ключами (`<key>.known`).

## Запуск

```sh
# Ключи сторон (SECURECHAT_PASSWORD задан).
cargo run --release -q -p common --bin keygen -- alice   $D/alice.key
cargo run --release -q -p common --bin keygen -- bob     $D/bob.key
cargo run --release -q -p common --bin keygen -- mallory $D/mallory.key

# Сервер B.
cargo run --release -q -p server -- 47501 -n bob -k $D/bob.key --bind 127.0.0.1

# Посредник M, режим 1.
cargo run --release -q -p mitm -- --port 47502 --server 127.0.0.1:47501 relay

# Посредник M, режим 2.
cargo run --release -q -p mitm -- --port 47502 --server 127.0.0.1:47501 \
    decrypt -n mallory -k $D/mallory.key

# Клиент A ходит не к B (47501), а к M (47502).
cargo run --release -q -p client -- -n alice -k $D/alice.key 127.0.0.1 47502
```

`--auto` отключает вопросы по каждому сообщению: применяются только правила `--rule`.

## Режим 1 (relay): дамп и правка кадров

На каждый кадр M выводит заголовок, таблицу полей со смещениями от начала кадра
и hex-дамп первых `--dump-limit` байт (по умолчанию 64; 0 — показать всё). Затем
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

`AT` — либо смещение от начала кадра (`20`, `0x14`), либо ключ поля из таблицы
со сдвигом (`ct`, `ct+3`, `mac`, `name`, `seq+7`, `kex+100`). Несколько команд
объединяются `;`: `flip ct; dup`.

Правила для автоматических прогонов: `--rule WAY:N:COMMAND`, например
`--rule c2s:3:flip ct+1` — на третьем кадре клиент→сервер инвертировать первый
байт шифртекста записи. `WAY` — `c2s` или `s2c`, `N` — номер кадра с 1 в этом
направлении.

### Что ломается на какой правке

Проверено [`relay_tampering_with_handshake_breaks_the_connection`](tests/mitm.rs)
и e2e-скриптом `scratchpad/mitm-e2e/relay.sh`:

| Правка | Что видит получатель |
|--------|----------------------|
| `c2s:1:flip kex` — бит в доле обмена ключами в ClientHello | подпись покрывает H = Hash(ClientHello‖ServerHello), не сходится → `BadSignature` |
| `c2s:1:flip key` — бит в открытом ключе клиента | подпись проверяется этим ключом → `BadSignature` |
| `s2c:1:flip name` — имя сервера в ServerHello | у клиента имя в H меняется, у сервера остаётся прежним → MAC Auth не сходится |
| `c2s:2:flip ct` — байт шифртекста записи Auth клиента | `BadMac` у сервера |
| `c2s:3:flip ct+1` — байт шифртекста первой записи Data | `BadMac`, записью сессии больше ничего не отправить |
| `s2c:2:flip mac` — любой байт тега | `BadMac` у клиента |

Во всех случаях и клиент, и сервер пишут причину разрыва в журнал.

## Режим 2 (decrypt): предупреждение о смене ключа

M принимает от клиента первый ClientHello, читает имя клиента и набор
алгоритмов и тут же сам подключается к настоящему серверу, представляясь этим
именем. В обоих рукопожатиях M подписывает своим ключом Ed25519 (у мы его
переименовываем через `Identity::renamed`: на пути к серверу — именем клиента,
на пути к клиенту — именем сервера). После обоих рукопожатий M получает два
набора сессионных ключей и пересылает открытые сообщения туда и обратно.

**Почему сразу видно подмену.** Подпись покрывает H, а H включает открытый ключ
стороны (он лежит в ClientHello или ServerHello). Если собеседник уже знал
настоящий ключ, при соединении через M предъявляется ключ M → отпечатки не
совпадают → консоль пишет `WARNING: the public key of ... has CHANGED`.

Проверено e2e-скриптом `scratchpad/mitm-e2e/decrypt.sh`:

```
WARNING: the public key of 'bob' (127.0.0.1:47502) has CHANGED!
  saved:     SHA512:28:a3:0e:88:fd:34:3f:48:27:a7:9a:3e:f7:22:80:7d   # настоящий bob
  presented: SHA512:a4:7f:ba:ea:23:6e:9e:9b:f9:56:79:02:b7:98:f1:d0   # mallory
  Someone may be impersonating this user (man-in-the-middle attack).
  Accept the new key and replace the saved one? [yes/no]
```

Если оператор отвечает `no`, рукопожатие заканчивается `peer 'bob' is not trusted`
и соединение закрывается.

Команды для открытых сообщений в режиме 2 (`--rule s2c:2:text pwned`):

```
Enter, f           forward unchanged
d                  drop
dup                forward twice
text STR           replace with STR
append STR         append STR
xor N HEX          XOR bytes starting at byte N with HEX
```

## Анализ в Wireshark

На loopback: `sudo tcpdump -i lo -w $D/cap.pcap port 47501 or port 47502`,
потом открыть в Wireshark. Протокол свой, поэтому Wireshark покажет кадры как
`Data` в TCP. Смещения от начала полезной нагрузки TCP-сегмента совпадают со
смещениями, которые M выводит от начала кадра:

```
offset in M dump      TCP payload bytes (Wireshark "Hex Dump")
0..4                  frame header: type (1), length (4 BE)
5..                   frame body (ClientHello/ServerHello/Record)
```

Для кадра `Record`:

```
offset  поле                            смещение в M
+5      content type (1 Auth|2 Data|3 Close)
+6      sequence number (u64 BE)
+14     ciphertext (payload_len - 9 - 64)
end-64  HMAC-SHA-512 tag
```

M показывает тот же hex-дамп, что Wireshark показывает в «Packet Bytes», поэтому
соответствие проверяется построчно: взять строку из `tcpdump -xx`, найти её в
кадре M по смещению.

## Тесты

`cargo test -p mitm` прогоняет:

- `parses_and_applies_edits`, `field_offsets_resolve_in_records` — разбор команд
  правки и ссылок на поля (`ct+1`, `seq+7`);
- `hello_fields_point_at_their_bytes` — таблица полей указывает на реальные
  байты кадра;
- `relay_without_edits_is_transparent` — через M (релей, авто-режим без правил)
  клиент и сервер обмениваются сообщениями;
- `relay_tampering_with_handshake_breaks_the_connection` — порча доли обмена в
  ClientHello через правило `c2s:1:flip kex` ломает рукопожатие (подпись по H);
- `decrypt_mode_sees_plaintext_and_passes_it_through` — в режиме 2 клиент видит
  имя `bob`, но отпечаток — отпечаток M; правило `c2s:2:text pwned` заменяет
  второе сообщение клиента и сервер отвечает `pwned`.
