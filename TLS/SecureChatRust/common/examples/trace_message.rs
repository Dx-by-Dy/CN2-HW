//! Пошаговый разбор пути одного сообщения через уровень записей.
//!
//! Каждый шаг повторяется вручную на криптографических примитивах, а в конце
//! результат сверяется с настоящим `RecordProtection::seal_frame` — значит,
//! описание совпадает с кодом. Входы фиксированы, вывод воспроизводим.
//!
//! Запуск: `cargo run --example trace_message -p common`

use common::Error;
use common::crypto::{
    Aes256Ctr, HashFunction, HkdfSha512, HmacSha512, KeyDerivation, MacAlgorithm, Sha512,
    SymmetricCipher, X25519Suite,
};
use common::frame::FRAME_HEADER_LEN;
use common::record::{ContentType, Direction, DirectionKeys, RecordProtection};

const LABEL: &[u8] = b"securechat v1 keys client->server";

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Шестнадцатеричный дамп по 16 байт в строке с отступом.
fn dump(label: &str, bytes: &[u8]) {
    println!("  {label} ({} B):", bytes.len());
    for chunk in bytes.chunks(16) {
        println!("    {}", hex(chunk));
    }
}

fn step(n: u32, title: &str) {
    println!("\n=== Step {n}. {title}");
}

fn main() -> Result<(), Error> {
    // Входы. В настоящей сессии секрет даёт X25519/ML-KEM, хеш — SHA-512 от
    // ClientHello ‖ ServerHello, идентификатор сессии — случайные Rc ‖ Rs.
    let shared_secret = Sha512::digest(&[b"example shared secret"])[..32].to_vec();
    let transcript = Sha512::digest(&[b"example ClientHello", b"example ServerHello"]);
    let rc = Sha512::digest(&[b"example client random"])[..32].to_vec();
    let rs = Sha512::digest(&[b"example server random"])[..32].to_vec();
    let session_id = [rc.as_slice(), rs.as_slice()].concat();
    let plaintext = b"Hello, Bob!";
    let seq: u64 = 1;

    step(0, "Inputs");
    dump("shared secret (from key exchange)", &shared_secret);
    dump(
        "transcript hash H = SHA-512(ClientHello || ServerHello)",
        &transcript,
    );
    dump("session id = Rc || Rs", &session_id);
    println!(
        "  plaintext: {:?} = {}",
        String::from_utf8_lossy(plaintext),
        hex(plaintext)
    );
    println!("  record sequence number: {seq} (the second message in this direction)");

    step(
        1,
        "Key schedule: HKDF-SHA-512(salt = H, secret, info = direction label)",
    );
    let mut okm = vec![0u8; 32 + 16 + 64];
    HkdfSha512::derive(&transcript, &shared_secret, LABEL, &mut okm)?;
    println!("  info: {:?}", String::from_utf8_lossy(LABEL));
    let (enc_key, rest) = okm.split_at(32);
    let (base_iv, mac_key) = rest.split_at(16);
    dump("AES-256 key = OKM[0..32]", enc_key);
    dump("base IV = OKM[32..48]", base_iv);
    dump("HMAC key = OKM[48..112]", mac_key);

    step(2, "Record IV = base IV XOR sequence number (first 8 bytes)");
    let mut iv = [0u8; 16];
    iv.copy_from_slice(base_iv);
    for (b, s) in iv.iter_mut().zip(seq.to_be_bytes()) {
        *b ^= s;
    }
    println!("  base IV:   {}", hex(base_iv));
    println!("  seq (BE):  {}", hex(&seq.to_be_bytes()));
    println!("  record IV: {}", hex(&iv));

    step(
        3,
        "Encryption: AES-256-CTR, ciphertext = plaintext XOR keystream",
    );
    let key = Aes256Ctr::new_key(enc_key)?;
    let mut keystream = vec![0u8; plaintext.len()];
    Aes256Ctr::encrypt_in_place(&key, &iv, &mut keystream)?;
    let mut ciphertext = plaintext.to_vec();
    Aes256Ctr::encrypt_in_place(&key, &iv, &mut ciphertext)?;
    println!("  byte | plain | keystream | cipher");
    for (i, ((p, k), c)) in plaintext
        .iter()
        .zip(&keystream)
        .zip(&ciphertext)
        .enumerate()
    {
        println!(
            "  {i:>4} |  {p:02x} {:>2}|    {k:02x}     |   {c:02x}",
            format!("{}", *p as char)
        );
    }

    step(4, "Record header: content type and sequence number");
    let mut header = vec![ContentType::Data as u8];
    header.extend_from_slice(&seq.to_be_bytes());
    println!("  type = 0x02 (Data), seq = {seq}: {}", hex(&header));

    step(
        5,
        "Integrity: tag = HMAC-SHA-512(MAC key, session id || header || ciphertext)",
    );
    let mac = HmacSha512::new_key(mac_key);
    let tag = HmacSha512::compute(&mac, &[&session_id, &header, &ciphertext]);
    dump("tag", &tag);

    step(
        6,
        "Frame on the wire: [0x10][length u32][header][ciphertext][tag]",
    );
    let payload_len = header.len() + ciphertext.len() + tag.len();
    let mut frame = vec![0x10];
    frame.extend_from_slice(&(payload_len as u32).to_be_bytes());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&ciphertext);
    frame.extend_from_slice(&tag);
    println!("  frame header:   {}", hex(&frame[..FRAME_HEADER_LEN]));
    println!("  record header:  {}", hex(&header));
    println!("  ciphertext:     {}", hex(&ciphertext));
    println!("  tag:            {} ...", hex(&tag[..16]));
    println!(
        "  total {} B = 5 (frame) + 9 (record header) + {} (data) + 64 (tag); overhead {} B",
        frame.len(),
        plaintext.len(),
        frame.len() - plaintext.len()
    );

    // Та же запись через настоящий уровень записей.
    let keys = || {
        DirectionKeys::<X25519Suite>::derive(&shared_secret, &transcript, Direction::ClientToServer)
    };
    let mut sender = RecordProtection::new(keys()?, &session_id);
    let mut first = Vec::new();
    sender.seal_frame(ContentType::Data, b"first message", &mut first)?; // seq 0
    let mut real = Vec::new();
    sender.seal_frame(ContentType::Data, plaintext, &mut real)?; // seq 1
    assert_eq!(real, frame, "manual trace differs from RecordProtection");
    println!("  check: identical to RecordProtection::seal_frame output");

    // Получатель, который уже принял запись с номером 0 и ждёт номер 1.
    let receiver_for = |binding: &[u8]| -> Result<RecordProtection<X25519Suite>, Error> {
        let mut r = RecordProtection::new(keys()?, binding);
        r.open_in_place(&mut first[FRAME_HEADER_LEN..].to_vec())?;
        Ok(r)
    };
    let payload = |f: &[u8]| f[FRAME_HEADER_LEN..].to_vec();

    step(
        7,
        "Receiver: check MAC (constant time) -> check seq -> decrypt in place",
    );
    let mut receiver = receiver_for(&session_id)?;
    let mut received = payload(&frame);
    let (content, data) = receiver.open_in_place(&mut received)?;
    println!(
        "  accepted: type {content:?}, plaintext {:?}",
        String::from_utf8_lossy(data)
    );

    step(8, "Attacks");
    // Податливость CTR: без MAC открытый текст меняется предсказуемо.
    let offset = FRAME_HEADER_LEN + header.len() + 9; // байт 'b' в "Bob"
    let mut forged = frame.clone();
    forged[offset] ^= b'b' ^ b'x';
    let mut naive = forged[FRAME_HEADER_LEN + header.len()..][..plaintext.len()].to_vec();
    Aes256Ctr::decrypt_in_place(&key, &iv, &mut naive)?;
    println!(
        "  flip bits in ciphertext byte 9, decrypt WITHOUT MAC check: {:?}",
        String::from_utf8_lossy(&naive)
    );
    println!(
        "  the same forged record WITH MAC check:     {}",
        describe(receiver_for(&session_id)?.open_in_place(&mut payload(&forged)))
    );

    let mut receiver = receiver_for(&session_id)?;
    receiver.open_in_place(&mut payload(&frame))?;
    println!(
        "  replay of record seq 1 after it was accepted: {}",
        describe(receiver.open_in_place(&mut payload(&frame)))
    );

    let other_session = [rs.as_slice(), rc.as_slice()].concat();
    let mut receiver = RecordProtection::<X25519Suite>::new(keys()?, &other_session);
    println!(
        "  record moved into another session:            {}",
        describe(receiver.open_in_place(&mut payload(&first)))
    );
    Ok(())
}

fn describe(result: Result<(ContentType, &[u8]), Error>) -> String {
    match result {
        Ok((t, d)) => format!("accepted {t:?} {:?}", String::from_utf8_lossy(d)),
        Err(e) => format!("rejected: {e}"),
    }
}
