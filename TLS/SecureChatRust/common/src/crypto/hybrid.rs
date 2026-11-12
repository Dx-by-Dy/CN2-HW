use std::marker::PhantomData;

use zeroize::Zeroizing;

use super::{KeyExchange, SharedSecret};
use crate::Error;
use crate::codec::{ByteReader, ByteWriter};

/// Гибридный обмен: два независимых обмена, общий секрет — их конкатенация.
///
/// Секрет остаётся стойким, пока не взломаны оба алгоритма
/// (например, классический X25519 и постквантовый ML-KEM).
pub struct Hybrid<A, B>(PhantomData<(A, B)>);

fn join(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.bytes16(a);
    w.bytes16(b);
    w.into_inner()
}

fn split(share: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let mut r = ByteReader::new(share);
    let a = r.bytes16()?;
    let b = r.bytes16()?;
    r.finish()?;
    Ok((a, b))
}

fn concat(a: &[u8], b: &[u8]) -> SharedSecret {
    let mut out = Zeroizing::new(Vec::with_capacity(a.len() + b.len()));
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

impl<A: KeyExchange, B: KeyExchange> KeyExchange for Hybrid<A, B> {
    fn name() -> String {
        format!("{}+{}", A::name(), B::name())
    }

    type InitiatorSecret = (A::InitiatorSecret, B::InitiatorSecret);

    fn initiate() -> Result<(Self::InitiatorSecret, Vec<u8>), Error> {
        let (sa, pa) = A::initiate()?;
        let (sb, pb) = B::initiate()?;
        Ok(((sa, sb), join(&pa, &pb)))
    }

    fn respond(initiator_share: &[u8]) -> Result<(Vec<u8>, SharedSecret), Error> {
        let (ia, ib) = split(initiator_share)?;
        let (ra, ka) = A::respond(ia)?;
        let (rb, kb) = B::respond(ib)?;
        Ok((join(&ra, &rb), concat(&ka, &kb)))
    }

    fn complete(
        (sa, sb): Self::InitiatorSecret,
        responder_share: &[u8],
    ) -> Result<SharedSecret, Error> {
        let (ra, rb) = split(responder_share)?;
        let ka = A::complete(sa, ra)?;
        let kb = B::complete(sb, rb)?;
        Ok(concat(&ka, &kb))
    }
}
