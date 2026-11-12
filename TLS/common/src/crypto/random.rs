use crate::Error;

/// Криптостойкие случайные байты из генератора ОС.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|e| Error::Crypto(format!("OS random generator failed: {e}")))
}
