//! Nix base32 — the 32-character alphabet used for hashes in store paths.
//!
//! Alphabet (index 0..=31), with `e`, `o`, `t`, `u` omitted:
//! `0123456789abcdfghijklmnpqrsvwxyz`
//!
//! Byte order: unlike RFC 4648, the hash bytes are read from the *end* — the
//! leftmost character encodes the highest bits of the last bytes. Equivalently:
//! treat the byte string as a little-endian bit string (byte 0 = least
//! significant) and print the base-32 numeral most-significant digit first.

/// The Nix base32 alphabet, indexed by 5-bit value.
pub const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Value of one base32 character, or `None` if not in the alphabet.
pub fn value_of(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|&a| a == c).map(|i| i as u8)
}

/// Encode bytes into the Nix base32 representation (no padding).
pub fn encode(data: &[u8]) -> String {
    let nchars = (data.len() * 8 + 4) / 5;
    let mut out = String::with_capacity(nchars);
    // Leftmost character = highest 5-bit group.
    for i in (0..nchars).rev() {
        let bit = i * 5;
        let byte = bit / 8;
        let shift = bit % 8;
        let mut c = (data[byte] >> shift) as u32;
        if shift > 3 && byte + 1 < data.len() {
            c |= (data[byte + 1] as u32) << (8 - shift);
        }
        out.push(ALPHABET[(c & 0x1f) as usize] as char);
    }
    out
}

/// Decode a Nix base32 string back into bytes.
///
/// The string length may encode up to 4 bits of padding in the final
/// character (e.g. 52 chars for a 32-byte hash); padding bits are ignored
/// on decode. Fails on characters outside the alphabet.
pub fn decode(s: &str) -> Result<Vec<u8>, String> {
    let nchars = s.len();
    let mut data = vec![0u8; nchars * 5 / 8];
    for (pos, c) in s.bytes().enumerate() {
        let v = value_of(c).ok_or_else(|| format!("base32: bad character {c:?}"))? as u32;
        // Leftmost character = highest 5-bit group.
        let i = nchars - 1 - pos;
        let bit = i * 5;
        let byte = bit / 8;
        // Groups that start beyond the last byte only touch padding bits.
        if byte >= data.len() {
            continue;
        }
        let shift = bit % 8;
        data[byte] |= (v << shift) as u8;
        if shift > 3 && byte + 1 < data.len() {
            data[byte + 1] |= (v >> (8 - shift)) as u8;
        }
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = encode(&data);
            assert_eq!(decode(&enc).unwrap(), data, "len {len}");
        }
    }

    #[test]
    fn full_hash_vector() {
        // sha256 "abc"-independent vector from the Nix ecosystem docs:
        // nix32 of a315ab26…7c87 (32 bytes, uncompressed).
        let h = crate::hash::from_hex(
            "a315ab26a0c4829321730c44a26f4497f7da0631402669caa4e24bdcd9db7c87",
        );
        assert_eq!(
            encode(&h),
            "11vwvgcxqjz2lk56j9j0643dmxwp8ips4i0cfchr70n4l0kan5d3"
        );
        assert_eq!(decode(&encode(&h)).unwrap(), h);
    }

    #[test]
    fn rejects_bad_characters() {
        assert!(decode("eee").is_err()); // 'e' is not in the alphabet
        assert!(decode("0t0").is_err()); // 't' is not in the alphabet
    }
}
