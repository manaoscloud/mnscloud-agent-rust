//! Trusted release keys. Add a new key before retiring an old one.

use minisign_verify::PublicKey;

pub const TRUSTED_RELEASE_KEYS: &[&str] =
    &["RWR7XZ9f6tfBhIB1Ye0u2Y/xOebDE3VJ+Pj6UTc93Mz3qOlWBTuNGbPU"];

pub fn trusted_public_keys() -> impl Iterator<Item = Result<PublicKey, minisign_verify::Error>> {
    TRUSTED_RELEASE_KEYS
        .iter()
        .map(|key| PublicKey::from_base64(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_base64(input: &str) -> Vec<u8> {
        let mut output = Vec::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for byte in input.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => continue,
            };
            buffer = (buffer << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                output.push((buffer >> bits) as u8);
                buffer &= (1 << bits) - 1;
            }
        }
        output
    }

    #[test]
    fn trusted_key_set_is_pinned() {
        assert_eq!(TRUSTED_RELEASE_KEYS.len(), 1);
        let key_from_file = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../keys/minisign-2026-12-25b.pub"
        ))
        .lines()
        .find(|line| !line.starts_with("untrusted comment:"))
        .expect("embedded key file must contain a key");
        assert_eq!(TRUSTED_RELEASE_KEYS[0], key_from_file);
        let key_id = u64::from_le_bytes(decode_base64(key_from_file)[2..10].try_into().unwrap());
        assert_eq!(format!("{key_id:016X}"), "84C1D7EA5F9F5D7B");
    }

    #[test]
    fn every_embedded_key_parses() {
        for key in trusted_public_keys() {
            key.expect("embedded release key must be a valid minisign public key");
        }
    }
}
