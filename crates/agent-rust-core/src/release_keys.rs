//! Trusted release keys. Add a new key before retiring an old one.

use minisign_verify::PublicKey;

pub const TRUSTED_RELEASE_KEYS: &[&str] =
    &["RWTnUFhupBwZtb9odzoRfUtKa8/8XYm3RG0RVIpqCLyGkhr6g6SONfjS"];

pub fn trusted_public_keys() -> impl Iterator<Item = Result<PublicKey, minisign_verify::Error>> {
    TRUSTED_RELEASE_KEYS
        .iter()
        .map(|key| PublicKey::from_base64(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_key_parses() {
        for key in trusted_public_keys() {
            key.expect("embedded release key must be a valid minisign public key");
        }
    }
}
