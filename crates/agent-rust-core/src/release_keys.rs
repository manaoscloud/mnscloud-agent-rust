//! Trusted release keys. Add a new key before retiring an old one.

use minisign_verify::PublicKey;

pub const TRUSTED_RELEASE_KEYS: &[&str] =
    &["RWQaJcmXI523fxBfMI9XDyNDrWbV6vpTyfHd5C3NHToB6bsnNODfC+Qn"];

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
