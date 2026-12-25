use super::encryption::KEY_LEN;
use serde::{Serialize, Serializer};
use zeroize::Zeroizing;

pub(super) fn decode(input: &str) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    if input.len() != 2 * KEY_LEN {
        return None;
    }
    let mut bytes = Zeroizing::new([0; KEY_LEN]);
    hex::decode_to_slice(input, &mut bytes[..]).ok()?;
    Some(bytes)
}

/// Only registration and a committed rotation serialize this value.
pub(super) struct IssuedKey(Zeroizing<String>);

impl IssuedKey {
    pub(super) fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(hex::encode(bytes)))
    }
}

impl Serialize for IssuedKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_exact_hex_without_normalizing_secrets() {
        let key = Zeroizing::new(super::super::encryption::generate_key());
        for text in [hex::encode(*key), hex::encode_upper(*key)] {
            assert!(decode(&text).is_some_and(|decoded| *decoded == *key));
            assert!(decode(&text[..63]).is_none());
            assert!(decode(&format!(" {text}")).is_none());
        }
        for bad in [
            String::new(),
            "0".repeat(65),
            " g".repeat(32),
            "é".repeat(32),
        ] {
            assert!(decode(&bad).is_none());
        }
    }
}
