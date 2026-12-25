pub fn canonical_username(input: &str) -> Option<String> {
    let username = input.trim().to_ascii_lowercase();
    let valid = (3..=32).contains(&username.len())
        && username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        });

    valid.then_some(username)
}

pub fn valid_registration_password(password: &str) -> bool {
    (15..=128).contains(&password.chars().count()) && password.len() <= 1024
}

pub fn valid_login_password(password: &str) -> bool {
    !password.is_empty() && password.len() <= 1024
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_only_allowed_usernames() {
        assert_eq!(canonical_username(" Alice-7 "), Some("alice-7".to_owned()));
        assert_eq!(canonical_username("ab"), None);
        assert_eq!(canonical_username("not valid"), None);
        assert_eq!(canonical_username("usérname"), None);
        assert_eq!(canonical_username("AkKice"), None);
    }

    #[test]
    fn validates_registration_and_login_password_limits() {
        assert!(!valid_registration_password("0123456789abcd"));
        assert!(valid_registration_password("0123456789abcde"));
        assert!(valid_registration_password(&"x".repeat(64)));
        assert!(valid_registration_password(&"🔐".repeat(64)));
        assert!(valid_registration_password("long-password-123"));
        assert!(!valid_registration_password("short"));
        assert!(!valid_registration_password(&"x".repeat(129)));
        assert!(valid_login_password("not-empty"));
        assert!(valid_login_password(&"x".repeat(1024)));
        assert!(!valid_login_password(""));
        assert!(!valid_login_password(&"x".repeat(1025)));
    }
}
