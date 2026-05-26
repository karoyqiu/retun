#[derive(Debug, Clone)]
pub struct TokenAuth {
    pub token: String,
}

impl TokenAuth {
    pub fn new(token: &str) -> Self {
        Self { token: token.into() }
    }

    pub fn verify(&self, token: &str) -> bool {
        crate::util::constant_time_eq(&self.token.as_bytes(), token.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_token_passes() {
        let auth = TokenAuth::new("my-secret");
        assert!(auth.verify("my-secret"));
    }

    #[test]
    fn wrong_token_fails() {
        let auth = TokenAuth::new("my-secret");
        assert!(!auth.verify("wrong"));
    }

    #[test]
    fn empty_token_fails() {
        let auth = TokenAuth::new("my-secret");
        assert!(!auth.verify(""));
    }
}
