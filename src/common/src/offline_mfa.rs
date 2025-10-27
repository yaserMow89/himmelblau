use totp_rs::{Algorithm, Secret, TOTP};

pub fn generate_totp_secret() -> Vec<u8> {
    Secret::generate_random(16).to_bytes()
}

pub fn generate_totp_code(secret: &[u8]) -> Result<String, totp_rs::TotpError> {
    let secret = Secret::Raw(secret.to_vec());
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
    )?;
    totp.generate_current().map_err(totp_rs::TotpError::from)
}

pub fn verify_totp_code(secret: &[u8], code: &str) -> Result<bool, totp_rs::TotpError> {
    let secret = Secret::Raw(secret.to_vec());
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret,
    )?;
    totp.verify_current(code).map_err(totp_rs::TotpError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_verify_totp() {
        let secret = generate_totp_secret();
        assert!(!secret.is_empty());

        // Generate a code
        let code = generate_totp_code(&secret).expect("Failed to generate TOTP code");
        assert!(!code.is_empty());
        assert_eq!(code.len(), 6); // Default TOTP length is 6

        // Verify the code
        let is_valid = verify_totp_code(&secret, &code).expect("Failed to verify TOTP code");
        assert!(is_valid);

        // Test with an invalid code
        let invalid_code = "123456"; // Assuming this is not the generated code
        let is_invalid = verify_totp_code(&secret, invalid_code).expect("Failed to verify TOTP code");
        assert!(!is_invalid);
    }
}
