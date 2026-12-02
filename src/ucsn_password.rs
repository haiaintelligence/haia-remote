// Senha da engrenagem (configurações). O código guarda só o hash; a senha
// vem do segredo SENHA_CONFIG do GitHub e é convertida em hash pelo build.rs.
// Este arquivo também é incluído pelo build.rs (mesma função dos dois lados).
use sha2::{Digest, Sha256};

const SALT: &[u8] = b"haia-settings-password-v1";
const ROUNDS: u32 = 200_000;

pub fn hash(password: &str) -> String {
    let mut digest = Sha256::new().chain_update(SALT).chain_update(password.as_bytes()).finalize();
    for _ in 0..ROUNDS {
        digest = Sha256::new().chain_update(SALT).chain_update(digest).finalize();
    }
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

#[allow(dead_code)]
pub fn verify(password: &str) -> bool {
    // option_env: este arquivo também é compilado dentro do build.rs,
    // onde o hash ainda não existe.
    let expected = option_env!("UCSN_SETTINGS_HASH").unwrap_or("");
    !expected.is_empty() && hash(password) == expected
}
