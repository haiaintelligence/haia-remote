// Senha da engrenagem com troca remota.
// O app baixa um arquivo assinado (ed25519) com o hash da senha. Só aceita se a
// assinatura bater com a chave pública abaixo (a chave privada fica só no
// servidor da Haia). Sem internet, usa o último arquivo válido salvo; sem
// nenhum, usa o hash embutido no build (SENHA_CONFIG).
use hbb_common::{
    base64::{engine::general_purpose::STANDARD as B64, Engine},
    config::Config,
    serde_json,
    sodiumoxide::crypto::sign,
};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

const URL: &str = "https://raw.githubusercontent.com/haiaintelligence/ucsn-config/main/ucsn/senha.json";
const PUBLIC_KEY: &str = "OpMnvtF22SgfwOvAXtNdxQY3duaSuQ7EgVy4CZUlpOo=";
const CACHE_FILE: &str = "ucsn_senha.json";
const MIN_INTERVAL: Duration = Duration::from_secs(60);

static LAST_FETCH: Mutex<Option<Instant>> = Mutex::new(None);

struct Signed {
    ts: u64,
    hash: String,
    raw: String,
}

fn parse(raw: &str) -> Option<Signed> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let ts = v.get("ts")?.as_u64()?;
    let hash = v.get("hash")?.as_str()?.to_lowercase();
    let sig = B64.decode(v.get("sig")?.as_str()?).ok()?;
    let pk: [u8; 32] = B64.decode(PUBLIC_KEY).ok()?.try_into().ok()?;
    if hash.len() != 64 || sig.len() != 64 {
        return None;
    }
    // Formato "combinado" do libsodium: assinatura (64 bytes) + mensagem.
    let mut signed = sig;
    signed.extend_from_slice(format!("ucsn-senha-v1|{}|{}", ts, hash).as_bytes());
    sign::verify(&signed, &sign::PublicKey(pk)).ok()?;
    Some(Signed { ts, hash, raw: raw.to_owned() })
}

fn load_cache() -> Option<Signed> {
    parse(&std::fs::read_to_string(Config::path(CACHE_FILE)).ok()?)
}

fn fetch() -> Option<Signed> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(4))
            .build()
            .ok()
            .and_then(|c| c.get(URL).send().ok())
            .filter(|r| r.status().is_success())
            .and_then(|r| r.text().ok());
        tx.send(r).ok();
    });
    parse(&rx.recv_timeout(Duration::from_secs(5)).ok()??)
}

fn current() -> Option<Signed> {
    let mut best = load_cache();
    let due = {
        let mut last = LAST_FETCH.lock().unwrap();
        let due = last.map_or(true, |t| t.elapsed() >= MIN_INTERVAL);
        if due {
            *last = Some(Instant::now());
        }
        due
    };
    if due {
        if let Some(new) = fetch() {
            // Nunca volta para um arquivo mais antigo (senha vazada antiga).
            if best.as_ref().map_or(true, |b| new.ts > b.ts) {
                std::fs::write(Config::path(CACHE_FILE), &new.raw).ok();
                best = Some(new);
            }
        }
    }
    best
}

pub fn verify(password: &str) -> bool {
    match current() {
        Some(s) => crate::ucsn_password::hash(password) == s.hash,
        None => crate::ucsn_password::verify(password),
    }
}
