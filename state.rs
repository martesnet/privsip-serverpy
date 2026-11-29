//! Sdílený stav aplikace (uživatelé, registrace, hovory) mezi SIP a webovou částí.

use crate::md5::md5_hex;
use crate::util::{format_utc, now_secs, valid_ident};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const REALM: &str = "privsip";
pub const NONCE_TTL: Duration = Duration::from_secs(300);
const MAX_CALL_LOG: usize = 200;
const MAX_NONCES: usize = 10_000;
pub const MAX_LEGS: usize = 5_000;
const ENDED_LEG_KEEP: Duration = Duration::from_secs(32);
const STALE_LEG: Duration = Duration::from_secs(4 * 3600);

pub struct User {
    pub id: String,
    pub extension: String,
    /// MD5(id:realm:heslo) – heslo samotné se neukládá a nezobrazuje.
    pub ha1: String,
}

pub struct Call {
    pub call_id: String,
    pub from: String,
    pub to: String,
    pub time: String,
    pub duration: String,
    pub status: String,
}

pub struct Registration {
    pub addr: SocketAddr,
    pub contact: String,
    pub expires_at: Instant,
}

/// Stav jednoho hovoru (dialogu) pro směrování BYE/ACK/odpovědí.
#[derive(Clone)]
pub struct CallLeg {
    pub caller: SocketAddr,
    /// None = hovor obsluhuje server sám (číslo 999).
    pub callee: Option<SocketAddr>,
    pub created: Instant,
    pub answered: Option<Instant>,
    pub ended: Option<Instant>,
}

pub struct AppState {
    pub users: Vec<User>,
    pub calls: VecDeque<Call>,
    pub registrations: HashMap<String, Registration>,
    pub legs: HashMap<String, CallLeg>,
    pub nonces: HashMap<String, Instant>,
}

pub type Shared = Arc<Mutex<AppState>>;

/// Zámek odolný proti "otrávení" (panika jiného vlákna nesmí shodit celý server).
pub fn lock(s: &Shared) -> MutexGuard<'_, AppState> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn make_ha1(id: &str, secret: &str) -> String {
    md5_hex(format!("{}:{}:{}", id, REALM, secret).as_bytes())
}

impl AppState {
    pub fn new() -> Self {
        AppState {
            users: Vec::new(),
            calls: VecDeque::new(),
            registrations: HashMap::new(),
            legs: HashMap::new(),
            nonces: HashMap::new(),
        }
    }

    pub fn add_user(&mut self, id: &str, extension: &str, secret: &str) -> Result<(), &'static str> {
        if !valid_ident(id) {
            return Err("ID smí obsahovat jen písmena, číslice, '.', '_' a '-' (max 32 znaků).");
        }
        if !valid_ident(extension) {
            return Err("Pobočka smí obsahovat jen písmena, číslice, '.', '_' a '-' (max 32 znaků).");
        }
        if secret.len() < 4 || secret.len() > 128 {
            return Err("Heslo musí mít 4 až 128 znaků.");
        }
        if extension == crate::sip::ANNOUNCE_EXT {
            return Err("Pobočka 999 je vyhrazena pro přehrávání zvuku.");
        }
        if self.users.iter().any(|u| u.id == id) {
            return Err("Uživatel s tímto ID už existuje.");
        }
        if self.users.iter().any(|u| u.extension == extension) {
            return Err("Tato pobočka je už přiřazena.");
        }
        self.users.push(User {
            id: id.to_string(),
            extension: extension.to_string(),
            ha1: make_ha1(id, secret),
        });
        Ok(())
    }

    pub fn delete_user(&mut self, id: &str) -> bool {
        let before = self.users.len();
        self.users.retain(|u| u.id != id);
        self.registrations.remove(id);
        self.users.len() != before
    }

    /// Hledá podle pobočky, jako záložní variantu podle ID.
    pub fn find_user(&self, ext_or_id: &str) -> Option<&User> {
        self.users
            .iter()
            .find(|u| u.extension == ext_or_id)
            .or_else(|| self.users.iter().find(|u| u.id == ext_or_id))
    }

    pub fn add_nonce(&mut self, nonce: String) {
        if self.nonces.len() >= MAX_NONCES {
            self.nonces.retain(|_, t| t.elapsed() < NONCE_TTL);
            if self.nonces.len() >= MAX_NONCES {
                self.nonces.clear();
            }
        }
        self.nonces.insert(nonce, Instant::now());
    }

    pub fn log_call(&mut self, call_id: &str, from: &str, to: &str, status: &str) {
        self.calls.push_front(Call {
            call_id: call_id.to_string(),
            from: from.to_string(),
            to: to.to_string(),
            time: format_utc(now_secs()),
            duration: "-".to_string(),
            status: status.to_string(),
        });
        while self.calls.len() > MAX_CALL_LOG {
            self.calls.pop_back();
        }
    }

    pub fn update_call(&mut self, call_id: &str, status: &str, duration: Option<String>) {
        if let Some(c) = self.calls.iter_mut().find(|c| c.call_id == call_id) {
            c.status = status.to_string();
            if let Some(d) = duration {
                c.duration = d;
            }
        }
    }

    pub fn answer_call(&mut self, call_id: &str) {
        if let Some(l) = self.legs.get_mut(call_id) {
            if l.answered.is_none() {
                l.answered = Some(Instant::now());
            }
        }
        self.update_call(call_id, "Spojeno", None);
    }

    pub fn fail_call(&mut self, call_id: &str, code: u16) {
        if let Some(l) = self.legs.get_mut(call_id) {
            if l.ended.is_none() {
                l.ended = Some(Instant::now());
            }
        }
        let status = if code == 487 {
            "Zrušeno".to_string()
        } else {
            format!("Neúspěšné ({})", code)
        };
        self.update_call(call_id, &status, None);
    }

    pub fn end_call(&mut self, call_id: &str) {
        let mut dur = None;
        let mut first_end = false;
        if let Some(l) = self.legs.get_mut(call_id) {
            if l.ended.is_none() {
                l.ended = Some(Instant::now());
                dur = l.answered.map(|a| format!("{}s", a.elapsed().as_secs()));
                first_end = true;
            }
        }
        if first_end {
            self.update_call(call_id, "Ukončeno", Some(dur.unwrap_or_else(|| "0s".to_string())));
        }
    }

    /// Úklid prošlých registrací, nonce a ukončených hovorů.
    pub fn cleanup(&mut self) {
        let now = Instant::now();
        self.registrations.retain(|_, r| r.expires_at > now);
        self.nonces.retain(|_, t| t.elapsed() < NONCE_TTL);

        let stale: Vec<String> = self
            .legs
            .iter()
            .filter(|(_, l)| l.ended.is_none() && l.created.elapsed() >= STALE_LEG)
            .map(|(k, _)| k.clone())
            .collect();
        for id in stale {
            self.update_call(&id, "Vypršelo (bez BYE)", None);
        }
        self.legs.retain(|_, l| match l.ended {
            Some(e) => e.elapsed() < ENDED_LEG_KEEP,
            None => l.created.elapsed() < STALE_LEG,
        });
    }
}
