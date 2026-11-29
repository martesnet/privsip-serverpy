//! SIP registrátor + jednoduchá proxy (UDP).
//!
//! * REGISTER s Digest autentizací (MD5, RFC 2617 / 3261)
//! * INVITE mezi registrovanými pobočkami (proxy s Record-Route)
//! * INVITE na 999 = server hovor sám přijme (simulace přehrání, bez RTP)
//! * ACK / BYE / CANCEL / INFO / UPDATE / PRACK a odpovědi se směrují podle Call-ID

use crate::md5::md5_hex;
use crate::state::{lock, CallLeg, Registration, Shared, MAX_LEGS, NONCE_TTL, REALM};
use crate::util::{ct_eq, hash_str, rand_u64};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

pub const ANNOUNCE_EXT: &str = "999";
const MAX_FORWARDS: u32 = 70;
const MAX_EXPIRES: u32 = 3600;
const ALLOW: &str = "INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, INFO, UPDATE, PRACK";

// ---------------------------------------------------------------------------
// Zpráva
// ---------------------------------------------------------------------------

pub struct Header {
    pub name: String,
    pub lname: String,
    pub value: String,
}

pub struct Msg {
    pub start: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

fn expand(l: &str) -> String {
    let s = match l {
        "v" => "via",
        "f" => "from",
        "t" => "to",
        "i" => "call-id",
        "m" => "contact",
        "l" => "content-length",
        "c" => "content-type",
        "k" => "supported",
        other => other,
    };
    s.to_string()
}

fn hdr(name: &str, value: String) -> Header {
    Header {
        name: name.to_string(),
        lname: name.to_ascii_lowercase(),
        value,
    }
}

fn find_sub(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).position(|w| w == needle)
}

impl Msg {
    pub fn parse(data: &[u8]) -> Option<Msg> {
        let (head_bytes, body) = match find_sub(data, b"\r\n\r\n") {
            Some(i) => (&data[..i], data[i + 4..].to_vec()),
            None => (data, Vec::new()),
        };
        let head = String::from_utf8_lossy(head_bytes);
        let mut lines = head.split("\r\n");
        let start = lines.next()?.trim().to_string();
        if start.is_empty() {
            return None; // např. CRLF keep-alive
        }
        let mut headers = Vec::new();
        for line in lines {
            if let Some((n, v)) = line.split_once(':') {
                let name = n.trim().to_string();
                if name.is_empty() {
                    continue;
                }
                let lname = expand(&name.to_ascii_lowercase());
                headers.push(Header {
                    name,
                    lname,
                    value: v.trim().to_string(),
                });
            }
        }
        Some(Msg { start, headers, body })
    }

    pub fn get(&self, l: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.lname == l)
            .map(|h| h.value.as_str())
    }

    pub fn get_all(&self, l: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|h| h.lname == l)
            .map(|h| h.value.as_str())
            .collect()
    }

    pub fn is_response(&self) -> bool {
        self.start.starts_with("SIP/2.0")
    }

    pub fn method(&self) -> &str {
        self.start.split(' ').next().unwrap_or("")
    }

    pub fn ruri(&self) -> &str {
        self.start.split(' ').nth(1).unwrap_or("")
    }

    pub fn status(&self) -> Option<u16> {
        self.start.split(' ').nth(1)?.parse().ok()
    }

    pub fn cseq_method(&self) -> &str {
        self.get("cseq")
            .and_then(|c| c.split_whitespace().nth(1))
            .unwrap_or("")
    }

    pub fn remove_first(&mut self, l: &str) {
        if let Some(i) = self.headers.iter().position(|h| h.lname == l) {
            self.headers.remove(i);
        }
    }

    pub fn insert_top(&mut self, name: &str, value: String) {
        self.headers.insert(0, hdr(name, value));
    }

    pub fn set(&mut self, name: &str, value: String) {
        let l = name.to_ascii_lowercase();
        if let Some(h) = self.headers.iter_mut().find(|h| h.lname == l) {
            h.value = value;
        } else {
            self.headers.push(hdr(name, value));
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512 + self.body.len());
        out.extend_from_slice(self.start.as_bytes());
        out.extend_from_slice(b"\r\n");
        for h in &self.headers {
            out.extend_from_slice(h.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

// ---------------------------------------------------------------------------
// Pomocné parsování
// ---------------------------------------------------------------------------

/// Uživatelská část SIP URI z hlavičky nebo request-URI ("<sip:101@host>;tag=x" -> "101").
pub fn uri_user(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    let start = match lower.find("sip:") {
        Some(i) => i + 4,
        None => lower.find("sips:")? + 5,
    };
    let rest = &s[start..];
    let end = rest
        .find(|c: char| c == '@' || c == '>' || c == ';' || c == ' ')
        .unwrap_or(rest.len());
    if rest.as_bytes().get(end) != Some(&b'@') || end == 0 {
        return None;
    }
    Some(rest[..end].to_string())
}

/// URI z Contact hlavičky ("<sip:a@b:5060>;expires=60" nebo "sip:a@b").
fn contact_uri(c: &str) -> Option<String> {
    if let (Some(a), Some(b)) = (c.find('<'), c.find('>')) {
        if a < b {
            return Some(c[a + 1..b].trim().to_string());
        }
    }
    let t = c.split(';').next()?.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn valid_contact_uri(u: &str) -> bool {
    let l = u.to_ascii_lowercase();
    (l.starts_with("sip:") || l.starts_with("sips:"))
        && u.len() <= 255
        && !u.chars().any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>')
}

fn contact_expires(c: &str) -> Option<u32> {
    let tail = match c.rfind('>') {
        Some(i) => &c[i + 1..],
        None => c,
    };
    let l = tail.to_ascii_lowercase();
    let i = l.find(";expires=")? + ";expires=".len();
    let digits: String = l[i..].chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn via_branch(via: &str) -> String {
    let l = via.to_ascii_lowercase();
    match l.find("branch=") {
        Some(i) => {
            let rest = &via[i + 7..];
            let end = rest.find(|c: char| c == ';' || c == ',' || c == ' ').unwrap_or(rest.len());
            rest[..end].to_string()
        }
        None => via.to_string(),
    }
}

/// Doplní rport/received do horní Via odpovědi (RFC 3581), když o to klient požádal.
fn fix_via(v: &str, src: SocketAddr) -> String {
    let lower = v.to_ascii_lowercase();
    if let Some(i) = lower.find(";rport") {
        let after = i + 6;
        if lower.as_bytes().get(after) != Some(&b'=') {
            return format!("{};rport={};received={}{}", &v[..i], src.port(), src.ip(), &v[after..]);
        }
    }
    v.to_string()
}

/// Parametry z "Digest username=\"x\", realm=\"y\", ..." (klíče malými písmeny).
fn parse_digest(v: &str) -> Option<HashMap<String, String>> {
    let v = v.trim();
    if !v.get(..6).map_or(false, |p| p.eq_ignore_ascii_case("digest")) {
        return None;
    }
    let chars: Vec<char> = v[6..].chars().collect();
    let mut map = HashMap::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i] == ',' || chars[i].is_whitespace()) {
            i += 1;
        }
        let ks = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != ',' {
            i += 1;
        }
        let key: String = chars[ks..i].iter().collect::<String>().trim().to_ascii_lowercase();
        if i >= chars.len() || chars[i] != '=' {
            continue;
        }
        i += 1; // '='
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let val: String;
        if i < chars.len() && chars[i] == '"' {
            i += 1;
            let vs = i;
            while i < chars.len() && chars[i] != '"' {
                i += 1;
            }
            val = chars[vs..i].iter().collect();
            i += 1; // koncová uvozovka
        } else {
            let vs = i;
            while i < chars.len() && chars[i] != ',' {
                i += 1;
            }
            val = chars[vs..i].iter().collect::<String>().trim().to_string();
        }
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    Some(map)
}

fn new_nonce() -> String {
    format!("{:016x}{:016x}", rand_u64(), rand_u64())
}

fn tag_for(call_id: &str) -> String {
    format!("{:x}", hash_str(call_id))
}

/// Sestaví odpověď na požadavek (kopíruje Via, From, To, Call-ID, CSeq).
fn make_response(
    req: &Msg,
    src: SocketAddr,
    code: u16,
    reason: &str,
    to_tag: Option<&str>,
    extra: Vec<(&str, String)>,
    body: Option<(&str, String)>,
) -> Vec<u8> {
    let mut r = Msg {
        start: format!("SIP/2.0 {} {}", code, reason),
        headers: Vec::new(),
        body: Vec::new(),
    };
    for (i, v) in req.get_all("via").into_iter().enumerate() {
        let val = if i == 0 { fix_via(v, src) } else { v.to_string() };
        r.headers.push(hdr("Via", val));
    }
    if let Some(v) = req.get("from") {
        r.headers.push(hdr("From", v.to_string()));
    }
    if let Some(v) = req.get("to") {
        let val = match to_tag {
            Some(t) if !v.to_ascii_lowercase().contains("tag=") => format!("{};tag={}", v, t),
            _ => v.to_string(),
        };
        r.headers.push(hdr("To", val));
    }
    if let Some(v) = req.get("call-id") {
        r.headers.push(hdr("Call-ID", v.to_string()));
    }
    if let Some(v) = req.get("cseq") {
        r.headers.push(hdr("CSeq", v.to_string()));
    }
    if req.method() == "INVITE" && (200..300).contains(&code) {
        for rr in req.get_all("record-route") {
            r.headers.push(hdr("Record-Route", rr.to_string()));
        }
    }
    for (n, v) in extra {
        r.headers.push(hdr(n, v));
    }
    if let Some((ct, b)) = body {
        r.headers.push(hdr("Content-Type", ct.to_string()));
        r.body = b.into_bytes();
    }
    let len = r.body.len();
    r.headers.push(hdr("Content-Length", len.to_string()));
    r.to_bytes()
}

enum Auth {
    Ok,
    Challenge,
    Forbidden,
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub struct Sip {
    sock: UdpSocket,
    state: Shared,
    host: String,
    hostport: String,
    rtp_port: u16,
}

impl Sip {
    pub fn new(sock: UdpSocket, state: Shared, host: String, port: u16) -> Sip {
        let hostport = format!("{}:{}", host, port);
        Sip {
            sock,
            state,
            host,
            hostport,
            rtp_port: 40000,
        }
    }

    pub fn run(&self) {
        println!("[SIP] Server naslouchá na UDP, advertised adresa {}", self.hostport);
        let _ = self.sock.set_read_timeout(Some(Duration::from_secs(1)));
        let mut buf = vec![0u8; 65_535];
        let mut last_clean = Instant::now();
        loop {
            match self.sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    let data = &buf[..n];
                    let res = catch_unwind(AssertUnwindSafe(|| self.handle(data, src)));
                    if res.is_err() {
                        eprintln!("[SIP] interní chyba při zpracování paketu od {}", src);
                    }
                }
                Err(e) => match e.kind() {
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionReset => {}
                    _ => {
                        eprintln!("[SIP] chyba recv: {}", e);
                        std::thread::sleep(Duration::from_millis(100));
                    }
                },
            }
            if last_clean.elapsed() >= Duration::from_secs(30) {
                lock(&self.state).cleanup();
                last_clean = Instant::now();
            }
        }
    }

    fn send(&self, data: &[u8], to: SocketAddr) {
        if let Err(e) = self.sock.send_to(data, to) {
            eprintln!("[SIP] odeslání na {} selhalo: {}", to, e);
        }
    }

    fn reply(&self, req: &Msg, src: SocketAddr, code: u16, reason: &str) {
        self.reply_with(req, src, code, reason, Vec::new(), None);
    }

    fn reply_with(
        &self,
        req: &Msg,
        src: SocketAddr,
        code: u16,
        reason: &str,
        extra: Vec<(&str, String)>,
        body: Option<(&str, String)>,
    ) {
        let tag = tag_for(req.get("call-id").unwrap_or(""));
        let bytes = make_response(req, src, code, reason, Some(&tag), extra, body);
        self.send(&bytes, src);
    }

    fn handle(&self, data: &[u8], src: SocketAddr) {
        let msg = match Msg::parse(data) {
            Some(m) => m,
            None => return,
        };
        if msg.is_response() {
            self.on_response(msg, src);
            return;
        }
        for h in ["via", "from", "to", "call-id", "cseq"] {
            if msg.get(h).is_none() {
                return;
            }
        }
        let method = msg.method().to_ascii_uppercase();
        match method.as_str() {
            "REGISTER" => self.on_register(&msg, src),
            "INVITE" => self.on_invite(msg, src),
            "ACK" | "BYE" | "CANCEL" | "INFO" | "UPDATE" | "PRACK" => self.on_dialog(msg, src),
            "OPTIONS" => self.reply_with(&msg, src, 200, "OK", vec![("Allow", ALLOW.to_string())], None),
            _ => self.reply_with(
                &msg,
                src,
                501,
                "Not Implemented",
                vec![("Allow", ALLOW.to_string())],
                None,
            ),
        }
    }

    // ----- autentizace ------------------------------------------------------

    fn authenticate(&self, msg: &Msg, header: &str, user: &str) -> Auth {
        let params = match msg.get(header).and_then(parse_digest) {
            Some(p) => p,
            None => return Auth::Challenge,
        };
        let st = lock(&self.state);
        let nonce = params.get("nonce").cloned().unwrap_or_default();
        let fresh = match st.nonces.get(&nonce) {
            Some(t) => t.elapsed() < NONCE_TTL,
            None => false,
        };
        if !fresh {
            return Auth::Challenge; // neznámý/prošlý nonce -> nová výzva
        }
        let user_ok = params.get("username").map_or(false, |u| u == user);
        let ha1 = st.users.iter().find(|u| u.id == user).map(|u| u.ha1.clone());
        let ha1 = match (user_ok, ha1) {
            (true, Some(h)) => h,
            _ => return Auth::Forbidden,
        };
        if params.get("realm").map_or(false, |r| r != REALM) {
            return Auth::Forbidden;
        }
        if let Some(a) = params.get("algorithm") {
            if !a.eq_ignore_ascii_case("md5") {
                return Auth::Forbidden;
            }
        }
        let uri = match params.get("uri") {
            Some(u) => u,
            None => return Auth::Forbidden,
        };
        let ha2 = md5_hex(format!("{}:{}", msg.method(), uri).as_bytes());
        let expected = match params.get("qop") {
            Some(q) if q.eq_ignore_ascii_case("auth") => {
                let (nc, cn) = match (params.get("nc"), params.get("cnonce")) {
                    (Some(a), Some(b)) => (a, b),
                    _ => return Auth::Forbidden,
                };
                md5_hex(format!("{}:{}:{}:{}:auth:{}", ha1, nonce, nc, cn, ha2).as_bytes())
            }
            Some(_) => return Auth::Forbidden,
            None => md5_hex(format!("{}:{}:{}", ha1, nonce, ha2).as_bytes()),
        };
        let got = params
            .get("response")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if ct_eq(expected.as_bytes(), got.as_bytes()) {
            Auth::Ok
        } else {
            Auth::Forbidden
        }
    }

    fn challenge(&self, msg: &Msg, src: SocketAddr, proxy: bool) {
        let nonce = new_nonce();
        lock(&self.state).add_nonce(nonce.clone());
        let (code, reason, name) = if proxy {
            (407, "Proxy Authentication Required", "Proxy-Authenticate")
        } else {
            (401, "Unauthorized", "WWW-Authenticate")
        };
        let val = format!(
            "Digest realm=\"{}\", nonce=\"{}\", algorithm=MD5, qop=\"auth\"",
            REALM, nonce
        );
        self.reply_with(msg, src, code, reason, vec![(name, val)], None);
    }

    // ----- REGISTER ---------------------------------------------------------

    fn on_register(&self, msg: &Msg, src: SocketAddr) {
        let user = match msg.get("to").and_then(uri_user) {
            Some(u) => u,
            None => return self.reply(msg, src, 400, "Bad Request"),
        };
        match self.authenticate(msg, "authorization", &user) {
            Auth::Challenge => return self.challenge(msg, src, false),
            Auth::Forbidden => {
                println!("[SIP REGISTER] Odmítnuta registrace {} z {} (špatné údaje)", user, src);
                return self.reply(msg, src, 403, "Forbidden");
            }
            Auth::Ok => {}
        }

        let default_exp = msg
            .get("expires")
            .and_then(|e| e.trim().parse::<u32>().ok())
            .unwrap_or(3600);
        let contact = msg.get("contact").map(|c| c.to_string());

        let contact = match contact {
            None => {
                // dotaz na aktuální vazbu
                let cur = lock(&self.state).registrations.get(&user).map(|r| r.contact.clone());
                let extra = match cur {
                    Some(c) => vec![("Contact", format!("<{}>", c))],
                    None => Vec::new(),
                };
                return self.reply_with(msg, src, 200, "OK", extra, None);
            }
            Some(c) => c,
        };

        if contact.trim() == "*" {
            lock(&self.state).registrations.remove(&user);
            println!("[SIP REGISTER] Uživatel {} odregistrován", user);
            return self.reply(msg, src, 200, "OK");
        }

        let uri = match contact_uri(&contact) {
            Some(u) if valid_contact_uri(&u) => u,
            _ => return self.reply(msg, src, 400, "Bad Request"),
        };
        let exp = contact_expires(&contact).unwrap_or(default_exp).min(MAX_EXPIRES);

        if exp == 0 {
            lock(&self.state).registrations.remove(&user);
            println!("[SIP REGISTER] Uživatel {} odregistrován", user);
        } else {
            lock(&self.state).registrations.insert(
                user.clone(),
                Registration {
                    addr: src,
                    contact: uri.clone(),
                    expires_at: Instant::now() + Duration::from_secs(exp as u64),
                },
            );
            println!("[SIP REGISTER] Uživatel {} zaregistrován z {} (expires {}s)", user, src, exp);
        }
        let extra = vec![("Contact", format!("<{}>;expires={}", uri, exp))];
        self.reply_with(msg, src, 200, "OK", extra, None);
    }

    // ----- INVITE -----------------------------------------------------------

    fn on_invite(&self, mut msg: Msg, src: SocketAddr) {
        let call_id = msg.get("call-id").unwrap_or("").to_string();

        // retransmise nebo re-INVITE existujícího hovoru
        let known = lock(&self.state).legs.contains_key(&call_id);
        if known {
            return self.on_dialog(msg, src);
        }

        let from_user = match msg.get("from").and_then(uri_user) {
            Some(u) => u,
            None => return self.reply(&msg, src, 400, "Bad Request"),
        };

        // volající musí být registrovaný z této adresy, jinak se musí autentizovat
        let trusted = {
            let st = lock(&self.state);
            let t = st
                .registrations
                .get(&from_user)
                .map_or(false, |r| r.addr == src && r.expires_at > Instant::now());
            t
        };
        if !trusted {
            match self.authenticate(&msg, "proxy-authorization", &from_user) {
                Auth::Challenge => return self.challenge(&msg, src, true),
                Auth::Forbidden => {
                    println!("[SIP INVITE] Odmítnut hovor od {} z {} (špatné údaje)", from_user, src);
                    return self.reply(&msg, src, 403, "Forbidden");
                }
                Auth::Ok => {}
            }
        }

        let mf = msg
            .get("max-forwards")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(MAX_FORWARDS);
        if mf == 0 {
            return self.reply(&msg, src, 483, "Too Many Hops");
        }

        let dest = match uri_user(msg.ruri()) {
            Some(d) => d,
            None => return self.reply(&msg, src, 404, "Not Found"),
        };
        println!("[SIP INVITE] Hovor od {} pro {}", from_user, dest);

        // --- číslo 999: hovor přijme server sám ---
        if dest == ANNOUNCE_EXT {
            let full = {
                let mut st = lock(&self.state);
                if st.legs.len() >= MAX_LEGS {
                    true
                } else {
                    let now = Instant::now();
                    st.legs.insert(
                        call_id.clone(),
                        CallLeg {
                            caller: src,
                            callee: None,
                            created: now,
                            answered: Some(now),
                            ended: None,
                        },
                    );
                    st.log_call(&call_id, &from_user, &dest, "Spojeno (999, simulace přehrání)");
                    false
                }
            };
            if full {
                return self.reply(&msg, src, 503, "Service Unavailable");
            }
            println!("[SIP MEDIA] Přehrávám zvuk uživateli {} (simulace, bez RTP)", from_user);
            self.answer_local(&msg, src);
            return;
        }

        // --- hovor na jinou pobočku ---
        let lookup: Result<(SocketAddr, String), (u16, &'static str)> = {
            let st = lock(&self.state);
            let r = match st.find_user(&dest) {
                None => Err((404, "Not Found")),
                Some(u) => match st.registrations.get(&u.id) {
                    Some(reg) if reg.expires_at > Instant::now() => Ok((reg.addr, reg.contact.clone())),
                    _ => Err((480, "Temporarily Unavailable")),
                },
            };
            r
        };
        let (dest_addr, contact) = match lookup {
            Ok(x) => x,
            Err((code, reason)) => {
                lock(&self.state).log_call(
                    &call_id,
                    &from_user,
                    &dest,
                    &format!("Neúspěšné ({})", code),
                );
                return self.reply(&msg, src, code, reason);
            }
        };

        let trying = make_response(&msg, src, 100, "Trying", None, Vec::new(), None);

        let full = {
            let mut st = lock(&self.state);
            if st.legs.len() >= MAX_LEGS {
                true
            } else {
                st.legs.insert(
                    call_id.clone(),
                    CallLeg {
                        caller: src,
                        callee: Some(dest_addr),
                        created: Instant::now(),
                        answered: None,
                        ended: None,
                    },
                );
                st.log_call(&call_id, &from_user, &dest, "Vyzvánění");
                false
            }
        };
        if full {
            return self.reply(&msg, src, 503, "Service Unavailable");
        }

        self.send(&trying, src);

        msg.start = format!("INVITE {} SIP/2.0", contact);
        msg.set("Max-Forwards", (mf - 1).to_string());
        msg.insert_top("Record-Route", format!("<sip:{};lr>", self.hostport));
        self.add_via(&mut msg, &call_id);
        self.send(&msg.to_bytes(), dest_addr);
    }

    /// Přidá naši Via; větev je odvozená deterministicky (INVITE, ACK a CANCEL sdílejí větev).
    fn add_via(&self, msg: &mut Msg, call_id: &str) {
        let top = msg.get("via").map(via_branch).unwrap_or_default();
        let branch = format!("z9hG4bK{:x}", hash_str(&format!("{}|{}", top, call_id)));
        msg.insert_top("Via", format!("SIP/2.0/UDP {};branch={}", self.hostport, branch));
    }

    /// 200 OK s SDP pro hovor, který obsluhuje server sám.
    fn answer_local(&self, msg: &Msg, src: SocketAddr) {
        let call_id = msg.get("call-id").unwrap_or("");
        let sid = hash_str(call_id) & 0xFFFF_FFFF;
        let sdp = format!(
            "v=0\r\no=- {sid} {sid} IN IP4 {host}\r\ns=privsip\r\nc=IN IP4 {host}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\n",
            sid = sid,
            host = self.host,
            port = self.rtp_port
        );
        let extra = vec![
            ("Contact", format!("<sip:{}@{}>", ANNOUNCE_EXT, self.hostport)),
            ("Allow", ALLOW.to_string()),
        ];
        self.reply_with(msg, src, 200, "OK", extra, Some(("application/sdp", sdp)));
    }

    // ----- dialog (ACK, BYE, CANCEL, ...) ----------------------------------

    fn on_dialog(&self, mut msg: Msg, src: SocketAddr) {
        let method = msg.method().to_ascii_uppercase();
        let call_id = msg.get("call-id").unwrap_or("").to_string();
        let leg = lock(&self.state).legs.get(&call_id).cloned();
        let leg = match leg {
            Some(l) => l,
            None => {
                if method != "ACK" {
                    self.reply(&msg, src, 481, "Call/Transaction Does Not Exist");
                }
                return;
            }
        };

        let dest = if src == leg.caller {
            leg.callee
        } else if Some(src) == leg.callee {
            Some(leg.caller)
        } else {
            return; // cizí odesílatel – ignorovat
        };

        let dest = match dest {
            Some(d) => d,
            None => {
                self.on_local_dialog(&msg, src, &method, &call_id);
                return;
            }
        };

        let mf = msg
            .get("max-forwards")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(MAX_FORWARDS);
        if mf == 0 {
            if method != "ACK" {
                self.reply(&msg, src, 483, "Too Many Hops");
            }
            return;
        }

        if method == "BYE" {
            lock(&self.state).end_call(&call_id);
            println!("[SIP BYE] Hovor {} ukončen", call_id);
        }

        msg.set("Max-Forwards", (mf - 1).to_string());
        let route_is_ours = msg
            .get("route")
            .map_or(false, |r| r.contains(self.hostport.as_str()));
        if route_is_ours {
            msg.remove_first("route");
        }
        self.add_via(&mut msg, &call_id);
        self.send(&msg.to_bytes(), dest);
    }

    fn on_local_dialog(&self, msg: &Msg, src: SocketAddr, method: &str, call_id: &str) {
        match method {
            "ACK" => {}
            "BYE" => {
                lock(&self.state).end_call(call_id);
                println!("[SIP BYE] Hovor {} ukončen", call_id);
                self.reply(msg, src, 200, "OK");
            }
            "INVITE" => self.answer_local(msg, src),
            "CANCEL" => self.reply(msg, src, 481, "Call/Transaction Does Not Exist"),
            _ => self.reply(msg, src, 200, "OK"),
        }
    }

    // ----- odpovědi ---------------------------------------------------------

    fn on_response(&self, mut msg: Msg, src: SocketAddr) {
        let call_id = msg.get("call-id").unwrap_or("").to_string();
        let code = match msg.status() {
            Some(c) => c,
            None => return,
        };
        if code == 100 {
            return; // 100 Trying jsme volajícímu poslali sami
        }
        let leg = lock(&self.state).legs.get(&call_id).cloned();
        let leg = match leg {
            Some(l) => l,
            None => return,
        };
        let ours = msg
            .get("via")
            .map_or(false, |v| v.contains(self.hostport.as_str()));
        if !ours {
            return;
        }
        let from_callee = Some(src) == leg.callee;
        let dest = if from_callee {
            leg.caller
        } else if src == leg.caller {
            match leg.callee {
                Some(c) => c,
                None => return,
            }
        } else {
            return;
        };
        msg.remove_first("via");

        if from_callee && msg.cseq_method().eq_ignore_ascii_case("INVITE") {
            let mut st = lock(&self.state);
            match code {
                180 | 183 => st.update_call(&call_id, "Vyzvánění", None),
                200..=299 => st.answer_call(&call_id),
                300..=699 => st.fail_call(&call_id, code),
                _ => {}
            }
        }
        self.send(&msg.to_bytes(), dest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE: &str = "INVITE sip:102@example.com SIP/2.0\r\n\
        v: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKabc;rport\r\n\
        f: <sip:101@example.com>;tag=1\r\n\
        t: <sip:102@example.com>\r\n\
        i: call-1\r\n\
        CSeq: 1 INVITE\r\n\
        l: 0\r\n\r\n";

    #[test]
    fn parse_compact_headers() {
        let m = Msg::parse(INVITE.as_bytes()).unwrap();
        assert_eq!(m.method(), "INVITE");
        assert_eq!(m.ruri(), "sip:102@example.com");
        assert_eq!(m.get("call-id"), Some("call-1"));
        assert_eq!(m.cseq_method(), "INVITE");
        assert!(m.get("via").unwrap().contains("rport"));
    }

    #[test]
    fn keepalive_is_ignored() {
        assert!(Msg::parse(b"\r\n\r\n").is_none());
    }

    #[test]
    fn uri_users() {
        assert_eq!(uri_user("\"Petr\" <sip:101@host>;tag=x").as_deref(), Some("101"));
        assert_eq!(uri_user("sip:102@10.0.0.1:5060").as_deref(), Some("102"));
        assert_eq!(uri_user("sip:host"), None);
        assert_eq!(uri_user("<sip:@host>"), None);
    }

    #[test]
    fn contact_parsing() {
        assert_eq!(contact_uri("<sip:101@10.0.0.1:5060>;expires=60").as_deref(), Some("sip:101@10.0.0.1:5060"));
        assert_eq!(contact_expires("<sip:101@10.0.0.1>;expires=60"), Some(60));
        assert_eq!(contact_expires("<sip:101@10.0.0.1>"), None);
        assert!(valid_contact_uri("sip:101@10.0.0.1:5060"));
        assert!(!valid_contact_uri("http://evil"));
    }

    #[test]
    fn digest_header_parsing() {
        let p = parse_digest(
            "Digest username=\"101\", realm=\"privsip\", nonce=\"a,b\", uri=\"sip:x\", qop=auth, nc=00000001, response=\"abc\"",
        )
        .unwrap();
        assert_eq!(p["username"], "101");
        assert_eq!(p["nonce"], "a,b");
        assert_eq!(p["qop"], "auth");
        assert_eq!(p["nc"], "00000001");
    }

    #[test]
    fn rport_fix() {
        let src: SocketAddr = "1.2.3.4:5555".parse().unwrap();
        assert_eq!(
            fix_via("SIP/2.0/UDP 10.0.0.1:5060;rport;branch=z9hG4bKx", src),
            "SIP/2.0/UDP 10.0.0.1:5060;rport=5555;received=1.2.3.4;branch=z9hG4bKx"
        );
    }

    #[test]
    fn response_copies_headers() {
        let m = Msg::parse(INVITE.as_bytes()).unwrap();
        let src: SocketAddr = "1.2.3.4:5555".parse().unwrap();
        let r = make_response(&m, src, 404, "Not Found", Some("tg"), Vec::new(), None);
        let s = String::from_utf8(r).unwrap();
        assert!(s.starts_with("SIP/2.0 404 Not Found\r\n"));
        assert!(s.contains("To: <sip:102@example.com>;tag=tg\r\n"));
        assert!(s.contains("Content-Length: 0\r\n\r\n"));
    }
}
