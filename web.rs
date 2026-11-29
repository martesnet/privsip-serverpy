//! Minimalistické webové GUI (HTTP/1.1, jen standardní knihovna).
//!
//! Ochrana: HTTP Basic (uživatel "admin"), kontrola Origin u POST (CSRF),
//! escapování veškerého výstupu (XSS), limity velikosti a počtu spojení.

use crate::state::{lock, AppState, Shared};
use crate::util::{base64_decode, ct_eq, form_get, html_escape, parse_form};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_CONN: usize = 64;
const MAX_LINE: u64 = 8192;
const MAX_HEADERS: usize = 64;
const MAX_BODY: usize = 16 * 1024;

const PAGE: &str = r#"<!DOCTYPE html>
<html lang="cs"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SIP Server Web GUI</title>
<style>
body{font-family:system-ui,sans-serif;background:#f5f6f8;margin:0;color:#222}
main{max-width:1000px;margin:2rem auto;padding:0 1rem}
.card{background:#fff;border-radius:8px;box-shadow:0 1px 3px #0002;padding:1rem 1.2rem;margin-bottom:1.2rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #e3e3e3}
label{display:block;margin:.5rem 0 .2rem}input{width:100%;box-sizing:border-box;padding:.4rem}
button{padding:.45rem .9rem;border:0;border-radius:4px;background:#0d6efd;color:#fff;cursor:pointer}
button.danger{background:#dc3545;padding:.2rem .6rem}.err{background:#fde2e4;border-radius:4px;padding:.6rem;margin-bottom:1rem}
.badge{background:#cff4fc;border-radius:4px;padding:.1rem .4rem}
.grid{display:grid;grid-template-columns:1fr 2fr;gap:1.2rem}@media(max-width:800px){.grid{grid-template-columns:1fr}}
</style></head><body><main>
<h1>📞 SIP Server &amp; Web GUI</h1>
@@MSG@@
<div class="grid">
<div class="card"><h3>Přidat telefon / uživatele</h3>
<form method="post" action="/add_user">
<label>ID / Uživatelské jméno</label><input name="id" required maxlength="32">
<label>Heslo</label><input type="password" name="secret" required minlength="4" maxlength="128">
<label>Pobočka (klapka)</label><input name="extension" required maxlength="32">
<p><button type="submit">Uložit</button></p></form></div>
<div class="card"><h3>Registrovaní uživatelé</h3>
<table><thead><tr><th>ID</th><th>Pobočka</th><th>Stav</th><th></th></tr></thead><tbody>
@@USERS@@
</tbody></table></div></div>
<div class="card"><h3>Přehled hovorů (posledních 200, čas UTC)</h3>
<table><thead><tr><th>Odkud</th><th>Kam</th><th>Čas</th><th>Doba</th><th>Stav</th></tr></thead><tbody>
@@CALLS@@
</tbody></table></div>
</main></body></html>"#;

struct Req {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Resp {
    code: u16,
    reason: &'static str,
    headers: Vec<(&'static str, String)>,
    body: String,
}

impl Resp {
    fn new(code: u16, reason: &'static str, ctype: &str, body: String) -> Resp {
        Resp {
            code,
            reason,
            headers: vec![("Content-Type", ctype.to_string())],
            body,
        }
    }

    fn html(code: u16, reason: &'static str, body: String) -> Resp {
        Resp::new(code, reason, "text/html; charset=utf-8", body)
    }

    fn text(code: u16, reason: &'static str, msg: &str) -> Resp {
        Resp::new(code, reason, "text/plain; charset=utf-8", format!("{}\n", msg))
    }

    fn redirect(to: &str) -> Resp {
        let mut r = Resp::new(303, "See Other", "text/plain; charset=utf-8", String::new());
        r.headers.push(("Location", to.to_string()));
        r
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", self.code, self.reason);
        for (k, v) in &self.headers {
            head.push_str(&format!("{}: {}\r\n", k, v));
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\
             Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
             Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\r\n",
            self.body.len()
        ));
        let mut out = head.into_bytes();
        out.extend_from_slice(self.body.as_bytes());
        out
    }
}

struct ConnGuard(Arc<AtomicUsize>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn serve(listener: TcpListener, state: Shared, admin_pass: String) {
    let active = Arc::new(AtomicUsize::new(0));
    let admin_pass = Arc::new(admin_pass);
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(_) => continue,
        };
        if active.load(Ordering::Relaxed) >= MAX_CONN {
            continue; // stream se zahodí = spojení se zavře
        }
        active.fetch_add(1, Ordering::Relaxed);
        let guard = ConnGuard(Arc::clone(&active));
        let state = Arc::clone(&state);
        let pass = Arc::clone(&admin_pass);
        let spawned = thread::Builder::new().spawn(move || {
            let _guard = guard;
            let _ = handle_conn(stream, &state, &pass);
        });
        if spawned.is_err() {
            eprintln!("[WEB] nelze vytvořit vlákno pro spojení");
        }
    }
}

fn handle_conn(stream: TcpStream, state: &Shared, admin_pass: &str) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut reader = BufReader::new(stream.try_clone()?);
    let resp = match read_request(&mut reader, deadline) {
        Ok(req) => route(&req, state, admin_pass),
        Err((code, reason)) => Resp::text(code, reason, reason),
    };
    let mut w = stream;
    w.write_all(&resp.to_bytes())?;
    w.flush()
}

fn read_line_limited<R: BufRead>(r: &mut R, line: &mut String) -> Result<usize, (u16, &'static str)> {
    line.clear();
    let n = r
        .by_ref()
        .take(MAX_LINE)
        .read_line(line)
        .map_err(|_| (408u16, "Request Timeout"))?;
    if n as u64 >= MAX_LINE && !line.ends_with('\n') {
        return Err((431, "Request Header Fields Too Large"));
    }
    Ok(n)
}

fn read_request<R: BufRead>(r: &mut R, deadline: Instant) -> Result<Req, (u16, &'static str)> {
    let mut line = String::new();
    if read_line_limited(r, &mut line)? == 0 {
        return Err((400, "Bad Request"));
    }
    let mut parts = line.trim_end().split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    if method.is_empty() || !path.starts_with('/') {
        return Err((400, "Bad Request"));
    }

    let mut headers = HashMap::new();
    loop {
        if Instant::now() > deadline {
            return Err((408, "Request Timeout"));
        }
        let n = read_line_limited(r, &mut line)?;
        let l = line.trim_end();
        if n == 0 || l.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err((431, "Request Header Fields Too Large"));
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let len = match headers.get("content-length") {
        Some(v) => v.parse::<usize>().map_err(|_| (400u16, "Bad Request"))?,
        None => 0,
    };
    if len > MAX_BODY {
        return Err((413, "Payload Too Large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|_| (408u16, "Request Timeout"))?;
    Ok(Req {
        method,
        path,
        headers,
        body,
    })
}

fn authorized(req: &Req, admin_pass: &str) -> bool {
    let h = match req.headers.get("authorization") {
        Some(h) => h,
        None => return false,
    };
    let b64 = match h.strip_prefix("Basic ") {
        Some(b) => b,
        None => return false,
    };
    let decoded = match base64_decode(b64) {
        Some(d) => d,
        None => return false,
    };
    let expected = format!("admin:{}", admin_pass);
    ct_eq(&decoded, expected.as_bytes())
}

fn same_origin(req: &Req) -> bool {
    match req.headers.get("origin") {
        None => true,
        Some(o) => {
            let host = req.headers.get("host").map(|s| s.as_str()).unwrap_or("");
            o.strip_prefix("http://")
                .or_else(|| o.strip_prefix("https://"))
                .map_or(false, |h| h == host)
        }
    }
}

fn route(req: &Req, state: &Shared, admin_pass: &str) -> Resp {
    if !authorized(req, admin_pass) {
        let mut r = Resp::text(401, "Unauthorized", "Vyžadováno přihlášení (uživatel: admin)");
        r.headers
            .push(("WWW-Authenticate", "Basic realm=\"SIP GUI\", charset=\"UTF-8\"".to_string()));
        return r;
    }
    if req.method == "POST" && !same_origin(req) {
        return Resp::text(403, "Forbidden", "Cross-origin požadavek zamítnut");
    }
    let path = req.path.split('?').next().unwrap_or("/");
    match (req.method.as_str(), path) {
        ("GET", "/") => {
            let st = lock(state);
            Resp::html(200, "OK", render_index(&st, None))
        }
        ("POST", "/add_user") => {
            let body = String::from_utf8_lossy(&req.body).into_owned();
            let form = parse_form(&body);
            let id = form_get(&form, "id").unwrap_or("").trim().to_string();
            let ext = form_get(&form, "extension").unwrap_or("").trim().to_string();
            let secret = form_get(&form, "secret").unwrap_or("").to_string();
            let mut st = lock(state);
            match st.add_user(&id, &ext, &secret) {
                Ok(()) => Resp::redirect("/"),
                Err(msg) => Resp::html(400, "Bad Request", render_index(&st, Some(msg))),
            }
        }
        ("POST", "/delete_user") => {
            let body = String::from_utf8_lossy(&req.body).into_owned();
            let form = parse_form(&body);
            let id = form_get(&form, "id").unwrap_or("");
            lock(state).delete_user(id);
            Resp::redirect("/")
        }
        ("POST", "/simulate_call") => simulate_call(req, state),
        _ => Resp::text(404, "Not Found", "Not Found"),
    }
}

/// Zachovaný ladicí endpoint: přidá do logu hovorů simulovaný hovor.
/// Přijímá JSON {"from":"101","to":"999"} i formulář.
fn simulate_call(req: &Req, state: &Shared) -> Resp {
    let body = String::from_utf8_lossy(&req.body).into_owned();
    let is_json = req
        .headers
        .get("content-type")
        .map_or(false, |c| c.to_ascii_lowercase().contains("json"));
    let (from, to) = if is_json {
        (json_str_field(&body, "from"), json_str_field(&body, "to"))
    } else {
        let f = parse_form(&body);
        (
            form_get(&f, "from").map(|s| s.to_string()),
            form_get(&f, "to").map(|s| s.to_string()),
        )
    };
    let (from, to) = match (from, to) {
        (Some(f), Some(t)) if crate::util::valid_ident(&f) && crate::util::valid_ident(&t) => (f, t),
        _ => {
            return Resp::new(
                400,
                "Bad Request",
                "application/json",
                "{\"status\":\"error\",\"message\":\"chybí nebo je neplatné from/to\"}".to_string(),
            )
        }
    };
    let call_id = format!("sim-{:x}", crate::util::rand_u64());
    lock(state).log_call(&call_id, &from, &to, "Přehrán MP3 soubor (simulace)");
    Resp::new(
        200,
        "OK",
        "application/json",
        format!(
            "{{\"status\":\"success\",\"message\":\"Simulovaný hovor {} -> {} zaznamenán\"}}",
            from, to
        ),
    )
}

/// Velmi jednoduché čtení řetězcové hodnoty z plochého JSON objektu (bez escape sekvencí).
fn json_str_field(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let i = body.find(&pat)? + pat.len();
    let rest = body[i..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let val = &rest[..end];
    if val.contains('\\') {
        None
    } else {
        Some(val.to_string())
    }
}

fn render_index(st: &AppState, msg: Option<&str>) -> String {
    let now = Instant::now();
    let mut users = String::new();
    for u in &st.users {
        let reg = st
            .registrations
            .get(&u.id)
            .filter(|r| r.expires_at > now)
            .map(|r| format!("registrován ({})", r.addr))
            .unwrap_or_else(|| "offline".to_string());
        users.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td><form method=\"post\" action=\"/delete_user\" style=\"margin:0\">\
             <input type=\"hidden\" name=\"id\" value=\"{}\"><button class=\"danger\">Smazat</button></form></td></tr>\n",
            html_escape(&u.id),
            html_escape(&u.extension),
            html_escape(&reg),
            html_escape(&u.id)
        ));
    }
    let mut calls = String::new();
    for c in &st.calls {
        calls.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge\">{}</span></td></tr>\n",
            html_escape(&c.from),
            html_escape(&c.to),
            html_escape(&c.time),
            html_escape(&c.duration),
            html_escape(&c.status)
        ));
    }
    let banner = match msg {
        Some(m) => format!("<div class=\"err\">{}</div>", html_escape(m)),
        None => String::new(),
    };
    PAGE.replace("@@MSG@@", &banner)
        .replace("@@USERS@@", &users)
        .replace("@@CALLS@@", &calls)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_fields() {
        let b = "{\"from\": \"101\", \"to\":\"999\"}";
        assert_eq!(json_str_field(b, "from").as_deref(), Some("101"));
        assert_eq!(json_str_field(b, "to").as_deref(), Some("999"));
        assert_eq!(json_str_field(b, "x"), None);
    }

    #[test]
    fn page_escapes_user_input() {
        let mut st = AppState::new();
        st.log_call("c", "<script>", "x", "\"&");
        let html = render_index(&st, Some("<b>"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&lt;b&gt;"));
    }

    #[test]
    fn request_parsing() {
        let raw = b"POST /add_user HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nid=ab";
        let mut r = std::io::Cursor::new(&raw[..]);
        let req = read_request(&mut r, Instant::now() + Duration::from_secs(5)).ok().unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/add_user");
        assert_eq!(req.body, b"id=ab");
    }
}
