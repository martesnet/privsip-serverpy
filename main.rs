//! SIP server (registrátor + proxy) a webové GUI – jen standardní knihovna.
//!
//! Proměnné prostředí:
//!   SIP_BIND        adresa:port pro SIP/UDP         (výchozí 0.0.0.0:50600)
//!   SIP_HOST        adresa, kterou server inzeruje klientům (Via/Record-Route/SDP);
//!                   musí to být IP serveru dosažitelná z telefonů (výchozí 127.0.0.1)
//!   WEB_BIND        adresa:port pro web GUI         (výchozí 127.0.0.1:5000)
//!   ADMIN_PASSWORD  heslo uživatele "admin" do GUI  (výchozí: náhodné, vypíše se)
//!   SIP_DEMO_USERS  0 = nezakládat ukázkové uživatele 101/102

#![forbid(unsafe_code)]

mod md5;
mod sip;
mod state;
mod util;
mod web;

use std::env;
use std::net::{TcpListener, UdpSocket};
use std::process;
use std::sync::{Arc, Mutex};
use std::thread;

fn main() {
    let sip_bind = env::var("SIP_BIND").unwrap_or_else(|_| "0.0.0.0:50600".to_string());
    let sip_host = env::var("SIP_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let web_bind = env::var("WEB_BIND").unwrap_or_else(|_| "127.0.0.1:5000".to_string());
    let admin_pass = env::var("ADMIN_PASSWORD").unwrap_or_else(|_| {
        let p = format!("{:016x}", util::rand_u64());
        println!("[WEB] ADMIN_PASSWORD není nastaveno, vygenerováno: admin / {}", p);
        p
    });

    let mut st = state::AppState::new();
    if env::var("SIP_DEMO_USERS").map(|v| v != "0").unwrap_or(true) {
        let _ = st.add_user("101", "101", "1234");
        let _ = st.add_user("102", "102", "5678");
        println!("[INFO] Založeni ukázkoví uživatelé 101/1234 a 102/5678 – změňte je (SIP_DEMO_USERS=0 je vypne).");
    }
    let shared: state::Shared = Arc::new(Mutex::new(st));

    let sock = UdpSocket::bind(&sip_bind).unwrap_or_else(|e| {
        eprintln!("Nelze otevřít UDP {}: {}", sip_bind, e);
        process::exit(1);
    });
    let port = sock.local_addr().map(|a| a.port()).unwrap_or(50600);
    let sip = sip::Sip::new(sock, Arc::clone(&shared), sip_host, port);
    thread::Builder::new()
        .name("sip".to_string())
        .spawn(move || sip.run())
        .expect("nelze spustit SIP vlákno");

    let listener = TcpListener::bind(&web_bind).unwrap_or_else(|e| {
        eprintln!("Nelze otevřít TCP {}: {}", web_bind, e);
        process::exit(1);
    });
    println!("[WEB] GUI běží na http://{} (uživatel: admin)", web_bind);
    web::serve(listener, shared, admin_pass);
}
