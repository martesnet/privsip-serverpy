# SIP server + web GUI v Rustu (bez externích závislostí)

Přepis Python/Flask notebooku `sip_server.ipynb` (SIP registrátor/proxy na UDP 50600 + admin GUI na :5000).
Používá jen standardní knihovnu → `cargo build` nepotřebuje stahovat žádné crates.

## Spuštění
```bash
cargo run --release
# typicky:
SIP_HOST=192.168.1.10 ADMIN_PASSWORD=tajne cargo run --release
```
| proměnná | výchozí | význam |
|---|---|---|
| `SIP_BIND` | `0.0.0.0:50600` | UDP adresa SIP serveru |
| `SIP_HOST` | `127.0.0.1` | IP serveru, kterou uvidí telefony (Via/Record-Route/SDP) |
| `WEB_BIND` | `127.0.0.1:5000` | adresa GUI (přihlášení `admin` + `ADMIN_PASSWORD`) |
| `ADMIN_PASSWORD` | náhodné (vypíše se) | heslo do GUI |
| `SIP_DEMO_USERS` | zapnuto | `0` = nezakládat ukázkové uživatele 101/1234, 102/5678 |

## Testy
```bash
cargo test                                   # jednotkové testy (MD5, digest RFC 2617, parser, escapování…)
SIP_HOST=127.0.0.1 cargo run --release &     # server
python3 tools/sip_test.py 127.0.0.1 50600    # integrační test: REGISTER, hovor 101->102, 999, 404, OPTIONS
```

## Co se změnilo oproti Pythonu (opravené chyby)
* **Heslo se vůbec nekontrolovalo** – stačilo znát ID. Teď SIP Digest (MD5, qop=auth), 401/407 výzvy, 403 při špatném hesle.
* GUI **zobrazovalo hesla** a bylo otevřené všem na `0.0.0.0` → teď ukládá jen HA1 hash, běží na `127.0.0.1`, vyžaduje Basic přihlášení, kontroluje Origin (CSRF); mazání je POST místo GET.
* **Pobočka (`extension`) se nepoužívala** – volalo se podle ID. Teď se vytáčí podle pobočky.
* Volající se bral z hlavičky `From` bez ověření (podvrhnutelné) → musí být registrovaný ze stejné adresy, nebo projít 407.
* **Odpovědi od volaného se nikdy nepřeposílaly** (parser je bral jako požadavek) → proxy teď směruje odpovědi, ACK, BYE, CANCEL, re-INVITE podle Call-ID, přidává Via a Record-Route, hlídá Max-Forwards, posílá 100 Trying.
* Hovor na 999 odpověděl `200 OK` bez SDP, bez To-tagu a BYE zůstal bez odpovědi → doplněno SDP, tag, 200 na BYE.
* `except: pass` polykal všechny chyby → logování + `catch_unwind`.
* Registrace nikdy nevypršely, logy hovorů rostly donekonečna → `Expires`, úklid každých 30 s, log omezen na 200 položek.
* Chybějící/kompaktní hlavičky (`v`, `f`, `t`, `i`, `m`) a více `Via` → ošetřeno; `rport/received` doplněno.
* Výstup GUI je escapovaný (v Rustu by `format!` bez escapování byl XSS); vstupy se validují, duplicity se odmítají.
* Původní Rust pokus v notebooku byl useknutý uprostřed HTML šablony a vyžadoval `axum/tokio`; tady je kompletní.

## Optimalizace
Žádné regexy ani kopírování řetězců na každý paket, jeden 64 KB buffer, zámek se drží jen krátce (odesílání mimo zámek),
vlákno na spojení s limitem 64 spojení pro web, `opt-level=3`, LTO, `strip`.

## Omezení
* **Zvuk se nepřehrává** – stejně jako v originále jde u čísla 999 o simulaci (signalizace + SDP, žádný RTP/MP3).
* UDP only, žádné TLS/TCP, žádný NAT traversal/RTP proxy (médium si telefony posílají přímo).
* Stav je jen v paměti; časy v logu jsou UTC.
* Demo hesla 1234/5678 změňte; SIP port nevystavujte do internetu bez firewallu.
