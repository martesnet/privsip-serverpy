#!/usr/bin/env python3
"""Integrační test SIP serveru (UDP). Použití:  python3 tools/sip_test.py [host] [port]
Předpoklad: server běží s ukázkovými uživateli 101/1234 a 102/5678 a SIP_HOST=<host>."""
import hashlib, re, socket, sys, uuid

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 50600
SERVER = (HOST, PORT)
OK = True


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def digest(user, realm, pwd, method, uri, nonce, nc="00000001", cnonce="0a4f113b"):
    ha1, ha2 = md5(f"{user}:{realm}:{pwd}"), md5(f"{method}:{uri}")
    resp = md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
    return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", '
            f'response="{resp}", algorithm=MD5, qop=auth, nc={nc}, cnonce="{cnonce}"')


def parse(text):
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    hdrs = {}
    for l in lines[1:]:
        k, _, v = l.partition(":")
        hdrs.setdefault(k.strip().lower(), []).append(v.strip())
    return lines[0], hdrs, body


def check(name, cond, extra=""):
    global OK
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{extra}]" if (extra and not cond) else ""))
    OK = OK and cond


class UA:
    def __init__(self, user, pwd):
        self.user, self.pwd = user, pwd
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(3)
        self.port = self.sock.getsockname()[1]
        self.contact = f"sip:{user}@127.0.0.1:{self.port}"

    def via(self):
        return f"SIP/2.0/UDP 127.0.0.1:{self.port};branch=z9hG4bK{uuid.uuid4().hex[:12]}"

    def send(self, text):
        self.sock.sendto(text.encode(), SERVER)

    def recv(self):
        return self.sock.recvfrom(65535)[0].decode()

    def request(self, method, uri, to, frm, call_id, cseq, extra=(), body="", via=None):
        h = [f"{method} {uri} SIP/2.0", f"Via: {via or self.via()}", "Max-Forwards: 70",
             f"From: {frm}", f"To: {to}", f"Call-ID: {call_id}", f"CSeq: {cseq} {method}",
             f"Contact: <{self.contact}>"]
        h += list(extra)
        h += [f"Content-Length: {len(body)}", "", body]
        return "\r\n".join(h)

    def register(self, pwd=None, expires=3600):
        pwd = self.pwd if pwd is None else pwd
        uri, aor = f"sip:{HOST}", f"<sip:{self.user}@{HOST}>"
        call_id = uuid.uuid4().hex
        self.send(self.request("REGISTER", uri, aor, aor + ";tag=r1", call_id, 1, [f"Expires: {expires}"]))
        start, h, _ = parse(self.recv())
        if not start.startswith("SIP/2.0 401"):
            return start
        ch = dict(re.findall(r'(\w+)="?([^",]*)"?', h["www-authenticate"][0]))
        auth = digest(self.user, ch["realm"], pwd, "REGISTER", uri, ch["nonce"])
        self.send(self.request("REGISTER", uri, aor, aor + ";tag=r1", call_id, 2,
                               [f"Expires: {expires}", f"Authorization: {auth}"]))
        return parse(self.recv())[0]


def response_for(ua, text, code, reason, extra=()):
    _, h, _ = parse(text)
    to = h["to"][0] + ("" if "tag=" in h["to"][0] else ";tag=callee1")
    lines = [f"SIP/2.0 {code} {reason}"] + [f"Via: {v}" for v in h["via"]]
    lines += [f"From: {h['from'][0]}", f"To: {to}", f"Call-ID: {h['call-id'][0]}", f"CSeq: {h['cseq'][0]}"]
    lines += [f"Record-Route: {r}" for r in h.get("record-route", [])]
    lines += [f"Contact: <{ua.contact}>", *extra, "Content-Length: 0", "", ""]
    return "\r\n".join(lines)


def main():
    a, b = UA("101", "1234"), UA("102", "5678")

    check("REGISTER se špatným heslem -> 403", UA("101", "x").register(pwd="wrong").startswith("SIP/2.0 403"))
    check("REGISTER 101 -> 200", a.register().startswith("SIP/2.0 200"))
    check("REGISTER 102 -> 200", b.register().startswith("SIP/2.0 200"))

    # --- hovor 101 -> 102 přes proxy ---
    call_id = uuid.uuid4().hex
    frm, to = f"<sip:101@{HOST}>;tag=a1", f"<sip:102@{HOST}>"
    a.send(a.request("INVITE", f"sip:102@{HOST}", to, frm, call_id, 1,
                     ["Content-Type: application/sdp"], "v=0\r\n"))
    inv = b.recv()
    s, h, _ = parse(inv)
    check("102 dostal INVITE s Request-URI = jeho Contact", s == f"INVITE {b.contact} SIP/2.0", s)
    check("INVITE má horní Via serveru a Record-Route",
          f"{HOST}:{PORT}" in h["via"][0] and "record-route" in h, str(h.get("via")))
    b.send(response_for(b, inv, 180, "Ringing"))
    b.send(response_for(b, inv, 200, "OK"))
    got = [parse(a.recv())[0] for _ in range(3)]
    check("101 dostal 100, 180 a 200", [g.split()[1] for g in got] == ["100", "180", "200"], str(got))

    ack = a.request("ACK", b.contact, to + ";tag=callee1", frm, call_id, 1,
                    [f"Route: <sip:{HOST}:{PORT};lr>"])
    a.send(ack)
    check("ACK dorazil k 102", parse(b.recv())[0].startswith("ACK "))

    a.send(a.request("BYE", b.contact, to + ";tag=callee1", frm, call_id, 2, [f"Route: <sip:{HOST}:{PORT};lr>"]))
    bye = b.recv()
    check("BYE dorazil k 102", parse(bye)[0].startswith("BYE "))
    b.send(response_for(b, bye, 200, "OK"))
    check("101 dostal 200 na BYE", parse(a.recv())[0].startswith("SIP/2.0 200"))

    # --- hovor na 999 ---
    call_id = uuid.uuid4().hex
    to999 = f"<sip:999@{HOST}>"
    a.send(a.request("INVITE", f"sip:999@{HOST}", to999, frm, call_id, 1))
    s, h, body = parse(a.recv())
    check("999 -> 200 OK se SDP", s.startswith("SIP/2.0 200") and "m=audio" in body, s)
    a.send(a.request("BYE", f"sip:999@{HOST}:{PORT}", to999, frm, call_id, 2))
    check("BYE na 999 -> 200", parse(a.recv())[0].startswith("SIP/2.0 200"))

    # --- neexistující pobočka ---
    a.send(a.request("INVITE", f"sip:555@{HOST}", f"<sip:555@{HOST}>", frm, uuid.uuid4().hex, 1))
    check("neznámá pobočka -> 404", parse(a.recv())[0].startswith("SIP/2.0 404"))

    # --- OPTIONS ---
    a.send(a.request("OPTIONS", f"sip:{HOST}", f"<sip:{HOST}>", frm, uuid.uuid4().hex, 1))
    check("OPTIONS -> 200", parse(a.recv())[0].startswith("SIP/2.0 200"))

    print("\nVÝSLEDEK:", "VŠE V POŘÁDKU" if OK else "NĚCO SELHALO")
    sys.exit(0 if OK else 1)


if __name__ == "__main__":
    try:
        main()
    except socket.timeout:
        print("FAIL  timeout – běží server na", SERVER, "a odpovídá?")
        sys.exit(2)
