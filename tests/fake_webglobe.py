"""A stand-in for the Webglobe API with made up data. Tests never talk to the real one.

python tests/fake_webglobe.py PORT   runs it alone; POST /_test {"fail": [n, how]} makes the n-th following write fail."""
import json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def rec(i, name, typ, data, ttl=3600, aux=0):
    return {"id": i, "zone": 45, "name": name, "type": typ, "data": data, "ttl": ttl, "aux": aux}


def start():
    return {101: {"name": "example.net", "records": [
        rec(1, "", "NS", "ns1.example.org."), rec(2, "", "NS", "ns2.example.org."), rec(3, "", "A", "203.0.114.10"), rec(4, "", "AAAA", "2a00:db8::10"),
        rec(5, "www", "CNAME", "example.net."), rec(6, "", "MX", "mail.example.net.", aux=10), rec(7, "mail", "A", "203.0.114.20"), rec(8, "", "TXT", "v=spf1 mx -all"),
        rec(9, "sel._domainkey", "TXT", "v=DKIM1; k=rsa; p=" + "AbC" * 120), rec(10, "_sip._tcp", "SRV", "5 10 5060 mail.example.net.", aux=5), rec(11, "", "CAA", '0 issue "letsencrypt.org"'),
        rec(12, "old", "A", "203.0.114.30", 600), rec(13, "odd", "ALIAS", "something.example.org")]},
        102: {"name": "example.org", "records": [rec(21, "", "NS", "ns1.example.org."), rec(22, "", "A", "203.0.114.40")]},
        103: {"name": "example.com", "records": None}}


class Fake:
    def __init__(self, port=0):
        self.zones, self.log, self.fail, self.next, self.tokens, self.code, self.logins = start(), [], None, 500, set(), 0, 0
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a): pass

            def out(self, d, code=200):
                b = json.dumps(d).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

            def bad(self, msg, num=0, code=400):
                self.out({"success": False, "status": "ERROR", "error": {"message": msg, "code": num, "data": None}}, code)

            def go(self):
                n = int(self.headers.get("content-length") or 0)
                d = json.loads(self.rfile.read(n) or b"{}")
                p = [x for x in self.path.partition("?")[0].split("/") if x]
                if p == ["_test"]:
                    for k, v in d.items():
                        if k == "zone":
                            fake.zones[v["id"]]["records"] = v["records"]
                        elif k == "reset":
                            fake.zones, fake.log = start(), []
                        else:
                            setattr(fake, k, v)
                    return self.out({"zones": {str(k): v for k, v in fake.zones.items()}, "log": fake.log})
                if p == ["auth", "login"]:
                    fake.logins += 1
                    if fake.code:
                        return self.bad("code needed", fake.code)
                    if d.get("login") != "me@example.net" or d.get("token") != "good-token" and d.get("password") != "good-password":
                        return self.bad("Wrong login or password", 5)
                    k = f"t{len(fake.tokens)}-{time.time()}"; fake.tokens.add(k)
                    return self.out({"success": True, "data": {"token": k, "token_type": "Bearer", "expires_in": 7200}})
                if self.headers.get("authorization", "")[7:] not in fake.tokens:
                    return self.bad("Unauthenticated", 0, 401)
                if p == ["domains"]:
                    return self.out({"success": True, "data": {str(k): v["name"] for k, v in fake.zones.items()}, "all": [{"domain": v["name"], "domain_id": k, "service_description": "Hosting"} for k, v in fake.zones.items()]})
                z = fake.zones.get(int(p[0]))
                if not z or p[1:2] != ["dns"] or len(p) > 3:
                    return self.bad("Not found", 404, 404)
                if self.command == "GET":
                    return self.out({"success": True, "data": {"soa": {"ttl": 3600}, "records": z["records"], "enabled_rr_types": ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SRV", "CAA", "TLSA"], "dnssec": None, "transfer_finished": 0}})
                how = None
                if fake.fail:
                    fake.fail[0] -= 1
                    if fake.fail[0] <= 0:
                        how, fake.fail = fake.fail[1], None
                if how == "refuse":
                    return self.bad("Record already exists", 937)
                fake.log.append([self.command, *p[2:], d])
                if self.command == "POST":
                    fake.next += 1
                    z["records"].append(rec(fake.next, "" if d["name"] == "@" else d["name"], d["type"], d["data"], d.get("ttl", 3600), d.get("aux", 0)))
                    r = {"success": True, "new_id": fake.next}
                else:
                    i = next((k for k, x in enumerate(z["records"]) if x["id"] == int(p[2])), None)
                    if i is None:
                        return self.bad("Record not found", 404)
                    if self.command == "PUT":
                        z["records"][i] = {**z["records"][i], **d, "name": "" if d["name"] == "@" else d["name"]}
                    else:
                        z["records"].pop(i)
                    r = {"success": True}
                if how == "lost":                               # carried out, but the answer never arrives
                    self.close_connection = True
                    return self.connection.close()
                self.out(r)
            do_GET = do_POST = do_PUT = do_DELETE = go
        self.srv = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


if __name__ == "__main__":
    f = Fake(int(sys.argv[1])); print(f.url, flush=True)
    threading.Event().wait()
