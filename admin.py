"""Console web d'administration (HTTPS + mot de passe). N'affiche jamais les clés SKIP."""
import base64, collections, functools, hashlib, hmac, json, logging, os, re, secrets, ssl, threading, time
import urllib.error, urllib.request
from pathlib import Path
from urllib.parse import quote, urlsplit

import skip_server as s

IDENTITY_RE = re.compile(r"[A-Za-z0-9._-]{1,32}")  # 32 : taille d'un SystemID SKIP
UI = Path(__file__).with_name("ui.html")
LOGO = Path(__file__).with_name("logo.png")
BLANK = "data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw=="


@functools.lru_cache(maxsize=1)
def page():
    """Page de la console, logo intégré (aucune requête supplémentaire). Sans logo.png : pas d'image."""
    uri = BLANK
    if LOGO.exists():
        uri = "data:image/png;base64," + base64.b64encode(LOGO.read_bytes()).decode()
    return UI.read_text(encoding="utf-8").replace("{{LOGO}}", uri).encode()


class Journal(logging.Handler):
    def __init__(self):
        super().__init__(logging.INFO)
        self.lines = collections.deque(maxlen=300)

    def emit(self, record):
        self.lines.append({"time": record.created, "level": record.levelname,
                           "message": record.getMessage()})


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${digest.hex()}"


class Admin:
    def __init__(self, cfg, provider, psks):
        self.cfg, self.provider, self.psks = cfg, provider, psks
        self.psk_file = Path(cfg["psk_file"])
        self.password_hash = Path(cfg["admin"]["password_file"]).read_text().strip()
        self.lock = threading.Lock()
        self.started = time.time()
        self.failures = collections.deque(maxlen=10)
        self.journal = Journal()
        s.log.addHandler(self.journal)

    def check(self, header):
        """True / False, ou None si trop d'échecs récents."""
        now = time.monotonic()
        with self.lock:
            if len(self.failures) == 10 and now - self.failures[0] < 60:
                return None
        try:
            scheme, value = header.split(" ", 1)
            user, password = base64.b64decode(value).decode().split(":", 1)
            salt = bytes.fromhex(self.password_hash.split("$")[0])
            ok = scheme == "Basic" and user == "admin" and hmac.compare_digest(
                hash_password(password, salt), self.password_hash)
        except (ValueError, AttributeError):
            return False
        if not ok:
            with self.lock:
                self.failures.append(now)
        return ok

    def status(self):
        backend = self.provider.backend
        return {"localSystemID": self.provider.local, "backend": self.cfg["backend"],
                "algorithm": backend.algorithm, "uptime": int(time.time() - self.started),
                "pending": backend.pending() if isinstance(backend, s.KeyStore) else None,
                "stats": dict(self.provider.stats),
                "relations": self.provider.relations.snapshot(getattr(backend, "ttl", 300),
                                                              self.provider.hub),
                "peers": list(self.provider.peers), "routers": sorted(self.psks),
                "skipPort": self.cfg["admin"].get("published_skip_port",
                                                  self.cfg.get("skip_port", 8443)),
                "serviceVpn": self.cfg["admin"].get("service_vpn"),
                "journal": list(self.journal.lines)[::-1]}

    def _save(self, psks):
        tmp = self.psk_file.with_suffix(".tmp")
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
            fh.writelines(f"{i}:{k.hex()}\n" for i, k in sorted(psks.items()))
        os.replace(tmp, self.psk_file)

    def add_router(self, identity):
        if not isinstance(identity, str) or not IDENTITY_RE.fullmatch(identity):
            raise s.KeyError_(400, "Identité invalide : 1 à 32 caractères parmi A-Z a-z 0-9 . _ -")
        with self.lock:
            if identity in self.psks:
                raise s.KeyError_(400, "Cette identité existe déjà")
            if self.cfg.get("psk_mode") == "shared" and self.psks:
                key = next(iter(self.psks.values()))  # même clé pour tous, seule l'identité change
            else:
                key = secrets.token_hex(24).encode()  # texte : utilisable avec "key 0"
            self._save({**self.psks, identity: key})  # disque d'abord : pas d'état à moitié
            self.psks[identity] = key
        s.log.info("administration : routeur %s ajouté", identity)
        return {"identity": identity, "psk": key.decode()}

    def delete_router(self, identity):
        with self.lock:
            if identity not in self.psks:
                raise s.KeyError_(400, "Identité inconnue")
            if len(self.psks) == 1:
                raise s.KeyError_(400, "Impossible de supprimer la dernière PSK")
            self._save({i: k for i, k in self.psks.items() if i != identity})
            del self.psks[identity]
            if self.provider.hub:
                self.provider.backend.forget(identity)
                self.provider.relations.forget(identity)
        s.log.info("administration : routeur %s supprimé", identity)
        return {"ok": True}

    def test_peer(self, peer):
        """Teste la liaison sans consommer ni créer de clé."""
        if peer not in self.provider.peers:
            raise s.KeyError_(400, "Pair inconnu")
        backend = self.provider.backend
        if self.cfg["backend"] == "sync":
            url = backend.peers[peer]["url"]
        else:
            sae = quote(backend.peers[peer]["sae_id"], safe="")
            url = f"{backend.url}/api/v1/keys/{sae}/status"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                             urllib.request.HTTPSHandler(context=backend.ctx))
        try:
            opener.open(url, timeout=4).close()
        except urllib.error.HTTPError as exc:
            # le port de synchro n'accepte que POST : 501 prouve que le mTLS a réussi
            if not (self.cfg["backend"] == "sync" and exc.code == 501):
                return {"ok": False, "detail": f"HTTP {exc.code}"}
        except Exception as exc:
            return {"ok": False, "detail": str(getattr(exc, "reason", exc))}
        return {"ok": True, "detail": "liaison TLS opérationnelle"}


class AdminHandler(s.BaseHandler):
    def send(self, status, data, ctype, extra=()):
        self.send_response(status)
        for name, value in (("Content-Type", ctype), ("Content-Length", str(len(data))),
                            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "no-referrer"), ("Connection", "close"),
                            ("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
                             "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"), *extra):
            self.send_header(name, value)
        self.close_connection = True
        self.end_headers()
        self.wfile.write(data)

    def json(self, status, body):
        self.send(status, json.dumps(body).encode(), "application/json")

    def authorized(self):
        header = self.headers.get("Authorization")
        result = self.server.provider.check(header) if header else False
        if result:
            return True
        if result is None:
            self.json(429, {"error": "Trop d'échecs, réessayez dans une minute"})
        else:
            self.send(401, b"Authentification requise", "text/plain; charset=utf-8",
                      [("WWW-Authenticate", 'Basic realm="SKIP KP", charset="UTF-8"')])
        return False

    def do_GET(self):
        if not self.authorized():
            return
        path = urlsplit(self.path).path
        if path == "/":
            self.send(200, page(), "text/html; charset=utf-8")
        elif path == "/api/status":
            self.json(200, self.server.provider.status())
        else:
            self.json(404, {"error": "chemin inconnu"})

    def do_POST(self):
        if not self.authorized():
            return
        # en-tête personnalisé : bloque les requêtes forgées depuis un autre site (CSRF)
        if self.headers.get("X-Skip-Admin") != "1":
            return self.json(403, {"error": "requête refusée"})
        admin = self.server.provider
        actions = {"/api/routers/add": admin.add_router,
                   "/api/routers/delete": admin.delete_router,
                   "/api/peers/test": admin.test_peer}
        try:
            length = int(self.headers.get("Content-Length", "0"))
            action = actions.get(self.path)
            if not action or not 0 < length <= 1024:
                raise s.KeyError_(400, "requête invalide")
            self.json(200, action(json.loads(self.rfile.read(length))["name"]))
        except s.KeyError_ as exc:
            self.json(exc.status, {"error": str(exc)})
        except (ValueError, KeyError, TypeError):
            self.json(400, {"error": "requête invalide"})
        except OSError as exc:
            s.log.error("administration : écriture impossible (%s)", exc)
            self.json(500, {"error": "Écriture du fichier PSK impossible"})


class AdminServer(s.TLSServer):
    def handle_error(self, request, client_address):
        # rejets de certificat par le navigateur : hors du journal SKIP
        s.log.debug("console : connexion interrompue depuis %s", client_address[0])


def build(cfg, provider, psks):
    conf = cfg["admin"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(conf["cert"], conf["key"])
    return AdminServer((cfg.get("listen_address", "0.0.0.0"), conf.get("port", 8080)),
                       AdminHandler, ctx, Admin(cfg, provider, psks))


if __name__ == "__main__":  # python admin.py : lit un mot de passe sur stdin, écrit son empreinte
    print(hash_password(input().strip()))
