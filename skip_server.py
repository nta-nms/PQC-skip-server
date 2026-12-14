#!/usr/bin/env python3
"""Fournisseur de clés SKIP (draft-singh-skip-00) pour le client SKIP de Cisco IOS-XE.

Interface routeur : HTTPS TLS 1.2 DHE-PSK (ou TLS 1.3 PSK).
Backends de clés :
  hub     : un serveur central pour N routeurs, identité = identité PSK (PAS de la QKD)
  sync    : clé aléatoire répliquée vers le pair en HTTPS mTLS (labo, PAS de la QKD)
  etsi014 : clés lues sur un KME QKD via l'API REST ETSI GS QKD 014
"""
import base64, collections, json, logging, os, re, secrets, ssl, sys, threading, time, uuid
import urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

log = logging.getLogger("skip")
KEYID_RE = re.compile(r"[0-9a-fA-F]{32}")
MIN_BITS, MAX_BITS, DEFAULT_BITS = 128, 512, 256


class KeyError_(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def parse_bits(value):
    if value is None:
        return DEFAULT_BITS
    if not re.fullmatch(r"[0-9]{1,4}", value):
        raise KeyError_(400, "taille invalide")
    bits = int(value)
    if bits % 8 or not MIN_BITS <= bits <= MAX_BITS:
        raise KeyError_(400, f"taille hors limites ({MIN_BITS}-{MAX_BITS}, multiple de 8)")
    return bits


def client_context(tls):
    ctx = ssl.create_default_context(cafile=tls["ca"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tls["cert"], tls["key"])
    return ctx


def https_json(url, ctx, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    # pas de proxy : le matériel de clé ne doit jamais transiter par un intermédiaire HTTP
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ctx))
    with opener.open(req, timeout=5) as resp:
        return json.loads(resp.read(65536))


class KeyStore:
    """Clés en attente : en RAM, à usage unique, avec TTL, liées au couple (émetteur, destinataire)."""
    MAX_PENDING = 20000

    def __init__(self, cfg):
        self.ttl = cfg.get("key_ttl_seconds", 300)
        self.store = {}  # keyId -> (émetteur, destinataire, clé, expiration)
        self.lock = threading.Lock()

    @staticmethod
    def _wipe(buf):
        buf[:] = bytes(len(buf))

    def put(self, source, dest, key_id, key):
        with self.lock:
            now = time.monotonic()
            for kid in [k for k, v in self.store.items() if v[3] < now]:
                self._wipe(self.store.pop(kid)[2])
            if key_id in self.store or len(self.store) >= self.MAX_PENDING:
                raise KeyError_(500, "keyId en double ou magasin plein")
            self.store[key_id] = (source, dest, bytearray(key), now + self.ttl)

    def take(self, source, dest, key_id, bits):
        with self.lock:
            entry = self.store.get(key_id)
            if not entry or entry[:2] != (source, dest) or entry[3] < time.monotonic():
                raise KeyError_(400, "clé introuvable")
            if bits is not None and bits != len(entry[2]) * 8:
                raise KeyError_(400, "taille différente de la clé demandée")
            del self.store[key_id]
        value = entry[2].hex()
        self._wipe(entry[2])
        return value

    def pending(self):
        with self.lock:
            return sum(1 for v in self.store.values() if v[3] >= time.monotonic())

    def forget(self, system_id):
        with self.lock:
            for kid in [k for k, v in self.store.items() if system_id in v[:2]]:
                self._wipe(self.store.pop(kid)[2])


class HubBackend(KeyStore):
    """Serveur central : les deux routeurs interrogent le même magasin, rien à synchroniser."""
    algorithm = "CSPRNG-HUB"

    def new_key(self, local, remote, bits):
        key_id, key = secrets.token_hex(16), secrets.token_bytes(bits // 8)
        self.put(local, remote, key_id, key)
        return key_id, key.hex()

    def get_key(self, local, remote, key_id, bits):
        return self.take(remote, local, key_id, bits)


class SyncBackend(KeyStore):
    """Réplication KP <-> KP en mTLS."""
    algorithm = "CSPRNG-mTLS"

    def __init__(self, cfg):
        super().__init__(cfg)
        self.local = cfg["local_system_id"]
        self.peers = cfg["peers"]
        self.ctx = client_context(cfg["sync_tls"])

    def new_key(self, local, remote, bits):
        key_id, key = secrets.token_hex(16), secrets.token_bytes(bits // 8)
        try:
            https_json(self.peers[remote]["url"] + "/sync", self.ctx,
                       {"keyId": key_id, "key": key.hex()})
        except Exception as exc:
            log.error("synchronisation vers %s impossible : %s", remote, exc)
            raise KeyError_(500, "KP distant injoignable")
        return key_id, key.hex()

    def get_key(self, local, remote, key_id, bits):
        return self.take(remote, local, key_id, bits)


class Etsi014Backend:
    """Les KME synchronisent les clés par QKD ; keyId SKIP = key_ID ETSI (UUID) sans tirets."""
    algorithm = "QKD-ETSI014"

    def __init__(self, cfg):
        self.peers = cfg["peers"]
        self.url = cfg["kme"]["url"].rstrip("/")
        self.ctx = client_context(cfg["kme"])

    def _call(self, remote, verb, body):
        sae = quote(self.peers[remote]["sae_id"], safe="")
        try:
            reply = https_json(f"{self.url}/api/v1/keys/{sae}/{verb}", self.ctx, body)
            item = reply["keys"][0]
            return item["key_ID"], base64.b64decode(item["key"], validate=True)
        except urllib.error.HTTPError as exc:
            log.error("KME %s : HTTP %s", verb, exc.code)
            raise KeyError_(400 if verb == "dec_keys" and exc.code in (400, 404) else 500,
                            "refus du KME")
        except Exception as exc:
            log.error("KME %s : %s", verb, type(exc).__name__)
            raise KeyError_(500, "KME injoignable ou réponse invalide")

    def new_key(self, local, remote, bits):
        kme_id, key = self._call(remote, "enc_keys", {"number": 1, "size": bits})
        try:
            key_id = uuid.UUID(kme_id).hex
        except ValueError:
            log.error("le KME a fourni un key_ID qui n'est pas un UUID")
            raise KeyError_(500, "key_ID non pris en charge")
        if len(key) * 8 != bits:
            raise KeyError_(500, "le KME a renvoyé une clé de mauvaise taille")
        return key_id, key.hex()

    def get_key(self, local, remote, key_id, bits):
        wanted = str(uuid.UUID(hex=key_id))
        got_id, key = self._call(remote, "dec_keys", {"key_IDs": [{"key_ID": wanted}]})
        if got_id.lower() != wanted or (bits is not None and len(key) * 8 != bits):
            raise KeyError_(500, "réponse du KME incohérente")
        return key.hex()


class Relations:
    """Historique par couple (initiateur, répondeur). Ne conserve aucune clé, seulement le début du keyId."""

    def __init__(self):
        self.lock = threading.Lock()
        self.pairs = {}

    def _pair(self, src, dst):
        return self.pairs.setdefault((src, dst), {
            "issued": 0, "delivered": 0, "last_issued": 0.0, "last_delivered": 0.0,
            "issued_key": None, "delivered_key": None})

    def issued(self, src, dst, key_id):
        with self.lock:
            p = self._pair(src, dst)
            p["issued"] += 1
            p["last_issued"], p["issued_key"] = time.time(), key_id

    def delivered(self, src, dst, key_id):
        with self.lock:
            p = self._pair(src, dst)
            p["delivered"] += 1
            p["last_delivered"], p["delivered_key"] = time.time(), key_id

    def forget(self, system_id):
        with self.lock:
            for pair in [p for p in self.pairs if system_id in p]:
                del self.pairs[pair]

    def snapshot(self, ttl, hub):
        """hub : ce serveur voit les deux côtés, on peut dire si la clé a été récupérée."""
        now = time.time()
        with self.lock:
            items = [(pair, dict(p)) for pair, p in self.pairs.items()]
        out = []
        for (src, dst), p in items:
            if not hub:
                state = "seen"
            elif p["issued_key"] is None or p["delivered_key"] == p["issued_key"]:
                state = "ok"
            elif now - p["last_issued"] < ttl:
                state = "pending"
            else:
                state = "unclaimed"
            out.append({"src": src, "dst": dst, "issued": p["issued"], "delivered": p["delivered"],
                        "age": round(now - max(p["last_issued"], p["last_delivered"]), 1),
                        "key": (p["issued_key"] or p["delivered_key"] or "")[:8], "state": state})
        return sorted(out, key=lambda r: r["age"])


class KeyProvider:
    def __init__(self, cfg):
        self.hub = cfg["backend"] == "hub"
        self.local = cfg.get("local_system_id", "hub")
        self.peers = cfg.get("peers", {})
        self.routers = {}  # mode hub : identités PSK, partagées avec le contexte TLS
        self.stats = collections.Counter()
        self.relations = Relations()
        self.backend = {"hub": HubBackend, "sync": SyncBackend,
                        "etsi014": Etsi014Backend}[cfg["backend"]](cfg)

    def view(self, caller):
        """(localSystemID, pairs autorisés) vus par le routeur authentifié."""
        if not self.hub:
            return self.local, list(self.peers)
        routers = list(self.routers)  # copie : la console peut modifier la liste
        if caller not in routers:
            raise KeyError_(400, "routeur révoqué")
        return caller, sorted(r for r in routers if r != caller)

    def route(self, path, query, caller):
        q = {k: v[0] for k, v in parse_qs(query).items()}
        local, peers = self.view(caller)

        def remote_id():
            if q.get("remoteSystemID") not in peers:
                raise KeyError_(400, "remoteSystemID inconnu")
            return q["remoteSystemID"]

        if path == "/capabilities":
            return {"entropy": True, "key": True, "algorithm": self.backend.algorithm,
                    "localSystemID": local, "remoteSystemID": peers}
        if path == "/entropy":
            bits = parse_bits(q.get("minentropy"))
            return {"randomStr": secrets.token_hex(bits // 8), "minentropy": bits}
        if path == "/key":
            remote = remote_id()
            key_id, key = self.backend.new_key(local, remote, parse_bits(q.get("size")))
            self.stats["initiator"] += 1
            self.relations.issued(local, remote, key_id)
            log.info("clé délivrée (initiateur) %s -> %s keyId=%s", local, remote, key_id)
            return {"keyId": key_id, "key": key}
        if path.startswith("/key/"):
            key_id = path[5:]
            if not KEYID_RE.fullmatch(key_id):
                raise KeyError_(400, "keyId mal formé")
            remote = remote_id()
            size = parse_bits(q["size"]) if "size" in q else None
            key = self.backend.get_key(local, remote, key_id.lower(), size)
            self.stats["responder"] += 1
            self.relations.delivered(remote, local, key_id.lower())
            log.info("clé délivrée (répondeur) %s <- %s keyId=%s", local, remote, key_id)
            return {"keyId": key_id, "key": key}
        raise KeyError_(404, "chemin inconnu")


class BaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "skip-kp"
    sys_version = ""
    timeout = 15

    def setup(self):
        self.request.settimeout(self.timeout)
        self.request.do_handshake()  # dans le thread de la connexion, pas dans accept()
        if hasattr(self.request, "seen"):
            self.request.psk_identity = self.request.seen.get("id")
        super().setup()

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if status >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        log.debug("%s " + fmt, self.client_address[0], *args)


class SkipHandler(BaseHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        try:
            status, body = 200, self.server.provider.route(
                url.path, url.query, self.connection.psk_identity)
        except KeyError_ as exc:
            status, body = exc.status, {"error": str(exc)}
            self.server.provider.stats["errors"] += 1
        log.info("%s (%s) GET %s -> %s %s", self.client_address[0],
                 self.connection.psk_identity, self.path, status,
                 body.get("error", "") if status >= 400 else "")
        self.reply(status, body)

    def not_allowed(self):
        self.reply(405, {"error": "seul GET est accepté"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = not_allowed


class SyncHandler(BaseHandler):
    def do_POST(self):
        provider = self.server.provider
        try:
            # l'identité du pair vient du certificat client, jamais du corps de la requête
            cert = self.connection.getpeercert()
            names = [v for rdn in cert["subject"] for k, v in rdn if k == "commonName"]
            peer = names[0] if names else None
            if peer not in provider.peers:
                raise KeyError_(400, "pair inconnu")
            length = int(self.headers.get("Content-Length", "0"))
            if self.path != "/sync" or not 0 < length <= 1024:
                raise KeyError_(400, "requête invalide")
            msg = json.loads(self.rfile.read(length))
            key_id, key = msg["keyId"], bytes.fromhex(msg["key"])
            if not KEYID_RE.fullmatch(key_id) or not MIN_BITS <= len(key) * 8 <= MAX_BITS:
                raise KeyError_(400, "clé invalide")
            provider.backend.put(peer, provider.local, key_id, key)
            self.reply(200, {"ok": True})
        except KeyError_ as exc:
            self.reply(exc.status, {"error": str(exc)})
        except (ValueError, KeyError, TypeError):
            self.reply(400, {"error": "requête invalide"})


class TLSServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256  # rekeys simultanés d'un maillage SD-WAN

    def __init__(self, address, handler, context, provider):
        super().__init__(address, handler)
        self.context, self.provider = context, provider

    def get_request(self):
        sock, addr = self.socket.accept()
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        log.warning("%s : connexion rejetée (%s)", client_address[0], sys.exc_info()[1])


def load_psks(path):
    """Une ligne par routeur : identité:clé_en_hexadécimal"""
    psks = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                identity, key = line.rsplit(":", 1)
                psks[identity] = bytes.fromhex(key)
                if len(psks[identity]) < 16:
                    raise ValueError(f"PSK trop courte pour {identity} (16 octets minimum)")
    if not psks:
        raise ValueError("aucune PSK définie")
    return psks


class PskTLSServer(TLSServer):
    """Un contexte TLS par connexion pour savoir quelle identité PSK s'est authentifiée."""

    def __init__(self, address, handler, cfg, provider):
        self.psks = load_psks(cfg["psk_file"])  # modifiable à chaud par la console
        super().__init__(address, handler, None, provider)
        self.cfg = cfg
        self.new_context({})  # valide les paramètres au démarrage

    def new_context(self, seen):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers(self.cfg.get("tls12_ciphers",
            "DHE-PSK-AES256-GCM-SHA384:DHE-PSK-AES256-CBC-SHA384:DHE-PSK-AES256-CBC-SHA:"
            "DHE-PSK-AES128-GCM-SHA256:DHE-PSK-AES128-CBC-SHA256"))
        ctx.load_dh_params(self.cfg.get("dh_params", "/app/ffdhe2048.pem"))

        def find(identity):
            seen["id"] = identity
            return self.psks.get(identity, b"")  # b"" : la négociation échoue

        ctx.set_psk_server_callback(find)
        return ctx

    def get_request(self):
        sock, addr = self.socket.accept()
        seen = {}
        tls = self.new_context(seen).wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        tls.seen = seen
        return tls, addr


def mtls_context(tls):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(tls["cert"], tls["key"])
    ctx.load_verify_locations(tls["ca"])
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def build_servers(cfg):
    provider = KeyProvider(cfg)
    host = cfg.get("listen_address", "0.0.0.0")
    servers = [PskTLSServer((host, cfg.get("skip_port", 8443)), SkipHandler, cfg, provider)]
    provider.routers = servers[0].psks
    if cfg["backend"] == "sync":
        servers.append(TLSServer((host, cfg.get("sync_port", 8444)), SyncHandler,
                                 mtls_context(cfg["sync_tls"]), provider))
    if "admin" in cfg:
        import admin
        servers.append(admin.build(cfg, provider, servers[0].psks))
    return servers


def main():
    sys.modules.setdefault("skip_server", sys.modules[__name__])  # partagé avec admin.py
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(message)s")
    with open(os.environ.get("SKIP_CONFIG", "/data/config.json")) as fh:
        cfg = json.load(fh)
    servers = build_servers(cfg)
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    provider = servers[0].provider
    log.info("serveur prêt, backend=%s, %d pairs ou routeurs", cfg["backend"],
             len(provider.routers if provider.hub else provider.peers))
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
