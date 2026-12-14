"""Tests de bout en bout (Python 3.13+, openssl requis) : python3 -m unittest -v test_skip"""
import http.client, json, os, ssl, subprocess, tempfile, threading, unittest, uuid
import skip_server as s

HERE = os.path.dirname(os.path.abspath(__file__))
PSK = {"kp-a": bytes(range(32)), "kp-b": bytes(range(32, 64))}


def run(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def get(port, path, kp, method="GET", psk=None, version=ssl.TLSVersion.TLSv1_2):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = version
    if version == ssl.TLSVersion.TLSv1_2:
        ctx.set_ciphers("DHE-PSK-AES256-CBC-SHA384")
    ctx.set_psk_client_callback(lambda hint: ("router", psk or PSK[kp]))
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
    conn.request(method, path)
    r = conn.getresponse()
    return r.status, json.loads(r.read() or b"null")


class SyncTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        def ssl_(*a): subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)
        ssl_("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=ca", "-keyout", "ca.key",
             "-out", "ca.crt", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for n in ("kp-a", "kp-b"):
            ssl_("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={n}", "-keyout", f"{n}.key", "-out", f"{n}.csr")
            with open(f"{d}/ext", "w") as f:
                f.write("subjectAltName=IP:127.0.0.1\nauthorityKeyIdentifier=keyid\n")
            ssl_("x509", "-req", "-in", f"{n}.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                 "-CAcreateserial", "-extfile", "ext", "-out", f"{n}.crt")
            with open(f"{d}/{n}.psk", "w") as f:
                f.write(f"router:{PSK[n].hex()}\n")
        cls.servers, cls.port = {}, {}
        for n, p in (("kp-a", "kp-b"), ("kp-b", "kp-a")):
            cls.servers[n] = s.build_servers({
                "local_system_id": n, "backend": "sync", "listen_address": "127.0.0.1",
                "skip_port": 0, "sync_port": 0, "psk_file": f"{d}/{n}.psk",
                "dh_params": f"{HERE}/ffdhe2048.pem", "peers": {p: {"url": ""}},
                "sync_tls": {"cert": f"{d}/{n}.crt", "key": f"{d}/{n}.key", "ca": f"{d}/ca.crt"}})
            cls.port[n] = run(cls.servers[n][0])
            run(cls.servers[n][1])
        for n, p in (("kp-a", "kp-b"), ("kp-b", "kp-a")):
            cls.servers[n][0].provider.peers[p]["url"] = f"https://127.0.0.1:{cls.servers[p][1].server_address[1]}"

    def a(self, path, **kw): return get(self.port["kp-a"], path, "kp-a", **kw)
    def b(self, path, **kw): return get(self.port["kp-b"], path, "kp-b", **kw)

    def test_exchange_and_single_use(self):
        st, k = self.a("/key?remoteSystemID=kp-b")
        self.assertEqual((st, len(k["keyId"]), len(k["key"])), (200, 32, 64))
        path = f"/key/{k['keyId']}?remoteSystemID=kp-a"
        self.assertEqual(self.b(path), (200, k))
        self.assertEqual(self.b(path)[0], 400)

    def test_size_and_tls13(self):
        st, k = self.a("/key?remoteSystemID=kp-b&size=128", version=ssl.TLSVersion.TLSv1_3)
        self.assertEqual((st, len(k["key"])), (200, 32))

    def test_capabilities_entropy(self):
        st, c = self.a("/capabilities")
        self.assertEqual((c["localSystemID"], c["remoteSystemID"]), ("kp-a", ["kp-b"]))
        self.assertEqual(len(self.a("/entropy")[1]["randomStr"]), 64)
        self.assertEqual(self.a("/entropy?minentropy=128")[1]["minentropy"], 128)

    def test_errors(self):
        for path, code in (("/nope", 404), ("/key?remoteSystemID=eve", 400), ("/key", 400),
                           ("/key/zz?remoteSystemID=kp-b", 400),
                           ("/key?remoteSystemID=kp-b&size=7", 400)):
            self.assertEqual(self.a(path)[0], code, path)
        self.assertEqual(self.a("/key", method="POST")[0], 405)

    def test_wrong_psk(self):
        with self.assertRaises((ssl.SSLError, OSError)):
            self.a("/capabilities", psk=b"x" * 32)


class RelationsTest(unittest.TestCase):
    def test_states(self):
        r = s.Relations()
        r.issued("A", "B", "k1")
        self.assertEqual(r.snapshot(300, True)[0]["state"], "pending")
        self.assertEqual(r.snapshot(0, True)[0]["state"], "unclaimed")
        self.assertEqual(r.snapshot(300, False)[0]["state"], "seen")
        r.delivered("A", "B", "k1")
        row = r.snapshot(300, True)[0]
        self.assertEqual((row["state"], row["issued"], row["delivered"]), ("ok", 1, 1))
        r.issued("A", "B", "k2")                      # nouvelle clé : en attente à nouveau
        self.assertEqual(r.snapshot(300, True)[0]["state"], "pending")
        r.delivered("C", "A", "k9")                   # côté répondeur seul : connu, jamais en alerte
        states = {(x["src"], x["dst"]): x["state"] for x in r.snapshot(0, True)}
        self.assertEqual(states[("C", "A")], "ok")
        r.forget("A")
        self.assertEqual(r.snapshot(300, True), [])


class EtsiTest(unittest.TestCase):
    def test_mapping(self):
        # transport remplacé : on vérifie la traduction SKIP <-> ETSI 014
        backend = s.Etsi014Backend.__new__(s.Etsi014Backend)
        store = {}
        def call(remote, verb, body):
            if verb == "enc_keys":
                kid = str(uuid.uuid4())
                store[kid] = os.urandom(body["size"] // 8)
                return kid, store[kid]
            kid = body["key_IDs"][0]["key_ID"]
            return kid, store.pop(kid)
        backend._call = call
        kid, key = backend.new_key("kp-a", "kp-b", 256)
        self.assertEqual(len(kid), 32)
        self.assertEqual(backend.get_key("kp-b", "kp-a", kid, None), key)


class HubTest(unittest.TestCase):
    def test_isolation_between_routers(self):
        with tempfile.TemporaryDirectory() as d:
            keys = {n: n.encode() * 8 for n in ("r1", "r2", "r3")}
            with open(f"{d}/psk", "w") as f:
                f.writelines(f"{n}:{k.hex()}\n" for n, k in keys.items())
            server = s.build_servers({"backend": "hub", "psk_file": f"{d}/psk", "skip_port": 0,
                                      "listen_address": "127.0.0.1", "dh_params": f"{HERE}/ffdhe2048.pem"})[0]
            port = run(server)

            def call(name, path, **kw):
                x = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                x.check_hostname, x.verify_mode = False, ssl.CERT_NONE
                x.set_psk_client_callback(lambda hint: (name, keys[name]))
                if kw.get("tls12"):
                    x.maximum_version = ssl.TLSVersion.TLSv1_2
                    x.set_ciphers("DHE-PSK-AES256-CBC-SHA384")
                c = http.client.HTTPSConnection("127.0.0.1", port, context=x, timeout=5)
                c.request("GET", path)
                r = c.getresponse()
                out = r.status, json.loads(r.read())
                c.close()
                return out

            for tls12 in (True, False):
                self.assertEqual(call("r1", "/capabilities", tls12=tls12)[1]["remoteSystemID"], ["r2", "r3"])
                _, k = call("r1", "/key?remoteSystemID=r2", tls12=tls12)
                path = f"/key/{k['keyId']}?remoteSystemID=r1"
                self.assertEqual(call("r3", path, tls12=tls12)[0], 400)
                self.assertEqual(call("r2", path, tls12=tls12), (200, k))
            rel = {(x["src"], x["dst"]): x for x in server.provider.relations.snapshot(300, True)}
            self.assertEqual((rel[("r1", "r2")]["state"], rel[("r1", "r2")]["issued"],
                              rel[("r1", "r2")]["delivered"]), ("ok", 2, 2))
            self.assertNotIn(("r2", "r1"), rel)
            self.assertEqual(call("r1", "/key?remoteSystemID=r1")[0], 400)
            del server.psks["r2"]
            self.assertEqual(call("r1", "/key?remoteSystemID=r2")[0], 400)
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
