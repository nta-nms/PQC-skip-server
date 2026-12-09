#!/usr/bin/env python3
"""Outils du labo : init (certificat, PSK, config), info (accès, configs IOS-XE), test (routeurs simulés)."""
import http.client, itertools, json, os, secrets, ssl, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import admin

LAB = Path(os.environ.get("LAB_DIR", "/lab"))
def env(name, default):
    return os.environ.get(name) or default


def psks():
    lines = (LAB / "kp/state/psk.txt").read_text().split()
    return {i: bytes.fromhex(k) for i, k in (line.rsplit(":", 1) for line in lines)}


def init():
    done = LAB / "info/console.json"
    if done.exists():
        print("Labo déjà initialisé : gérez les routeurs dans la console (docker compose down -v pour repartir de zéro).")
        return
    routers = [r.strip() for r in env("ROUTERS", "site1,site2,site3,site4").split(",") if r.strip()]
    if len(set(routers)) != len(routers) or len(routers) < 2 or not all(map(admin.IDENTITY_RE.fullmatch, routers)):
        sys.exit("ROUTERS : au moins 2 noms uniques, 32 caractères maximum parmi A-Z a-z 0-9 . _ -")
    os.umask(0o077)
    conf = LAB / "kp"
    (conf / "state").mkdir(parents=True, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "825",
                    "-subj", "/CN=skip-kp", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", str(conf / "kp.key"), "-out", str(conf / "kp.crt")],
                   check=True, capture_output=True)
    password = secrets.token_hex(8)
    (conf / "admin.hash").write_text(admin.hash_password(password))
    mode = env("PSK_MODE", "shared")
    if mode not in ("shared", "per-router"):
        sys.exit("PSK_MODE : shared ou per-router")
    shared = secrets.token_hex(24)
    (conf / "state/psk.txt").write_text("".join(
        f"{r}:{(shared if mode == 'shared' else secrets.token_hex(24)).encode().hex()}\n" for r in routers))
    (conf / "config.json").write_text(json.dumps({
        "backend": "hub", "psk_mode": mode, "psk_file": "/data/state/psk.txt",
        "admin": {"password_file": "/data/admin.hash", "cert": "/data/kp.crt", "key": "/data/kp.key",
                  "published_skip_port": int(env("SKIP_PORT", "8443")),
                  "service_vpn": env("SERVICE_VPN", "") or None},
    }, indent=2))
    done.parent.mkdir(parents=True, exist_ok=True)
    done.write_text(json.dumps({"admin": password}))
    if os.getuid() == 0:
        for path in [LAB, *LAB.rglob("*")]:
            os.chown(path, 10001, 10001)
    print(f"Labo initialisé avec {len(routers)} routeurs : {', '.join(routers)}")


def router_config(identity, key):
    vpn = env("SERVICE_VPN", "")
    vrf = f" vrf {vpn}\n" if vpn else ""
    return f"""! ---------- Routeur {identity} ----------
crypto skip-client SKIP-KP
{vrf} server ipv4 {env("HOST_IP", "<IP_HOTE_DOCKER>")} port {env("SKIP_PORT", "8443")}
 psk id {identity} key 0 {key.decode(errors="replace")}
!
crypto ikev2 keyring sdwan-ppk-keyring
 peer ipv4
  address 0.0.0.0 0.0.0.0
  ppk dynamic SKIP-KP required
!
crypto ikev2 profile ikev2_profile_sdwan
 keyring ppk sdwan-ppk-keyring
"""


def info():
    password = json.loads((LAB / "info/console.json").read_text())["admin"]
    print(f"Console : https://localhost:{env('GUI_PORT', '8081')}  utilisateur admin  mot de passe {password}\n")
    for identity, key in sorted(psks().items()):
        print(router_config(identity, key))


def skip_get(identity, key, path):
    """Se comporte comme un routeur : TLS 1.2, DHE-PSK."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # l'authentification est la PSK
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("DHE-PSK-AES256-CBC-SHA384")
    ctx.set_psk_client_callback(lambda hint: (identity, key))
    host, port = env("KP_ADDR", "kp:8443").rsplit(":", 1)
    conn = http.client.HTTPSConnection(host, int(port), context=ctx, timeout=15)
    conn.request("GET", path)
    reply = conn.getresponse()
    result = reply.status, json.loads(reply.read())
    conn.close()
    return result


def test():
    routers = psks()
    for attempt in range(20):
        try:
            skip_get(*next(iter(routers.items())), "/capabilities")
            break
        except OSError as exc:
            if attempt == 19:
                sys.exit(f"Serveur injoignable : {exc}")
            time.sleep(1)

    def call(name, path):
        return skip_get(name, routers[name], path)

    def exchange(pair):
        """src demande une clé pour dst, dst la récupère, une seule fois."""
        src, dst = pair
        try:
            status, sent = call(src, f"/key?remoteSystemID={dst}")
            if status != 200:
                return f"{src}->{dst} : demande refusée ({status})"
            path = f"/key/{sent['keyId']}?remoteSystemID={src}"
            for intruder in [r for r in routers if r not in pair][:1]:
                if call(intruder, path)[0] != 400:
                    return f"{src}->{dst} : un autre routeur ({intruder}) a obtenu la clé"
            if call(dst, path) != (200, sent):
                return f"{src}->{dst} : clés différentes"
            if call(dst, path)[0] != 400:
                return f"{src}->{dst} : clé réutilisable"
        except OSError as exc:
            return f"{src}->{dst} : {exc}"

    failures = 0
    for name in routers:
        status, caps = call(name, "/capabilities")
        ok = status == 200 and caps["localSystemID"] == name and set(caps["remoteSystemID"]) == set(routers) - {name}
        failures += not ok
        print(f"[{'OK' if ok else 'ECHEC'}] {name} : identité et liste des pairs")
    pairs = list(itertools.permutations(routers, 2))
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=20) as pool:
        errors = [e for e in pool.map(exchange, pairs) if e]
    print(f"[{'OK' if not errors else 'ECHEC'}] maillage complet : {len(pairs) - len(errors)}/{len(pairs)} "
          f"échanges réussis en {time.monotonic() - start:.1f} s")
    print("\n".join(errors[:10]))
    failures += len(errors)
    print("\nTous les tests sont passés." if not failures else f"\n{failures} échec(s).")
    sys.exit(bool(failures))


if __name__ == "__main__":
    commands = {"init": init, "info": info, "test": test}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit("usage : lab.py init|info|test")
    commands[sys.argv[1]]()
