"""Real authorization-code sign-in against an ephemeral, loopback-only Keycloak."""
import base64
import hashlib
import json
import os
from html.parser import HTMLParser
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib import error, parse, request

IMAGE = "quay.io/keycloak/keycloak:26.8.1"
BINARY = Path(os.environ.get("CONTEXTOS_BIN", "target/debug")) / "towerd"
USERS = {
    "owner": ["support-owners"],
    "reviewer": ["finance-reviewers"],
    "auditor": ["governance-audit"],
    "mixed": ["finance-reviewers", "support-owners"],
    "unmapped": [],
}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def realm(redirect, password):
    return {
        "realm": "pilot", "enabled": True, "sslRequired": "none",
        "clients": [{
            "clientId": "contextos-tower", "publicClient": True,
            "standardFlowEnabled": True, "redirectUris": [redirect],
            "attributes": {"pkce.code.challenge.method": "S256"},
            "protocolMappers": [{
                "name": "groups", "protocol": "openid-connect",
                "protocolMapper": "oidc-group-membership-mapper",
                "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true"},
            }],
        }],
        "groups": [{"name": g} for g in sorted({g for groups in USERS.values() for g in groups})],
        "users": [{
            "username": user, "firstName": "Pilot", "lastName": user, "enabled": True,
            "email": user+"@example.com", "emailVerified": True, "groups": groups,
            "credentials": [{"type": "password", "value": password, "temporary": False}],
        } for user, groups in USERS.items()],
    }


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Login(HTMLParser):
    action = None

    def handle_starttag(self, tag, attrs):
        if tag == "form" and dict(attrs).get("id") == "kc-form-login":
            self.action = dict(attrs)["action"]


def browser():
    return request.build_opener(request.ProxyHandler({}), request.HTTPCookieProcessor(), NoRedirect())


def api(url, body=None, token=None, expected=200):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if body is None else json.dumps(body).encode()
    try:
        with browser().open(request.Request(url, data, headers), timeout=10) as response:
            check(response.status == expected, "unexpected success")
            return json.load(response)
    except error.HTTPError as exc:
        if exc.code != expected:
            raise
        return {}


def sign_in(base, settings, user, password):
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    nonce, state = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    params = dict(client_id=settings["client_id"], scope=" ".join(settings["scopes"]),
                  redirect_uri=settings["redirect_uri"], response_type="code", state=state,
                  nonce=nonce, code_challenge=challenge, code_challenge_method="S256")
    client = browser()
    login = Login()
    with client.open(settings["authorization_endpoint"]+"?"+parse.urlencode(params), timeout=10) as page:
        login.feed(page.read().decode())
        # Keycloak marks its session cookie Secure even on loopback. Carry
        # only this test session to its own form on the same local issuer.
        cookies = [value.split(";",1)[0] for value in page.headers.get_all("Set-Cookie",[])]
    check(login.action and login.action.startswith(settings["issuer"]+"/"), "unexpected login form")
    data = parse.urlencode(dict(username=user, password=password)).encode()
    try:
        headers = {"Cookie": "; ".join(cookies), "Origin": settings["issuer"].split("/realms/")[0], "Referer": settings["authorization_endpoint"]}
        with client.open(request.Request(login.action, data, headers), timeout=10):
            raise RuntimeError("issuer did not return an authorization code")
    except error.HTTPError as exc:
        location = exc.headers.get("Location", "")
        check(exc.code in (302, 303) and location.startswith(settings["redirect_uri"]+"?"), "invalid redirect")
        query = parse.parse_qs(parse.urlsplit(location).query)
    check(query.get("state") == [state] and len(query.get("code", [])) == 1, "missing code or invalid state")
    payload = dict(code=query["code"][0], code_verifier=verifier, nonce=nonce)
    denied = user in ("mixed", "unmapped")
    result = api(base+"/api/sso/token", payload, expected=403 if denied else 200)
    if denied:
        return
    token = result["id_token"]
    me = api(base+"/api/me", token=token)
    role, sources = {
        "reviewer": ("risk", ["finance-prod"]), "owner": ("owner", ["support-prod"]), "auditor": ("viewer", None),
    }[user]
    check(me["roles"] == [role] and me["visible_sources"] == sources, "unexpected role or scope")
    check(me["teams"] == (["support"] if user == "owner" else []), "unexpected teams")
    report = api(base+"/api/readiness", token=token)
    check(sorted(row["id"] for row in report["sources"]) == (sources or ["finance-prod", "support-prod"]),
          "incorrect readiness visibility")
    if sources:
        api(base+"/api/journal", token=token, expected=403)
    api(base+"/api/sso/token", payload, expected=401)  # consumed code


def wait(url, predicate):
    for _ in range(120):
        try:
            data = api(url)
            if predicate(data):
                return data
        except (OSError, error.URLError):
            pass
        time.sleep(1)
    raise RuntimeError("discovery timed out")


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def run(directory):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = "127.0.0.1:" + str(sock.getsockname()[1])
    base = "http://" + addr
    password = secrets.token_urlsafe(32)
    fixture = directory/"import"/"pilot-realm.json"
    fixture.parent.mkdir(parents=True, mode=0o755)
    fixture.parent.chmod(0o755)
    fixture.write_text(json.dumps(realm(base+"/tower/", password)))
    fixture.chmod(0o644)  # nested in a private temporary directory
    container = docker("create", "-p", "127.0.0.1::8080", "--volume",
                       str(fixture.parent)+":/opt/keycloak/data/import:ro", IMAGE, "start-dev", "--import-realm")
    try:
        docker("start", container)
        issuer = "http://" + docker("port", container, "8080/tcp") + "/realms/pilot"
        wait(issuer+"/.well-known/openid-configuration", lambda d: d.get("issuer") == issuer)
        sample = Path("deploy/towerd.platform.toml").read_text()
        # Keep the exact group mappings and source labels in the shipped example.
        config = directory/"test.toml"
        config.write_text(f'[server]\nlisten = "{addr}"\ndevelopment = true\n[journal]\n'
                          'signing_seed_env = "TEST_SEED"\nkey_id = "pilot"\n' +
                          sample[sample.index("[[sources]]"):].replace("https://login.example.com", issuer)
                          .replace("https://tower.example.com", base)
                          .replace("https://gateway.example.com", "http://127.0.0.1:1"))
        env = dict(os.environ, TEST_SEED=secrets.token_hex(32))
        for unit in ("SUPPORT", "FINANCE"):
            for role in ("READER", "CONTROL"):
                env[unit+"_"+role] = secrets.token_hex(32)
        subprocess.run([BINARY, "--check-sso", config], env=env, check=True)
        proc = subprocess.Popen([BINARY, "--config", config], env=env, stdout=subprocess.DEVNULL)
        try:
            settings = wait(base+"/api/sso", lambda d: d.get("authorization_endpoint"))
            check(settings["issuer"] == issuer and settings["authorization_endpoint"].startswith(issuer+"/"),
                  "wrong issuer")
            for user in USERS:
                sign_in(base, settings, user, password)
            print(json.dumps(dict(sso="passed", allowed=3, denied=2, code_reuse="refused")))
        finally:
            proc.terminate()
            proc.wait(timeout=15)
    finally:
        docker("rm", "-f", container)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))
