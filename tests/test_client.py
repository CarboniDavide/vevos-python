import base64
import hashlib
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from vevos import Client, VevosError


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Issuer(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, value, status=200):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if status == 302:
            self.send_header("Location", "/redirect-target")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        state = self.server.state
        issuer = state["issuer"]
        if self.path == "/.well-known/openid-configuration":
            self.send_json({
                "issuer": issuer,
                "authorization_endpoint": issuer + "/authorize",
                "token_endpoint": issuer + "/token",
                "jwks_uri": issuer + "/jwks",
                "end_session_endpoint": issuer + "/logout",
                "authorization_response_iss_parameter_supported": state.get("require_issuer", False),
            })
        elif self.path == "/jwks":
            rsa_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(state["rsa"].public_key()))
            rsa_jwk.update(kid="rsa", alg="RS256", use="sig")
            raw = state["pq"].public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            self.send_json({"keys": [rsa_jwk, {
                "kty": "AKP", "kid": "pq", "alg": "ML-DSA-87", "pub": b64(raw), "use": "sig"
            }]})
        else:
            self.send_error(404)

    def do_POST(self):
        state = self.server.state
        state["exchanges"] = state.get("exchanges", 0) + 1
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        state["form"] = form
        code = form.get("code", [""])[0]
        algorithm = state["algorithm"]
        if code == "wrong-algorithm":
            algorithm = "RS256" if algorithm == "ML-DSA-87" else "ML-DSA-87"
        claims = {
            "iss": state["issuer"], "aud": "app", "sub": "user", "nonce": state["nonce"],
            "iat": int(time.time()), "exp": int(time.time()) + 60,
        }
        if code == "bad-issuer":
            claims["iss"] = "https://other.invalid"
        if code == "bad-audience":
            claims["aud"] = "other"
        if code == "bad-nonce":
            claims["nonce"] = "wrong"
        if code == "expired":
            claims["exp"] = int(time.time()) - 60
        if code == "missing-iat":
            del claims["iat"]
        if code == "bad-azp":
            claims.update(aud=["app", "other"], azp="other")
        if code == "at-hash":
            claims["at_hash"] = "invalid"
        if code == "valid-at-hash":
            claims["at_hash"] = b64(hashlib.sha256(b"access").digest()[:16])
        header = {"kid": "rsa" if algorithm == "RS256" else "pq"}
        if code == "unknown-kid":
            header["kid"] = "unknown"
        if code == "critical":
            header.update(crit=["unknown"], unknown=True)
        if algorithm == "RS256":
            token = jwt.encode(claims, state["rsa"], algorithm="RS256", headers=header)
        else:
            header["alg"] = "ML-DSA-87"
            body = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
            token = body + "." + b64(state["pq"].sign(body.encode()))
        if code == "bad-signature":
            parts = token.split(".")
            parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
            token = ".".join(parts)
        self.send_json({"access_token": "access", "token_type": "Bearer", "id_token": token}, status=302 if code == "redirect" else 200)


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Issuer)
        cls.server.state = {
            "issuer": f"http://127.0.0.1:{cls.server.server_port}",
            "rsa": rsa.generate_private_key(public_exponent=65537, key_size=2048),
            "pq": MLDSA87PrivateKey.generate(),
        }
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def test_login_and_rejections(self):
        state = self.server.state
        issuer = state["issuer"]
        for algorithm in ("RS256", "ML-DSA-87"):
            for secret in (None, "secret"):
                with self.subTest(algorithm=algorithm, secret=secret):
                    state["algorithm"] = algorithm
                    client = Client(
                        issuer=issuer, client_id="app", client_secret=secret,
                        redirect_uri=issuer + "/callback", signing_algorithm=algorithm,
                    )
                    url, transaction = client.start()
                    state["nonce"] = transaction["nonce"]
                    query = parse_qs(urlsplit(url).query)
                    self.assertEqual(query["code_challenge_method"], ["S256"])
                    self.assertEqual(query["code_challenge"], [b64(hashlib.sha256(transaction["verifier"].encode()).digest())])
                    def callback(code, state_value=None):
                        return issuer + "/callback?state=" + (state_value or transaction["state"]) + "&code=" + code
                    tokens, claims = client.complete(callback("good"), transaction)
                    self.assertEqual(claims["sub"], "user")
                    self.assertEqual(tokens["access_token"], "access")
                    self.assertEqual(state["form"]["code_verifier"], [transaction["verifier"]])
                    self.assertEqual(state["form"].get("client_secret", []), [secret] if secret else [])
                    if algorithm == "RS256":
                        self.assertEqual(client.complete(callback("valid-at-hash"), transaction)[1]["sub"], "user")
                    for code in ("bad-issuer", "bad-audience", "bad-nonce", "expired", "missing-iat", "bad-azp", "bad-signature", "at-hash", "unknown-kid", "critical", "redirect", "wrong-algorithm"):
                        with self.subTest(code=code):
                            with self.assertRaises((VevosError, jwt.PyJWTError, InvalidSignature)):
                                client.complete(callback(code), transaction)
                    exchanges = state["exchanges"]
                    with self.assertRaises(VevosError):
                        client.complete(callback("good", "wrong"), transaction)
                    with self.assertRaises(VevosError):
                        client.complete(callback("good") + "&code=second", transaction)
                    with self.assertRaises(VevosError):
                        client.complete(callback("good") + "&iss=https%3A%2F%2Fother.invalid", transaction)
                    self.assertEqual(exchanges, state["exchanges"])
                    self.assertIn("client_id=app", client.logout_url(issuer + "/signed-out"))

    def test_invalid_configuration(self):
        with self.assertRaises(VevosError):
            Client(issuer="http://example.com", client_id="app", redirect_uri="http://localhost/cb")
        with self.assertRaises(VevosError):
            Client(issuer=self.server.state["issuer"], client_id="app", redirect_uri="http://localhost/cb", signing_algorithm="none")

    def test_required_authorization_response_issuer(self):
        state = self.server.state
        state.update(require_issuer=True, algorithm="RS256")
        try:
            client = Client(issuer=state["issuer"], client_id="app", redirect_uri=state["issuer"] + "/callback")
            _, transaction = client.start()
            state["nonce"] = transaction["nonce"]
            query = {"state": transaction["state"], "code": "good"}
            with self.assertRaises(VevosError):
                client.complete("/callback?" + urlencode(query), transaction)
            query["iss"] = state["issuer"]
            self.assertEqual(client.complete("/callback?" + urlencode(query), transaction)[1]["sub"], "user")
        finally:
            state["require_issuer"] = False


if __name__ == "__main__":
    unittest.main()
