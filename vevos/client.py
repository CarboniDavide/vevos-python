import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import requests
from authlib.integrations.requests_client import OAuth2Session
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey


class VevosError(Exception):
    """Authentication or configuration failed."""


def _url(value, *, issuer=False):
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        parts.port
        loopback = hostname == "localhost"
        if hostname and not loopback:
            try:
                loopback = ipaddress.ip_address(hostname).is_loopback
            except ValueError:
                pass
        if (
            not hostname
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
            or (parts.scheme != "https" and not (parts.scheme == "http" and loopback))
            or (issuer and (parts.query or value.endswith("/")))
        ):
            raise ValueError("invalid or insecure URL")
    except (TypeError, ValueError) as exc:
        raise VevosError("invalid or insecure URL") from exc
    return value


def _json_get(url):
    with requests.get(url, timeout=10, allow_redirects=False, stream=True) as response:
        response.raise_for_status()
        if response.status_code != 200:
            raise VevosError("unexpected HTTP status")
        data = bytearray()
        for part in response.iter_content(16384):
            data.extend(part)
            if len(data) > 1024 * 1024:
                raise VevosError("OIDC response exceeds size limit")
    result = json.loads(data)
    if not isinstance(result, dict):
        raise VevosError("OIDC response must be a JSON object")
    return result


def _decode_b64(value):
    if not isinstance(value, str) or not value:
        raise VevosError("invalid key encoding")
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def _check_token_response(response):
    if response.status_code != 200:
        raise VevosError("unexpected token endpoint HTTP status")
    return response


class Client:
    def __init__(self, *, issuer, client_id, redirect_uri, client_secret=None, signing_algorithm="RS256"):
        if not isinstance(client_id, str) or not client_id:
            raise VevosError("client_id is required")
        if client_secret is not None and not isinstance(client_secret, str):
            raise VevosError("client_secret must be a string")
        if signing_algorithm not in ("RS256", "ML-DSA-87"):
            raise VevosError("unsupported signing algorithm")
        self.issuer = _url(issuer, issuer=True)
        self.redirect_uri = _url(redirect_uri)
        self.client_id = client_id
        self.client_secret = client_secret
        self.signing_algorithm = signing_algorithm
        self.metadata = _json_get(self.issuer + "/.well-known/openid-configuration")
        if self.metadata.get("issuer") != self.issuer:
            raise VevosError("OIDC issuer mismatch")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri", "end_session_endpoint"):
            if key != "end_session_endpoint" or key in self.metadata:
                _url(self.metadata.get(key))

    def start(self):
        transaction = {
            "state": secrets.token_urlsafe(32),
            "nonce": secrets.token_urlsafe(32),
            "verifier": secrets.token_urlsafe(32),
        }
        with OAuth2Session(
            self.client_id, redirect_uri=self.redirect_uri, scope="openid email profile",
            code_challenge_method="S256",
        ) as client:
            url, _ = client.create_authorization_url(
                self.metadata["authorization_endpoint"],
                state=transaction["state"],
                nonce=transaction["nonce"],
                code_verifier=transaction["verifier"],
            )
        return url, transaction

    def complete(self, callback_url, transaction):
        if not isinstance(transaction, dict) or any(
            not isinstance(transaction.get(name), str) or not transaction[name]
            for name in ("state", "nonce", "verifier")
        ):
            raise VevosError("invalid login transaction")
        parts = urlsplit(callback_url)
        if parts.fragment:
            raise VevosError("unexpected callback fragment")
        params = parse_qs(parts.query, keep_blank_values=True)
        for name in ("state", "code", "error", "iss"):
            if len(params.get(name, [])) > 1:
                raise VevosError("duplicate callback parameter")
        if any(name in params for name in ("id_token", "access_token", "token_type", "response")):
            raise VevosError("unexpected authorization response")
        state = params.get("state", [""])[0]
        if not hmac.compare_digest(state.encode(), transaction["state"].encode()):
            raise VevosError("invalid state")
        response_issuer = params.get("iss", [None])[0]
        if (response_issuer is not None and response_issuer != self.issuer) or (
            self.metadata.get("authorization_response_iss_parameter_supported") and response_issuer is None
        ):
            raise VevosError("invalid authorization response issuer")
        if "error" in params:
            raise VevosError("authorization was rejected")
        code = params.get("code", [""])[0]
        if not code:
            raise VevosError("missing authorization code")
        with OAuth2Session(
            self.client_id,
            self.client_secret,
            token_endpoint_auth_method="client_secret_post" if self.client_secret else "none",
            redirect_uri=self.redirect_uri,
            default_timeout=10,
        ) as client:
            client.register_compliance_hook("access_token_response", _check_token_response)
            tokens = client.fetch_token(
                self.metadata["token_endpoint"],
                grant_type="authorization_code",
                code=code,
                code_verifier=transaction["verifier"],
                allow_redirects=False,
            )
        if (
            not isinstance(tokens.get("id_token"), str)
            or not isinstance(tokens.get("access_token"), str)
            or not tokens["access_token"]
            or str(tokens.get("token_type", "")).lower() != "bearer"
        ):
            raise VevosError("invalid token response")
        return tokens, self._verify(tokens["id_token"], tokens["access_token"], transaction["nonce"])

    def _verify(self, token, access_token, nonce):
        header = jwt.get_unverified_header(token)
        if (
            header.get("alg") != self.signing_algorithm
            or not isinstance(header.get("kid"), str)
            or not header["kid"]
            or "crit" in header
            or "b64" in header
        ):
            raise VevosError("invalid ID token header")
        keys = _json_get(self.metadata["jwks_uri"]).get("keys")
        if not isinstance(keys, list):
            raise VevosError("invalid JWKS")
        matching = [
            key for key in keys
            if isinstance(key, dict)
            and key.get("kid") == header["kid"]
            and key.get("kty") == ("RSA" if self.signing_algorithm == "RS256" else "AKP")
            and key.get("alg", self.signing_algorithm) == self.signing_algorithm
            and key.get("use", "sig") == "sig"
            and ("key_ops" not in key or isinstance(key["key_ops"], list) and "verify" in key["key_ops"])
        ]
        if len(matching) != 1:
            raise VevosError("missing or ambiguous signing key")
        options = {"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]}
        key = matching[0]
        if self.signing_algorithm == "ML-DSA-87":
            if key.get("alg") != "ML-DSA-87":
                raise VevosError("invalid ML-DSA-87 key")
            parts = token.split(".")
            if len(parts) != 3:
                raise VevosError("invalid ID token")
            public = MLDSA87PublicKey.from_public_bytes(_decode_b64(key.get("pub")))
            public.verify(_decode_b64(parts[2]), (parts[0] + "." + parts[1]).encode("ascii"))
            # Signature verification above is mandatory before decoding claims.
            options.update(verify_signature=False, verify_exp=True, verify_nbf=True, verify_iat=True, verify_aud=True, verify_iss=True)
            claims = jwt.decode(token, options=options, issuer=self.issuer, audience=self.client_id)
        else:
            public = jwt.algorithms.RSAAlgorithm.from_jwk(key)
            if public.key_size < 2048:
                raise VevosError("RSA signing key is too short")
            claims = jwt.decode(
                token, public, algorithms=["RS256"], options=options,
                issuer=self.issuer, audience=self.client_id,
            )
        if (
            not isinstance(claims["sub"], str)
            or not claims["sub"]
            or not isinstance(claims["nonce"], str)
            or not hmac.compare_digest(claims["nonce"].encode(), nonce.encode())
            or not isinstance(claims["iat"], (int, float))
            or isinstance(claims["iat"], bool)
            or not isinstance(claims["exp"], (int, float))
            or isinstance(claims["exp"], bool)
        ):
            raise VevosError("invalid ID token claims")
        audience = claims["aud"]
        if isinstance(audience, list) and (not audience or any(not isinstance(a, str) for a in audience)):
            raise VevosError("invalid audience")
        if ("azp" in claims and claims["azp"] != self.client_id) or (
            isinstance(audience, list) and len(audience) > 1 and claims.get("azp") != self.client_id
        ):
            raise VevosError("invalid authorized party")
        if "at_hash" in claims:
            if self.signing_algorithm != "RS256":
                raise VevosError("ML-DSA-87 at_hash is not supported")
            digest = hashlib.sha256(access_token.encode("ascii")).digest()[:16]
            expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            if not isinstance(claims["at_hash"], str) or not hmac.compare_digest(claims["at_hash"], expected):
                raise VevosError("invalid access token hash")
        return claims

    def logout_url(self, post_logout_redirect_uri):
        redirect = _url(post_logout_redirect_uri)
        endpoint = self.metadata.get("end_session_endpoint")
        if not endpoint:
            raise VevosError("provider does not advertise an end-session endpoint")
        separator = "&" if urlsplit(endpoint).query else "?"
        return endpoint + separator + urlencode({
            "client_id": self.client_id,
            "post_logout_redirect_uri": redirect,
        })
