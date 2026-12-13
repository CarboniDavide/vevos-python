# Vevos Python SDK

A server-side OpenID Connect client for Python applications, including Django,
Flask and FastAPI. It uses discovery and Authorization Code with PKCE S256.
ID tokens are verified with the configured RS256 or ML-DSA-87 algorithm.

## Requirements and installation

Python 3.10 or later and a Vevos client with an exact registered redirect URI
are required. ML-DSA-87 requires a compatible `cryptography` backend (the
official wheels include a suitable OpenSSL version on supported platforms).
The selected algorithm must match the client's Vevos configuration.

This package has not been published to PyPI. From this directory:

```sh
python -m pip install .
```

## Configuration and login

```python
import os
from vevos import Client

client = Client(
    issuer="https://auth.example.com",
    client_id="my-app",
    client_secret=os.environ.get("VEVOS_CLIENT_SECRET"),  # None for public clients
    redirect_uri="https://app.example.com/auth/callback",
    signing_algorithm="RS256",  # or "ML-DSA-87"
)

url, transaction = client.start()
# Store transaction on the server, bound to this browser session and expiring
# after a few minutes; then redirect the browser to url.

# On callback: atomically retrieve and delete the transaction first, including
# when validation fails. callback_url includes the original query string.
tokens, claims = client.complete(callback_url, transaction)
# claims["sub"] is the verified identity. Keep tokens on the server.
```

`Client` performs discovery during construction; reuse it rather than creating
one per request. Errors from the SDK, HTTP client, OAuth library and signature
verification propagate to the caller. Reject the login on any error and do not
retry an authorization code after an error or timeout.

### Django integration sketch

This illustrates the framework boundary. `transaction_store` is an
application-provided server-side store: its `put(session_key, transaction,
ttl)` stores with expiration and `take_once(session_key)` must atomically
retrieve and delete it (for example with a Redis GETDEL operation). It must
not use Django's signed-cookie session backend to store the transaction.

```python
from django.http import HttpResponseBadRequest
from django.shortcuts import redirect
from django.views.decorators.http import require_GET

@require_GET
def login(request):
    if not request.session.session_key:
        request.session.create()
    url, transaction = client.start()
    transaction_store.put(request.session.session_key, transaction, ttl=300)
    return redirect(url)

@require_GET
def callback(request):
    session_key = request.session.session_key
    transaction = transaction_store.take_once(session_key) if session_key else None
    if transaction is None:
        return HttpResponseBadRequest("Login transaction expired")
    tokens, claims = client.complete(request.get_full_path(), transaction)
    # Map (issuer, claims["sub"]) to a local user and establish a Django session.
    # Store tokens server-side if needed; handle verification errors by rejecting login.
```

The application must provide the store and user mapping, handle authentication
errors, protect its own endpoints against CSRF, and use secure session cookies
(`HttpOnly`, `Secure`, and an appropriate `SameSite` policy). The SDK does not
manage application sessions, transaction expiry or storage. Never reuse a
transaction or obtain it from callback parameters.

## Logout and limitations

End the local session first, then redirect to
`client.logout_url("https://app.example.com/signed-out")`. The redirect must be
allowed by Vevos. The provider may ask the user to confirm logout.

- Intended for backend applications; keep client secrets and tokens server-side.
- HTTPS is required except for loopback HTTP during development.
- Confidential clients use `client_secret_post`; public clients omit the secret.
- RS256 is the default. Algorithms are pinned and never silently downgraded.
- ML-DSA-87 tokens with `at_hash` are rejected; do not store large ID tokens in cookies.
- Vevos does not issue refresh tokens; initiate a new login to renew tokens.

## Tests

```sh
python -m unittest discover -s tests -v
```

The tests generate real RSA and ML-DSA keys and require an ML-DSA-capable
cryptography backend. They use a simulated OIDC provider; test against your
Vevos deployment before production use.
