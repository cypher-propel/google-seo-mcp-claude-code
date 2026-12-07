"""Allowlisted durable OAuth bridge; GitHub credentials never become MCP tokens.

Use ``TeamOAuthProvider.from_config(config)`` then mount ``provider.routes`` before
MCP routes, and use ``await provider.load_access_token(bearer)`` for verification.
The writable state directory is private and must survive process replacement.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus, urlencode, urlsplit

import httpx
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.server.auth.routes import (
    build_metadata,
    create_auth_routes,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.datastructures import FormData, QueryParams
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from .consumer_auth import emit_oauth_refusal

REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
GITHUB_AUTHORIZE = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN = "https://github.com/login/oauth/access_token"
GITHUB_USER = "https://api.github.com/user"
STATE_TTL = 600
CODE_TTL = 120
ACCESS_TTL = 3600
REFRESH_TTL = 30 * 24 * 3600
MAX_ROWS = 10000
MAX_RESPONSE_BYTES = 65536
MAX_REQUEST_BYTES = 16384
MAX_SECRET_FILE_BYTES = 16384
MAX_CLIENTS = 1024
MAX_CLIENT_BYTES = 4096
CLIENT_TTL = 90 * 24 * 3600
HTTP_TIMEOUT = 10.0
COOKIE = "__Host-google-seo-oauth"
_binding: contextvars.ContextVar[str] = contextvars.ContextVar("oauth_browser_binding", default="")


@dataclass(frozen=True)
class TeamOAuthConfig:
    public_base_url: str
    github_app_file: Path
    client_file: Path
    state_dir: Path
    github_allowed_logins: tuple[str, ...] = ()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Invalid OAuth document")
        result[key] = value
    return result


def _private_file(path, *, maximum):
    for parent in path.parents:
        if parent.is_symlink():
            raise ValueError("Invalid OAuth custody")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o137
        ):
            raise ValueError("Invalid OAuth custody")
        return stream.read(maximum + 1)


def _credentials(path: Path) -> dict[str, str]:
    raw = _private_file(path, maximum=MAX_SECRET_FILE_BYTES)
    if len(raw) > MAX_SECRET_FILE_BYTES:
        raise ValueError("OAuth credential file is too large")
    value = json.loads(raw, object_pairs_hook=_unique)
    if (
        not isinstance(value, dict)
        or set(value) != {"client_id", "client_secret"}
        or any(
            not isinstance(value.get(k), str)
            or not value[k]
            or len(value[k]) > 4096
            or not value[k].isascii()
            or any(ord(c) < 33 or ord(c) > 126 for c in value[k])
            for k in ("client_id", "client_secret")
        )
    ):
        raise ValueError("OAuth credential file requires client_id and client_secret")
    return {k: value[k] for k in ("client_id", "client_secret")}


def _error(error="invalid_request", status=400):
    headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    if status == 401:
        headers["WWW-Authenticate"] = 'Basic realm="oauth"'
    return JSONResponse({"error": error}, status_code=status, headers=headers)


class _Authenticator:
    """SDK adapter: Basic need not repeat client_id; accept Basic OR POST, not both."""

    def __init__(self, provider):
        self.provider = provider

    async def authenticate_request(self, request):
        form = dict(await request.form())
        auth = request.headers.get("authorization")
        if auth:
            if "client_secret" in form:
                raise AuthenticationError("Invalid client authentication")
            try:
                scheme, encoded = auth.split(" ", 1)
                if scheme.lower() != "basic":
                    raise ValueError
                cid, secret = base64.b64decode(encoded, validate=True).decode().split(":", 1)
                cid, secret = unquote_plus(cid), unquote_plus(secret)
                if "client_id" in form and form["client_id"] != cid:
                    raise ValueError
            except (ValueError, UnicodeError):
                raise AuthenticationError("Invalid client authentication") from None
        else:
            cid, secret = form.get("client_id"), form.get("client_secret")
        client = await self.provider.get_client(cid)
        if not client:
            raise AuthenticationError("Invalid client authentication")
        if client.token_endpoint_auth_method == "none":
            if auth or "client_secret" in form:
                raise AuthenticationError("Invalid client authentication")
        else:
            method = "client_secret_basic" if auth else "client_secret_post"
            # Preserve legacy team Basic/POST semantics, but bind dynamic methods.
            if (cid != self.provider.client.client_id
                    and client.token_endpoint_auth_method != method):
                raise AuthenticationError("Invalid client authentication")
            if not await self.provider.check_client_secret(client, secret):
                raise AuthenticationError("Invalid client authentication")
        form["client_id"] = cid
        request._form = FormData(form)
        return client


class TeamOAuthProvider:
    """Implements the SDK OAuthAuthorizationServerProvider protocol (structurally)."""

    def __init__(self, public_base_url, github_app_file, client_file, state_dir, transport=None,
                 *, github_allowed_logins=()):
        parsed = urlsplit(public_base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
        ):
            raise ValueError("OAuth public_base_url must be an HTTPS origin")
        self.public_base_url = public_base_url.rstrip("/")
        self.resource = self.public_base_url + "/mcp"
        self.github = _credentials(Path(github_app_file))
        self.credentials = _credentials(Path(client_file))
        self.transport = transport
        self.allowed_logins = frozenset(login.lower() for login in github_allowed_logins)
        directory = Path(state_dir)
        if directory == Path("/run/secrets") or Path("/run/secrets") in directory.parents:
            raise ValueError("Invalid OAuth state path")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if (
            any(p.is_symlink() for p in (directory, *directory.parents))
            or directory.stat().st_uid != os.getuid()
            or directory.stat().st_mode & 0o077
        ):
            raise ValueError("Invalid OAuth state custody")
        self.db_path = directory / "oauth.sqlite3"
        key_path = directory / "epoch.key"
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            key = _private_file(key_path, maximum=32)
        else:
            with os.fdopen(fd, "wb") as stream:
                key = secrets.token_bytes(32)
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
        if len(key) != 32:
            raise ValueError("Invalid OAuth epoch key")
        # Include issuer and upstream credentials: no cross-deployment or credential reuse.
        material = json.dumps(
            [self.public_base_url, self.credentials, self.github, sorted(self.allowed_logins)],
            sort_keys=True,
        )
        self.epoch = hmac.new(key, material.encode(), hashlib.sha256).hexdigest()
        try:
            fd = os.open(self.db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            _private_file(self.db_path, maximum=0)
        else:
            os.close(fd)
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS records (kind TEXT, digest TEXT PRIMARY KEY, "
                "epoch TEXT, expires REAL, payload TEXT)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS expiration ON records(expires)")
        os.chmod(self.db_path, 0o600)
        self.client = OAuthClientInformationFull(
            **self.credentials,
            redirect_uris=[REDIRECT_URI],
            token_endpoint_auth_method="client_secret_post",
            scope="mcp",
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
        )
        registration = ClientRegistrationOptions(
            enabled=True, valid_scopes=["mcp"], default_scopes=["mcp"]
        )
        self.registration = registration
        revocation = RevocationOptions(enabled=False)
        self.metadata = build_metadata(
            AnyHttpUrl(self.public_base_url), None, registration, revocation
        )
        self.metadata.token_endpoint_auth_methods_supported.append("none")
        self.routes = create_auth_routes(
            self,
            AnyHttpUrl(self.public_base_url),
            client_registration_options=registration,
            revocation_options=revocation,
        )
        # Preserve SDK metadata/route creation; adapt only its incomplete boundary handling.
        self.routes = [r for r in self.routes if r.path not in (
            "/authorize", "/token", "/register", "/.well-known/oauth-authorization-server"
        )]
        self.routes += [
            Route("/.well-known/oauth-authorization-server",
                  MetadataHandler(self.metadata).handle, methods=["GET"]),
            Route("/authorize", self._audited(self._authorize_http), methods=["GET", "POST"]),
            Route("/token", self._audited(self._token_http), methods=["POST"]),
            Route("/auth/callback", self._audited(self._callback), methods=["GET"]),
            Route("/register", self._audited(self._register_http), methods=["POST"]),
        ]
        self.routes += create_protected_resource_routes(
            AnyHttpUrl(self.resource), [AnyHttpUrl(self.public_base_url)], scopes_supported=["mcp"]
        )

    @classmethod
    def from_config(cls, config, *, transport=None):
        return cls(
            config.public_base_url,
            config.github_app_file,
            config.client_file,
            config.state_dir,
            transport=transport,
            github_allowed_logins=config.github_allowed_logins,
        )

    def _audited(self, handler):
        async def endpoint(request):
            try:
                response = await handler(request)
            except Exception:
                response = _error("temporarily_unavailable", 503)
            if response.status_code >= 400:
                # Never emit SDK descriptions, request data, or exceptions.
                try:
                    error = json.loads(response.body).get("error")
                except (ValueError, AttributeError):
                    error = None
                allowed = {
                    "invalid_request", "invalid_client", "invalid_client_metadata",
                    "invalid_redirect_uri", "invalid_target", "invalid_grant",
                    "unsupported_grant_type", "access_denied", "temporarily_unavailable",
                }
                reason = "oauth_" + error if type(error) is str and error in allowed else "oauth_invalid_request"
                request.scope["oauth_refusal_code"] = reason
                if not request.scope.get("oauth_edge_audit"):
                    emit_oauth_refusal(request.scope, response.status_code, reason)
            return response
        return endpoint

    def _db(self):
        # A class-based context manager is intentional: SDK error dataclasses are
        # frozen and cannot cross contextlib's generator __traceback__ assignment.
        class Connection(sqlite3.Connection):
            def __exit__(self, *args):
                try:
                    return super().__exit__(*args)
                finally:
                    self.close()

        db = sqlite3.connect(
            self.db_path, timeout=5, isolation_level="IMMEDIATE", factory=Connection
        )
        db.execute("PRAGMA max_page_count=16384")  # 64 MiB with standard 4096-byte pages
        db.execute("PRAGMA secure_delete=ON")
        return db

    @staticmethod
    def _digest(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def _put(self, db, kind, raw, ttl, payload):
        db.execute("DELETE FROM records WHERE expires<=? OR epoch!=?", (time.time(), self.epoch))
        if db.execute("SELECT COUNT(*) FROM records").fetchone()[0] >= MAX_ROWS:
            raise TokenError("invalid_grant", "OAuth storage unavailable")
        db.execute(
            "INSERT INTO records VALUES (?,?,?,?,?)",
            (kind, self._digest(raw), self.epoch, time.time() + ttl, json.dumps(payload)),
        )

    def _get(self, db, kind, raw, consume=False):
        row = db.execute(
            "SELECT payload,expires FROM records WHERE digest=? AND kind=? "
            "AND epoch=? AND expires>?",
            (self._digest(raw), kind, self.epoch, time.time()),
        ).fetchone()
        if row and consume:
            db.execute("DELETE FROM records WHERE digest=?", (self._digest(raw),))
        return (json.loads(row[0]), row[1]) if row else None

    async def get_client(self, client_id):
        if not isinstance(client_id, str) or not 0 < len(client_id) <= 4096:
            return None
        if client_id == self.client.client_id:
            return self.client
        with self._db() as db:
            saved = self._get(db, "client", client_id)
        if not saved:
            return None
        payload = dict(saved[0])
        payload.pop("client_secret_hash", None)
        return OAuthClientInformationFull(client_id=client_id, **payload)

    async def check_client_secret(self, client, secret):
        if not isinstance(secret, str) or not secret:
            return False
        if client.client_id == self.client.client_id:
            return hmac.compare_digest(secret.encode(), self.client.client_secret.encode())
        with self._db() as db:
            saved = self._get(db, "client", client.client_id)
        digest = saved[0].get("client_secret_hash") if saved else None
        return isinstance(digest, str) and hmac.compare_digest(self._digest(secret), digest)

    async def register_client(self, client_info):
        if (
            [str(uri) for uri in client_info.redirect_uris] != [REDIRECT_URI]
            or client_info.token_endpoint_auth_method not in (
                "none", "client_secret_post", "client_secret_basic"
            )
            or (client_info.token_endpoint_auth_method == "none") != (client_info.client_secret is None)
            or set(client_info.grant_types) != {"authorization_code", "refresh_token"}
            or client_info.response_types != ["code"]
            or client_info.scope != "mcp"
        ):
            raise RegistrationError("invalid_client_metadata", "Invalid client metadata")
        payload = client_info.model_dump(mode="json", exclude={"client_id", "client_secret"})
        if client_info.client_secret is not None:
            payload["client_secret_hash"] = self._digest(client_info.client_secret)
        if len(json.dumps(payload).encode()) > MAX_CLIENT_BYTES:
            raise RegistrationError("invalid_client_metadata", "Client metadata too large")
        try:
            with self._db() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM records WHERE expires<=? OR epoch!=?",
                           (time.time(), self.epoch))
                count = db.execute("SELECT COUNT(*) FROM records WHERE kind='client'").fetchone()[0]
                if count >= MAX_CLIENTS:
                    raise TokenError("invalid_grant", "OAuth storage unavailable")
                self._put(db, "client", client_info.client_id, CLIENT_TTL, payload)
        except (sqlite3.Error, TokenError):
            raise RegistrationError("invalid_client_metadata", "OAuth storage unavailable") from None

    async def authorize(self, client, params: AuthorizationParams):
        if (
            await self.get_client(client.client_id) is None
            or str(params.redirect_uri) != REDIRECT_URI
            or params.resource != self.resource
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge)
        ):
            raise AuthorizeError("invalid_request", "Invalid authorization request")
        state = secrets.token_urlsafe(32)
        payload = params.model_dump(mode="json")
        payload["scopes"] = ["mcp"]
        payload["client_id"] = client.client_id
        payload["binding"] = self._digest(_binding.get())
        try:
            with self._db() as db:
                self._put(db, "state", state, STATE_TTL, payload)
        except (sqlite3.Error, TokenError):
            raise AuthorizeError("temporarily_unavailable", "OAuth storage unavailable") from None
        return (
            GITHUB_AUTHORIZE
            + "?"
            + urlencode(
                {
                    "client_id": self.github["client_id"],
                    "redirect_uri": self.public_base_url + "/auth/callback",
                    "state": state,
                    "scope": "read:user",
                }
            )
        )

    async def _parameters(self, request):
        # Read streamed bodies to avoid buffering an attacker-controlled payload.
        if len(request.scope.get("query_string", b"")) > MAX_REQUEST_BYTES:
            raise ValueError
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_REQUEST_BYTES:
                raise ValueError
        request._body = bytes(body)
        if request.method == "GET":
            params = request.query_params
        else:
            if (
                request.headers.get("content-type", "").split(";")[0]
                != "application/x-www-form-urlencoded"
            ):
                raise ValueError
            params = await request.form()
        if len(params) != len(params.multi_items()):
            raise ValueError
        # Normalize only after original size/duplicate checks. Unknown labels
        # grant no extra authority: this service has exactly one scope.
        normalized = dict(params)
        normalized["scope"] = "mcp"
        if request.method == "GET":
            request._query_params = QueryParams(normalized)
        else:
            request._form = FormData(normalized)
        return params

    async def _authorize_http(self, request):
        marker = secrets.token_urlsafe(32)
        context = _binding.set(marker)
        try:
            params = await self._parameters(request)
            if (
                params.get("code_challenge_method") != "S256"
                or params.get("redirect_uri") != REDIRECT_URI
                or params.get("resource") != self.resource
            ):
                return _error()
            response = await AuthorizationHandler(self).handle(request)
            if response.status_code == 302 and response.headers.get("location", "").startswith(
                GITHUB_AUTHORIZE + "?"
            ):
                response.set_cookie(
                    COOKIE,
                    marker,
                    max_age=STATE_TTL,
                    secure=True,
                    httponly=True,
                    samesite="lax",
                    path="/",
                )
                return response
            location = response.headers.get("location", "")
            error = parse_qs(urlsplit(location).query).get("error", [None])[0]
            if error == "temporarily_unavailable":
                return _error(error, 503)
            return _error()
        except Exception:
            return _error("temporarily_unavailable", 503)
        finally:
            _binding.reset(context)

    async def _token_http(self, request):
        try:
            params = await self._parameters(request)
            if params.get("resource") != self.resource:
                return _error("invalid_target")
            # Check original bytes-as-text before the SDK's URL canonicalization:
            # equivalent host spellings/default ports are not the registered URI.
            if (params.get("grant_type") == "authorization_code"
                    and "redirect_uri" in params
                    and params.get("redirect_uri") != REDIRECT_URI):
                return _error()
            if params.get("grant_type") == "authorization_code" and not re.fullmatch(
                r"[A-Za-z0-9._~-]{43,128}", params.get("code_verifier", "")
            ):
                return _error()
            response = await TokenHandler(self, _Authenticator(self)).handle(request)
            if response.status_code != 200:
                error = json.loads(response.body).get("error", "invalid_request")
                return _error(
                    "invalid_client" if response.status_code == 401 else error, response.status_code
                )
            return response
        except Exception:
            return _error("invalid_request")

    async def _json(self, client, method, url, **kwargs):
        async with client.stream(method, url, **kwargs) as response:
            if (
                response.status_code != 200
                or response.headers.get("content-encoding", "identity") != "identity"
            ):
                raise ValueError
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise ValueError
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError
            return data

    async def _callback(self, request):
        try:
            params = await self._parameters(request)
            state, code = params.get("state", ""), params.get("code", "")
            if not state or not request.cookies.get(COOKIE):
                return _error()
            with self._db() as db:
                db.execute("BEGIN IMMEDIATE")
                saved = self._get(db, "state", state)
                if not saved or not hmac.compare_digest(
                    saved[0]["binding"], self._digest(request.cookies[COOKIE])
                ):
                    return _error()
                self._get(db, "state", state, consume=True)
            if not code or params.get("error"):
                return _error("access_denied")
            async with (
                asyncio.timeout(HTTP_TIMEOUT),
                httpx.AsyncClient(
                    transport=self.transport,
                    timeout=HTTP_TIMEOUT,
                    trust_env=False,
                    follow_redirects=False,
                    headers={"Accept-Encoding": "identity"},
                ) as client,
            ):
                upstream = await self._json(
                    client,
                    "POST",
                    GITHUB_TOKEN,
                    headers={"Accept": "application/json"},
                    data={
                        **self.github,
                        "code": code,
                        "redirect_uri": self.public_base_url + "/auth/callback",
                    },
                )
                github_token = upstream.get("access_token")
                if (
                    not isinstance(github_token, str)
                    or not github_token
                    or len(github_token) > 4096
                ):
                    raise ValueError
                user = await self._json(
                    client,
                    "GET",
                    GITHUB_USER,
                    headers={
                        "Authorization": "Bearer " + github_token,
                        "Accept": "application/json",
                    },
                )
            login = user.get("login")
            if (
                type(user.get("id")) is not int
                or user["id"] <= 0
                or type(login) is not str
                or re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", login) is None
                or login.lower() not in self.allowed_logins
            ):
                return _error("access_denied", 401)
            subject = "github:" + login.lower()
            payload = saved[0]
            payload.pop("binding")
            payload["subject"] = subject
            downstream = secrets.token_urlsafe(32)
            with self._db() as db:
                self._put(db, "code", downstream, CODE_TTL, payload)
            query = {"code": downstream}
            if payload["state"] is not None:
                query["state"] = payload["state"]
            response = RedirectResponse(
                REDIRECT_URI + "?" + urlencode(query),
                status_code=302,
                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
            )
            response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="lax", path="/")
            return response
        except Exception:
            return _error("access_denied")

    async def _register_http(self, request):
        try:
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > MAX_REQUEST_BYTES:
                    return _error("invalid_client_metadata")
            metadata = json.loads(body, object_pairs_hook=_unique)
            if not isinstance(metadata, dict) or metadata.get("redirect_uris") != [REDIRECT_URI]:
                return _error("invalid_redirect_uri")
            if (len(json.dumps(metadata).encode()) > MAX_CLIENT_BYTES
                    or (metadata.get("scope") is not None and not isinstance(metadata["scope"], str))):
                return _error("invalid_client_metadata")
            # SDK issues confidential secrets once; only hashes are persisted.
            metadata.setdefault("token_endpoint_auth_method", "none")
            metadata["scope"] = "mcp"
            request._json = metadata
            response = await RegistrationHandler(self, self.registration).handle(request)
            if response.status_code != 201:
                return _error("invalid_client_metadata")
            response.headers["Cache-Control"] = "no-store"
            return response
        except Exception:
            return _error("invalid_client_metadata")

    async def load_authorization_code(self, client, authorization_code):
        with self._db() as db:
            saved = self._get(db, "code", authorization_code)
        if not saved or saved[0]["client_id"] != client.client_id:
            return None
        payload, expiry = saved
        payload.pop("state", None)
        return AuthorizationCode(
            code=authorization_code, expires_at=expiry, **payload
        )

    def _issue(self, db, payload, scopes):
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        values = {
            "client_id": payload["client_id"],
            "scopes": scopes,
            "resource": self.resource,
            "subject": payload["subject"],
        }
        self._put(db, "access", access, ACCESS_TTL, values)
        self._put(db, "refresh", refresh, REFRESH_TTL, values)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=ACCESS_TTL,
            refresh_token=refresh,
            scope=" ".join(scopes),
        )

    async def exchange_authorization_code(self, client, authorization_code):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            saved = self._get(db, "code", authorization_code.code, consume=True)
            if not saved or saved[0]["client_id"] != client.client_id:
                raise TokenError("invalid_grant", "Invalid authorization code")
            return self._issue(db, saved[0], ["mcp"])

    async def load_refresh_token(self, client, refresh_token):
        with self._db() as db:
            saved = self._get(db, "refresh", refresh_token)
        return (
            RefreshToken(token=refresh_token, expires_at=int(saved[1]), **saved[0])
            if saved and saved[0]["client_id"] == client.client_id
            else None
        )

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            saved = self._get(db, "refresh", refresh_token.token, consume=True)
            if (
                not saved
                or saved[0]["client_id"] != client.client_id
                or any(s != "mcp" for s in scopes)
            ):
                raise TokenError("invalid_grant", "Invalid refresh token")
            return self._issue(db, saved[0], scopes)

    async def load_access_token(self, token):
        if not isinstance(token, str) or len(token) > 256:
            return None
        try:
            with self._db() as db:
                saved = self._get(db, "access", token)
            return AccessToken(token=token, expires_at=int(saved[1]), **saved[0]) if saved else None
        except (sqlite3.Error, ValueError):
            return None

    async def verify_token(self, token):
        return await self.load_access_token(token)

    async def revoke_token(self, token):
        with self._db() as db:
            db.execute("DELETE FROM records WHERE digest=?", (self._digest(token.token),))
