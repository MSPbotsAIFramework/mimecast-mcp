# Copyright 2026 MSPbots.ai
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Async client for the Mimecast API 2.0 (OAuth 2.0 client credentials, JSON POST endpoints)."""

import asyncio
import base64
import hashlib
import json as _json
import logging
import re
import time
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any

import httpx

from ._json import error_envelope

logger = logging.getLogger("mimecast_mcp.api")

_TIMEOUT = httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=5.0)
_MAX_RETRIES = 3
_MAX_BACKOFF_SECONDS = 20.0
# Whole-call budget including retries; the gateway times a tool call out at 120s.
_CALL_BUDGET_SECONDS = 100.0
# Tokens live 30 minutes; refresh a little early.
_TOKEN_MARGIN_SECONDS = 120.0

# One connection pool for the process. It never holds credentials: the
# Authorization header is set per request.
_shared_http_client: httpx.AsyncClient | None = None


class _RejectAllCookies(DefaultCookiePolicy):
    """Never store or send a cookie: the HTTP client is shared by every tenant."""

    def set_ok(self, cookie, request) -> bool:  # noqa: ANN001 - stdlib signature
        return False

    def return_ok(self, cookie, request) -> bool:  # noqa: ANN001 - stdlib signature
        return False


def _no_cookies() -> CookieJar:
    # A plain CookieJar: httpx uses it as is (an httpx.Cookies would be copied into a default jar).
    return CookieJar(policy=_RejectAllCookies())


def _get_shared_http_client() -> httpx.AsyncClient:
    global _shared_http_client
    if _shared_http_client is None:
        _shared_http_client = httpx.AsyncClient(cookies=_no_cookies(), timeout=_TIMEOUT, follow_redirects=False)
    return _shared_http_client


# Access tokens by sha256(host, client id, client secret). Only the derived
# token is kept, never the secret, and a different secret never reuses a token.
_token_cache: dict[str, tuple[str, float]] = {}
_MAX_CACHED_TOKENS = 1000


# status_code -> (error code, retryable). 0 means no HTTP response at all
# (connection error or timeout).
_STATUS_TO_CODE: dict[int, tuple[str, bool]] = {
    0: ("upstream_error", True),
    400: ("invalid_argument", False),
    401: ("unauthorized", False),
    403: ("unauthorized", False),
    404: ("not_found", False),
    409: ("invalid_argument", False),
    422: ("invalid_argument", False),
    429: ("rate_limited", True),
}


def classify_status(status_code: int) -> tuple[str, bool]:
    if status_code in _STATUS_TO_CODE:
        return _STATUS_TO_CODE[status_code]
    if status_code >= 500:
        return "upstream_error", True
    if status_code >= 400:
        return "invalid_argument", False
    return "upstream_error", True


class MimecastError(Exception):
    """``write`` marks a failed change: never retryable (429 apart). ``refused`` is True when Mimecast is known to have changed nothing."""

    def __init__(self, status_code: int, message: str, *, write: bool = False, refused: bool | None = None):
        self.status_code = status_code
        self.message = message
        self.write = write
        self.refused = refused
        super().__init__(f"Mimecast API error {status_code}: {message}")

    def to_envelope(self) -> str:
        code, retryable = classify_status(self.status_code)
        if self.write:
            if self.status_code == 429:
                return error_envelope("rate_limited", self.message, True)
            if not self.refused:
                return error_envelope("upstream_error", self.message, False)
            retryable = False
        return error_envelope(code, self.message, retryable)

    @property
    def retryable(self) -> bool:
        return self.status_code == 429 if self.write else classify_status(self.status_code)[1]


@dataclass(frozen=True)
class MimecastCredentials:
    client_id: str
    client_secret: str
    host: str
    # Set when a header value is malformed: tools then return invalid_argument
    # instead of calling Mimecast, while tools/list still works.
    header_error: str | None = None

    def __repr__(self) -> str:  # never leak the secret into logs or tracebacks
        return f"MimecastCredentials(host={self.host!r}, client_id={self.client_id!r}, client_secret=<redacted>)"

    def cache_key(self) -> str:
        return hashlib.sha256(f"{self.host}\0{self.client_id}\0{self.client_secret}".encode()).hexdigest()


@dataclass
class Page:
    data: list[Any]
    next_token: str | None


class MimecastClient:
    """Thin wrapper over the Mimecast API 2.0 for one caller's application credentials."""

    def __init__(self, credentials: MimecastCredentials, http_client: httpx.AsyncClient | None = None):
        self._credentials = credentials
        self._http = http_client
        self.header_error = credentials.header_error
        self.host = credentials.host
        self.base_url = f"https://{credentials.host}"

    def _http_client(self) -> httpx.AsyncClient:
        return self._http or _get_shared_http_client()

    async def token(self, force: bool = False) -> str:
        key = self._credentials.cache_key()
        cached = _token_cache.get(key)
        if cached and not force and cached[1] > time.monotonic():
            return cached[0]
        token, ttl = await self._fetch_token()
        if len(_token_cache) >= _MAX_CACHED_TOKENS:
            _token_cache.clear()
        _token_cache[key] = (token, time.monotonic() + max(60.0, ttl - _TOKEN_MARGIN_SECONDS))
        return token

    async def _fetch_token(self) -> tuple[str, float]:
        form = {
            "grant_type": "client_credentials",
            "client_id": self._credentials.client_id,
            "client_secret": self._credentials.client_secret,
        }
        attempt = 0
        while True:
            try:
                resp = await self._http_client().post(f"{self.base_url}/oauth/token", data=form, headers={"Accept": "application/json"})
            except httpx.TimeoutException:
                raise MimecastError(0, "Timed out getting a Mimecast access token") from None
            except httpx.RequestError as e:
                raise MimecastError(0, f"Network error getting a Mimecast access token: {type(e).__name__}") from None
            logger.info("mimecast_api method=POST path=/oauth/token status=%s attempt=%d", resp.status_code, attempt)
            if (resp.status_code == 429 or resp.status_code >= 500) and attempt < _MAX_RETRIES:
                attempt += 1
                await asyncio.sleep(_retry_delay(resp, attempt - 1))
                continue
            if resp.status_code in (400, 401, 403):
                raise MimecastError(401, f"Mimecast rejected the client id / client secret ({_error_message(resp, '/oauth/token')})")
            if resp.status_code >= 400:
                raise MimecastError(resp.status_code, _error_message(resp, "/oauth/token"))
            try:
                payload = resp.json()
                return str(payload["access_token"]), float(payload.get("expires_in") or 1800)
            except (ValueError, KeyError, TypeError):
                raise MimecastError(502, "Mimecast returned no access token") from None

    async def call(
        self,
        path: str,
        data: list[dict[str, Any]] | None = None,
        *,
        read: bool = True,
        page_size: int | None = None,
        page_token: str | None = None,
    ) -> Page:
        """POST ``{"meta": {...}, "data": data}`` to ``path``.

        Mimecast reports per-item failures in ``fail`` with HTTP 200; when nothing
        succeeded they become a MimecastError.
        """
        body: dict[str, Any] = {"data": data if data is not None else []}
        pagination = {k: v for k, v in (("pageSize", page_size), ("pageToken", page_token)) if v}
        if pagination:
            body["meta"] = {"pagination": pagination}

        if not read:
            # A change goes through request(): sent once, no redirects, unclear outcomes reported as unknown.
            payload = await self.request("POST", path, json_body=body, strict_write=True, empty_200_unknown=True)
            if payload is None:
                raise _unknown(200, _safe_path(path), "the answer was empty")
            if not isinstance(payload, dict):
                payload = {"data": payload}
            rows = payload.get("data")
            rows = rows if isinstance(rows, list) else ([] if rows is None else [rows])
            return Page(rows, ((payload.get("meta") or {}).get("pagination") or {}).get("next") or None)

        url = f"{self.base_url}{path}"
        started = time.monotonic()
        attempt = 0
        refreshed = False
        while True:
            t0 = time.monotonic()
            resp: httpx.Response | None = None
            error: MimecastError | None = None
            token = await self.token()
            try:
                resp = await self._http_client().post(
                    url,
                    json=body,
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json", "User-Agent": "MSPbotsMimecastMCP/1.0"},
                )
                status = resp.status_code
            except httpx.TimeoutException:
                status, error = 0, MimecastError(0, f"Timed out calling Mimecast ({path})")
            except httpx.RequestError as e:
                status, error = 0, MimecastError(0, f"Network error calling Mimecast ({path}): {type(e).__name__}")

            logger.info("mimecast_api method=POST path=%s status=%s ms=%d attempt=%d", path, status, (time.monotonic() - t0) * 1000, attempt)

            if status == 401 and not refreshed:
                # The cached token may have been revoked or expired early.
                refreshed = True
                await self.token(force=True)
                continue

            # 429 is refused before processing, so any call may retry it; other
            # failures are retried only for reads, so a change never runs twice.
            retryable = status == 429 or (read and (status == 0 or status >= 500))
            if retryable and attempt < _MAX_RETRIES:
                delay = _retry_delay(resp, attempt)
                if time.monotonic() - started + delay < _CALL_BUDGET_SECONDS:
                    attempt += 1
                    await asyncio.sleep(delay)
                    continue
            if error is not None:
                raise error
            assert resp is not None
            if resp.status_code >= 400:
                raise MimecastError(resp.status_code, _error_message(resp, path))
            try:
                payload = resp.json() if resp.content.strip() else {}
            except ValueError:
                raise MimecastError(502, f"Mimecast returned a non-JSON response for {path}") from None
            payload = payload if isinstance(payload, dict) else {"data": payload}
            rows = payload.get("data")
            rows = rows if isinstance(rows, list) else ([] if rows is None else [rows])
            failures = payload.get("fail") or []
            if failures and not rows:
                raise _failure_error(failures, path)
            pagination_meta = (payload.get("meta") or {}).get("pagination") or {}
            return Page(rows, pagination_meta.get("next") or None)


    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        json: Any = None,
        form_body: dict[str, Any] | None = None,
        multipart_body: dict[str, Any] | None = None,
        content: Any = None,
        content_type: str | None = None,
        headers: dict[str, str] | None = None,
        strict_write: bool = False,
        empty_200_unknown: bool = False,
        side_effect: bool = False,
        read_only: bool = False,
        log_path: str | None = None,
        **_unused: Any,
    ) -> Any:
        """Generic call for the generated tools. Returns parsed JSON (None for an empty answer).

        A change (non-GET and not ``read_only``, or ``strict_write`` / ``side_effect``) is sent once, redirects
        are not followed, and only a 429 is retried. Anything but a clear answer raises a
        MimecastError(write=True) saying the change may already have been carried out. Reads retry like call().
        ``log_path`` is the path shown in logs and errors; by default id-like segments are masked as ***.
        """
        method = method.upper()
        write = strict_write or side_effect or (method not in ("GET", "HEAD") and not read_only)
        shown = log_path or _safe_path(path)
        url = f"{self.base_url}{path}"
        query = {k: v for k, v in (params or {}).items() if v is not None}
        hdrs = {"Accept": "application/json", "User-Agent": "MSPbotsMimecastMCP/1.0", **(headers or {})}
        kwargs = _request_body(json_body if json_body is not None else json, form_body, multipart_body, content, content_type, hdrs, write)

        started = time.monotonic()
        attempt = 0
        refreshed = False
        while True:
            t0 = time.monotonic()
            resp: httpx.Response | None = None
            exc: httpx.HTTPError | None = None
            hdrs["Authorization"] = f"Bearer {await self.token()}"
            try:
                resp = await self._http_client().request(method, url, params=query or None, headers=hdrs, follow_redirects=False, **kwargs)
                status = resp.status_code
            except httpx.RequestError as e:  # includes timeouts
                status, exc = 0, e
            logger.info("mimecast_api method=%s path=%s status=%s ms=%d attempt=%d", method, shown, status, (time.monotonic() - t0) * 1000, attempt)

            if status == 401 and not refreshed:
                refreshed = True
                await self.token(force=True)
                continue
            if (status == 429 or (not write and (status == 0 or status >= 500))) and attempt < _MAX_RETRIES:
                delay = _retry_delay(resp, attempt)
                if time.monotonic() - started + delay < _CALL_BUDGET_SECONDS:
                    attempt += 1
                    await asyncio.sleep(delay)
                    continue
            break

        if exc is not None:
            if write:
                if isinstance(exc, _NOT_SENT):
                    raise MimecastError(0, f"Could not connect to Mimecast ({shown}). The request was not sent.", write=True, refused=True) from None
                raise _unknown(0, shown) from None
            kind = "Timed out" if isinstance(exc, httpx.TimeoutException) else f"Network error ({type(exc).__name__})"
            raise MimecastError(0, f"{kind} calling Mimecast ({shown})") from None
        assert resp is not None
        if status == 429:
            raise MimecastError(429, _RATE_LIMITED if write else _error_message(resp, shown), write=write, refused=True if write else None)
        if write and (status >= 500 or status == 408 or status < 200 or 300 <= status < 400):
            raise _unknown(status, shown)
        if status >= 400:
            raise MimecastError(status, _error_message(resp, shown), write=write, refused=True if write else None)
        if 300 <= status < 400:  # reads: redirects are not followed and are no answer
            raise MimecastError(502, f"Mimecast answered with a redirect (HTTP {status}) for {shown}")
        if not resp.content.strip():
            if write and status == 204:
                return {"no_content": True}
            if write and empty_200_unknown:
                raise _unknown(status, shown, "empty answer")
            return None
        try:
            payload = resp.json()
        except ValueError:
            if write:
                raise _unknown(status, shown, "the answer was not JSON") from None
            return {"raw_response": resp.text[:2000]}
        if isinstance(payload, dict) and payload.get("fail") and not payload.get("data"):
            err = _failure_error(payload["fail"], shown)
            raise MimecastError(err.status_code, err.message, write=write, refused=True if write else None)
        return payload

_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
_UNKNOWN_TAIL = "The change may already have been carried out, check first in Mimecast; do not run it again before that."
_RATE_LIMITED = "Not carried out: Mimecast is rate limiting (HTTP 429). Nothing was changed. Wait a moment, then send it again."
_SAFE_SEGMENT = re.compile(r"^[A-Za-z][A-Za-z_-]{0,31}$|^v\d+$|^2\.0$")


def _safe_path(path: str) -> str:
    """Path for logs and errors: plain word segments stay, ids and tokens become ***."""
    return "/".join(seg if not seg or _SAFE_SEGMENT.match(seg) else "***" for seg in path.split("?", 1)[0].split("/"))


def _unknown(status: int, shown: str, detail: str = "") -> MimecastError:
    what = f"Mimecast answered HTTP {status}" if status else "Mimecast did not answer"
    if detail:
        what += f" ({detail})"
    return MimecastError(status, f"Result unknown: {what} for {shown}. {_UNKNOWN_TAIL}", write=True, refused=False)


def _file_bytes(key: str, val: dict[str, Any], write: bool) -> bytes:
    if "content_base64" in val:
        try:
            return base64.b64decode("".join(str(val["content_base64"]).split()), validate=True)
        except ValueError:
            raise MimecastError(400, f"{key}: content_base64 is not valid base64. Nothing was sent.", write=write, refused=True) from None
    return str(val.get("content", "")).encode()


def _request_body(json_body: Any, form_body: Any, multipart_body: Any, content: Any, content_type: str | None, hdrs: dict[str, str], write: bool) -> dict[str, Any]:
    if json_body is not None:
        return {"json": json_body}
    if form_body is not None:
        return {"data": {k: v if isinstance(v, str) else _json.dumps(v) for k, v in form_body.items()}}
    if multipart_body is not None:
        files: dict[str, Any] = {}
        for key, val in multipart_body.items():
            if isinstance(val, dict) and "filename" in val and ("content" in val or "content_base64" in val):
                files[key] = (val["filename"], _file_bytes(key, val, write), val.get("content_type") or "application/octet-stream")
            else:
                files[key] = (None, val if isinstance(val, str) else _json.dumps(val))
        return {"files": files}
    if content is not None:
        if content_type:
            hdrs["Content-Type"] = content_type
        if isinstance(content, dict) and ("content_base64" in content or "content" in content):
            return {"content": _file_bytes("body", content, write)}
        return {"content": content if isinstance(content, (bytes, str)) else _json.dumps(content)}
    return {}


def _failure_error(failures: list[Any], path: str) -> MimecastError:
    messages: list[str] = []
    codes: list[str] = []
    for item in failures:
        for err in (item.get("errors") if isinstance(item, dict) else None) or []:
            if isinstance(err, dict):
                codes.append(str(err.get("code") or ""))
                messages.append(str(err.get("message") or err.get("code") or "error"))
    text = "; ".join(messages)[:500] or "request failed"
    joined = " ".join(codes).lower()
    if any(word in joined for word in ("not_found", "no_record", "not_exist", "unknown_id")):
        status = 404
    elif any(word in joined for word in ("access_denied", "forbidden", "permission", "unauthori")):
        status = 403
    elif "rate" in joined:
        status = 429
    else:
        status = 400
    return MimecastError(status, f"Mimecast could not process {path}: {text}")


def _retry_delay(resp: httpx.Response | None, attempt: int) -> float:
    if resp is not None:
        reset_ms = resp.headers.get("X-RateLimit-Reset")
        if reset_ms:
            try:
                return max(0.0, min(float(reset_ms) / 1000.0, _MAX_BACKOFF_SECONDS))
            except ValueError:
                pass
        retry_after = resp.headers.get("Retry-After")
        if retry_after:
            try:
                return max(0.0, min(float(retry_after), _MAX_BACKOFF_SECONDS))
            except ValueError:
                pass
    return min(float(2**attempt), _MAX_BACKOFF_SECONDS)


def _error_message(resp: httpx.Response, path: str) -> str:
    fallback = f"Mimecast returned HTTP {resp.status_code} for {path}"
    try:
        payload = resp.json()
    except ValueError:
        text = resp.text.strip()
        if text.lower().startswith("<"):
            return fallback  # an HTML error page, not useful to the agent
        return f"{fallback}: {text[:300]}" if text else fallback
    if isinstance(payload, dict):
        for item in payload.get("fail") or []:
            if isinstance(item, dict):
                errors = item.get("errors") or [item]
                text = "; ".join(str(e.get("message") or e.get("code")) for e in errors if isinstance(e, dict))
                if text:
                    return f"{fallback}: {text[:500]}"
        message = payload.get("error_description") or payload.get("message") or payload.get("error")
        if isinstance(message, dict):
            message = message.get("message")
        if message:
            return f"{fallback}: {str(message)[:500]}"
    return fallback
