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
"""MimecastClient.request: retries, single-shot changes, error wording and log hygiene."""

import json
import logging

import httpx
import pytest

from mimecast_mcp import api_client
from mimecast_mcp.api_client import MimecastClient, MimecastCredentials, MimecastError

CREDS = MimecastCredentials("id-1", "secret-1", "api.services.mimecast.com")


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    async def instant(_seconds):
        return None

    monkeypatch.setattr(api_client.asyncio, "sleep", instant)
    api_client._token_cache.clear()


def make(handler):
    calls: list[httpx.Request] = []

    def transport(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/token":
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 1800})
        calls.append(request)
        return handler(request, len(calls))

    return MimecastClient(CREDS, httpx.AsyncClient(transport=httpx.MockTransport(transport))), calls


async def test_read_retries_and_returns_json():
    client, calls = make(lambda r, n: httpx.Response(503) if n < 3 else httpx.Response(200, json={"data": [1]}))
    assert await client.request("GET", "/api/x", params={"a": 1, "b": None}, read_only=True) == {"data": [1]}
    assert len(calls) == 3
    assert calls[0].headers["Authorization"] == "Bearer tok"
    assert calls[0].url.params["a"] == "1" and "b" not in calls[0].url.params


async def test_read_post_sends_json():
    client, calls = make(lambda r, n: httpx.Response(200, json={"ok": 1}))
    await client.request("POST", "/api/x", json_body={"data": [{"a": 1}]}, read_only=True)
    assert json.loads(calls[0].content) == {"data": [{"a": 1}]}


@pytest.mark.parametrize("status", [500, 502, 503, 302, 408])
async def test_change_unknown_not_retried(status):
    client, calls = make(lambda r, n: httpx.Response(status, headers={"Location": "https://x/"}))
    with pytest.raises(MimecastError) as e:
        await client.request("POST", "/api/x", json_body={})
    assert len(calls) == 1
    assert "may already have been carried out, check first" in e.value.message
    env = json.loads(e.value.to_envelope())["error"]
    assert env["retryable"] is False


async def test_change_timeout_and_disconnect_unknown():
    for exc in (httpx.ReadTimeout("t"), httpx.RemoteProtocolError("d")):
        def handler(r, n, exc=exc):
            raise exc

        client, calls = make(handler)
        with pytest.raises(MimecastError) as e:
            await client.request("DELETE", "/api/x")
        assert len(calls) == 1
        assert "may already have been carried out, check first" in e.value.message
        assert json.loads(e.value.to_envelope())["error"]["retryable"] is False


async def test_connect_error_not_sent():
    def handler(r, n):
        raise httpx.ConnectError("no")

    client, calls = make(handler)
    with pytest.raises(MimecastError) as e:
        await client.request("PUT", "/api/x", json_body={})
    assert "not sent" in e.value.message and e.value.refused is True


async def test_change_429_retried_then_not_carried_out():
    client, calls = make(lambda r, n: httpx.Response(429))
    with pytest.raises(MimecastError) as e:
        await client.request("POST", "/api/x", json_body={})
    assert len(calls) == 1 + api_client._MAX_RETRIES
    env = json.loads(e.value.to_envelope())["error"]
    assert env["code"] == "rate_limited" and env["retryable"] is True and "Not carried out" in env["message"]


async def test_change_429_then_ok():
    client, calls = make(lambda r, n: httpx.Response(429) if n == 1 else httpx.Response(200, json={"data": [{"id": "1"}]}))
    assert (await client.request("POST", "/api/x", json_body={}))["data"] == [{"id": "1"}]
    assert len(calls) == 2


async def test_empty_and_non_json_200_on_change():
    client, _ = make(lambda r, n: httpx.Response(200, content=b""))
    with pytest.raises(MimecastError) as e:
        await client.request("POST", "/api/x", json_body={}, empty_200_unknown=True)
    assert "may already have been carried out, check first" in e.value.message
    assert await client.request("POST", "/api/x", json_body={}) is None

    client, _ = make(lambda r, n: httpx.Response(200, text="<html>ok</html>"))
    with pytest.raises(MimecastError) as e:
        await client.request("POST", "/api/x", json_body={})
    assert "may already have been carried out, check first" in e.value.message


async def test_non_json_read_is_raw_response():
    client, _ = make(lambda r, n: httpx.Response(200, text="plain"))
    assert await client.request("GET", "/api/x") == {"raw_response": "plain"}


async def test_redirect_not_followed():
    client, calls = make(lambda r, n: httpx.Response(307, headers={"Location": "https://evil.example/"}))
    with pytest.raises(MimecastError):
        await client.request("GET", "/api/x")
    assert all(c.url.host == "api.services.mimecast.com" for c in calls)


async def test_4xx_shows_vendor_reason():
    body = {"fail": [{"errors": [{"code": "err_x", "message": "Group name already exists"}]}]}
    client, calls = make(lambda r, n: httpx.Response(400, json=body))
    with pytest.raises(MimecastError) as e:
        await client.request("POST", "/api/x", json_body={})
    assert len(calls) == 1 and "Group name already exists" in e.value.message
    env = json.loads(e.value.to_envelope())["error"]
    assert env["code"] == "invalid_argument" and env["retryable"] is False

    client, _ = make(lambda r, n: httpx.Response(403, json={"message": "Not allowed"}))
    with pytest.raises(MimecastError) as e:
        await client.request("POST", "/api/x", json_body={})
    assert "Not allowed" in e.value.message


async def test_fail_with_200_is_refusal():
    client, _ = make(lambda r, n: httpx.Response(200, json={"data": [], "fail": [{"errors": [{"code": "not_found", "message": "no such"}]}]}))
    with pytest.raises(MimecastError) as e:
        await client.request("POST", "/api/x", json_body={})
    assert e.value.status_code == 404 and e.value.refused is True


async def test_secret_path_never_logged_or_in_errors(caplog):
    caplog.set_level(logging.INFO, logger="mimecast_mcp.api")
    client, _ = make(lambda r, n: httpx.Response(500))
    with pytest.raises(MimecastError) as e:
        await client.request("DELETE", "/api/key/SECRET-abc123")
    assert "SECRET" not in caplog.text and "SECRET" not in e.value.message

    client, _ = make(lambda r, n: httpx.Response(500))
    with pytest.raises(MimecastError) as e:
        await client.request("DELETE", "/api/key/SECRET-abc123", log_path="/api/key/{id}")
    assert "SECRET" not in caplog.text and "SECRET" not in e.value.message
    assert "/api/key/{id}" in caplog.text


async def test_401_refreshes_token_once():
    client, calls = make(lambda r, n: httpx.Response(401) if n == 1 else httpx.Response(200, json={"a": 1}))
    assert await client.request("POST", "/api/x", json_body={}) == {"a": 1}
    assert len(calls) == 2
