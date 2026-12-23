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
"""Offline tests for the generated Mimecast tools: one parametrized case per operation (in-process mock transport, no respx dependency).

Checks method, URL path, query params, request body, grant/confirm gating, _meta/annotations by class,
response trimming and the error envelope. No network, no credentials.
"""
import json
from urllib.parse import quote

import httpx
import pytest
try:
    from mcp.server.fastmcp import FastMCP
    _V1 = True
except ImportError:  # standalone fastmcp>=2 (async registry accessors)
    from fastmcp import FastMCP
    _V1 = False

from mimecast_mcp import api_client
from mimecast_mcp.api_client import MimecastClient, MimecastCredentials
from mimecast_mcp.tools import generated as G
from mimecast_mcp.tools import generated_ops as GO
from mimecast_mcp.tools import generated_shape as S
from mimecast_mcp.tools.generated_ops import OPS

class _Calls(list):
    @property
    def last(self):
        return self[-1]


class _Route:
    def __init__(self, method, path):
        self.method, self.path, self.response, self.calls = method, path, None, _Calls()

    def mock(self, return_value):
        self.response = return_value
        return self

    @property
    def call_count(self):
        return len(self.calls)

    def matches(self, req):
        return (self.method is None or req.method == self.method) and (self.path is None or req.url.path == self.path)


class _MockTransport:
    """Patches httpx.AsyncClient.send so every client (including shared module-level ones) hits the routes."""

    def __init__(self, assert_all_called=True):
        self.routes, self.assert_all_called = [], assert_all_called

    def route(self, method=None, path=None):
        r = _Route(method, path)
        self.routes.append(r)
        return r

    def __enter__(self):
        mock = self

        async def send(client, request, **kw):
            await request.aread()
            for m_, p_, j_ in EXTRA:
                if request.method == m_ and request.url.path == p_:
                    return httpx.Response(200, json=j_, request=request)
            for r in mock.routes:
                if r.matches(request):
                    r.calls.append(type("Call", (), {"request": request}))
                    resp = r.response
                    return httpx.Response(resp.status_code, content=resp.content, headers=resp.headers, request=request)
            raise AssertionError(f"unmocked request {request.method} {request.url}")

        self._orig = httpx.AsyncClient.send
        httpx.AsyncClient.send = send
        return self

    def __exit__(self, *a):
        httpx.AsyncClient.send = self._orig
        if a[0] is None and self.assert_all_called:
            assert all(r.calls for r in self.routes), "a mocked route was not called"


class respx:  # minimal stand-in used below
    mock = staticmethod(lambda assert_all_called=True: _MockTransport(assert_all_called))


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    api_client._token_cache.clear()
    """Vendor clients may back off and retry on 429/5xx; keep the offline tests instant."""
    import asyncio

    async def _fast(*a, **k):
        return None

    monkeypatch.setattr(asyncio, "sleep", _fast)


FACTORY = (lambda: MimecastClient(MimecastCredentials('id-1', 'secret-1', 'api.services.mimecast.com')))
EXTRA = [('POST', '/oauth/token', {'access_token': 'tok', 'expires_in': 1800})]  # token call before each request
EXPECT = (lambda p: p)
BY = {o["name"]: o for o in OPS}


def _val(p):
    t = p["type"]
    if t == "array":
        if p.get("enum"):
            return [p["enum"][0]]
        return {"string": ["a", "b"], "integer": [1, 2], "number": [1.5], "boolean": [True]}.get(p["item"], [{"k": "v"}])
    if p.get("enum"):
        return p["enum"][0]
    return {"string": "v1", "integer": 7, "number": 1.5, "boolean": True, "object": {"k": "v"}}[t]


def _body(op):
    k = op["body"]["kind"]
    return "<x/>" if k == "text" else {"k": "v"}


def _args(op):
    a = {p["py"]: _val(p) for p in op["params"]}
    if op["body"]:
        a["body"] = _body(op)
    return a


_GRANT = {"fn": lambda n: True}
_APP = FastMCP("t")
G.register(_APP, FACTORY, check_grant=lambda n: _GRANT["fn"](n), shape=S.shape, served=("read", "restricted_read", "write", "high_risk"))


def _app(grant=lambda n: True):
    """One shared app (registering hundreds of tools is slow); the grant policy is swapped per test."""
    _GRANT["fn"] = grant if grant is not None else (lambda n: False)
    return _APP


async def _get_tool(app, name):
    return app._tool_manager.get_tool(name) if _V1 else await app.get_tool(name)


async def _names(app):
    return [t.name for t in (app._tool_manager.list_tools() if _V1 else await app.list_tools())]


def _ann_get(tool, camel):
    a = tool.annotations
    snake = "".join("_" + c.lower() if c.isupper() else c for c in camel)
    return getattr(a, snake) if hasattr(a, snake) else getattr(a, camel, None)


def _text(res):
    content = getattr(res, "content", None) or (res[0] if isinstance(res, tuple) else res)
    return "\n".join(getattr(c, "text", str(c)) for c in content)


def _expected_path(op):
    path = op["path"]
    for p in op["params"]:
        if p["loc"] == "path":
            path = path.replace("{" + p["wire"] + "}", quote(str(_val(p)), safe="/" if p.get("slash") else ""))
    return EXPECT(path)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(BY))
async def test_tool(name):
    op = BY[name]
    app = _app()
    with respx.mock(assert_all_called=True) as mock:
        route = mock.route(method=op["method"], path=_expected_path(op)).mock(
            return_value=httpx.Response(200, json={"a": [1], "b": None, "c": "", "d": {}}))
        out = _text(await app.call_tool(name, _args(op)))
        req = route.calls.last.request
    assert req.method == op["method"]
    assert req.url.path == _expected_path(op)
    for p in op["params"]:
        if p["loc"] == "header":
            assert req.headers[p["wire"]] == str(_val(p)), p["wire"]
            continue
        if p["loc"] != "query" or p.get("local"):
            assert not (p.get("local") and p["wire"] in req.url.params), p["wire"]
            continue
        v = _val(p)
        if isinstance(v, dict):  # deepObject: {"k": "v"} -> wire[k]=v, never a Python repr
            assert req.url.params.get_list(f'{p["wire"]}[k]') == ["v"], (p["wire"], str(req.url))
            assert p["wire"] not in req.url.params, p["wire"]
            continue
        got = req.url.params.get_list(p["wire"])
        if isinstance(v, list):
            sv = ["true" if x is True else "false" if x is False else str(x) for x in v]
            want = [",".join(sv)] if p.get("csv") else sv
        elif isinstance(v, bool):
            want = ["true" if v else "false"]
        else:
            want = [str(v)]
        assert got == want, (p["wire"], got, want)
    if op["body"]:
        b = _body(op)
        if op["body"]["kind"] == "json":
            assert json.loads(req.content) == b
        elif op["body"]["kind"] == "multipart":
            assert b"multipart/form-data" in req.headers["content-type"].encode() and b'name="k"' in req.content
        elif op["body"]["kind"] == "form":
            assert dict(httpx.QueryParams(req.content.decode())) == {"k": "v"}
        else:
            assert req.content == b.encode()
    else:
        assert not req.content
    assert json.loads(out) == {"a": [1]}  # nulls / empty values trimmed


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(BY))
async def test_gating_and_meta(name):
    op = BY[name]
    app = _app(grant=None)
    tool = await _get_tool(app, name)
    gated = True
    assert tool.meta["requiresExplicitGrant"] is gated
    assert _ann_get(tool, "readOnlyHint") is (op["cls"] in ("read", "restricted_read"))
    if op["method"] == "DELETE":
        assert _ann_get(tool, "destructiveHint") is True
    if not gated:
        return
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route().mock(return_value=httpx.Response(200, json={}))
        assert "unauthorized" in _text(await app.call_tool(name, _args(op)))
        app2 = _app(grant=lambda n: n == name)
        assert "confirm" not in _args(op) and "confirm" not in (await _get_tool(app2, name)).parameters["properties"]
        # grant for a different tool must not unlock this one
        app3 = _app(grant=lambda n: n != name)
        assert "unauthorized" in _text(await app3.call_tool(name, _args(op)))
        assert route.call_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(BY))
async def test_error_envelope(name):
    op = BY[name]
    app = _app()
    for status, code in ((404, "not_found"), (429, "rate_limited"), (500, "upstream_error")):
        with respx.mock() as mock:
            mock.route(method=op["method"], path=_expected_path(op)).mock(
                return_value=httpx.Response(status, json={"message": "boom"}))
            data = json.loads(_text(await app.call_tool(name, _args(op))))
        assert data["error"]["code"] == code and data["error"]["http_status"] == status
        write = op["cls"] in ("write", "high_risk")
        assert data["error"]["retryable"] is (status == 429 or (status == 500 and not write))


@pytest.mark.asyncio
@pytest.mark.parametrize("exc_cls", [httpx.ConnectError, httpx.ReadTimeout])
async def test_network_error_returns_envelope(monkeypatch, exc_cls):
    """Network errors / timeouts never surface as a bare ToolError: upstream_error envelope, writes never retryable."""
    app = _app()

    async def boom(client, request, **kw):
        raise exc_cls("boom", request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", boom)
    seen = set()
    for op in OPS:
        write = op["cls"] in ("write", "high_risk")
        if write in seen or (write is False and op["method"] != "GET" and not False):
            continue
        seen.add(write)
        data = json.loads(_text(await app.call_tool(op["name"], _args(op))))
        assert data["error"]["code"] == "upstream_error"
        assert data["error"]["retryable"] is (not write)
    assert seen == {True, False}


@pytest.mark.asyncio
async def test_registry_complete_and_unique():
    app = _app()
    names = await _names(app)
    assert len(OPS) == len(BY)
    assert set(BY) <= set(names)


def test_slim_caps():
    big = {"items": [{"id": i, "v": None} for i in range(200)], "s": "x" * 5000}
    out = json.loads(G.render(big))
    assert len(out["items"]) == G.MAX_ITEMS + 1 and "_truncated" in out["items"][-1]
    assert len(out["s"]) <= G.MAX_STR + 1
    huge = {"k%d" % i: "y" * 500 for i in range(200)}
    assert json.loads(G.render(huge))["truncated"] is True


@pytest.mark.asyncio
async def test_path_param_injection_rejected():
    cand = [(o, p) for o in OPS if o["cls"] == "read" for p in o["params"]
            if p["loc"] == "path" and p["type"] == "string" and not p.get("enum")]
    if not cand:
        pytest.skip("no string path parameters")
    op, pp = cand[0]
    app = _app()
    a = _args(op)
    a[pp["py"]] = "../x"
    with respx.mock(assert_all_called=False) as mock:
        route = mock.route().mock(return_value=httpx.Response(200, json={}))
        assert "invalid_argument" in _text(await app.call_tool(op["name"], a))
        assert route.call_count == 0


@pytest.mark.asyncio
async def test_default_registration_hides_gated_tools():
    app = FastMCP("t")
    G.register(app, FACTORY)  # no grant gate -> nothing generated is visible (reads included)
    names = set(await _names(app))
    assert names == set()


# ---- Mimecast specifics ----
def _first(pred):
    return next(o for o in OPS if pred(o))


def test_names_unique_prefixed_and_clear_of_handwritten():
    import re
    from pathlib import Path

    names = [o["name"] for o in OPS]
    assert len(names) == len(set(names))
    assert all(re.fullmatch(r"mimecast_[a-z0-9_]+", n) and len(n) <= 64 for n in names)
    tools_dir = Path(G.__file__).parent
    hand = set()
    for f in tools_dir.glob("*.py"):
        if not f.name.startswith("generated"):
            hand |= set(re.findall(r"async def (mimecast_[a-z0-9_]+)\(", f.read_text()))
    assert hand and not hand & set(names)


def test_paths_are_relative_to_the_client_base_url():
    for o in OPS:
        assert o["path"].startswith("/") and "://" not in o["path"], o["name"]
    dm = [o for o in OPS if "dmarc" in o["name"] and o["name"].startswith("mimecast_") and o["path"].startswith("/dmarc-analyzer/v1/")]
    assert len(dm) >= 80  # the DMARC Analyzer server prefix is kept in the path
    assert not [o for o in OPS if o["path"].startswith("/api/api/")]
    pairs = [(o["method"], o["path"]) for o in OPS]
    assert len(pairs) == len(set(pairs))  # an endpoint repeated in several specs is one tool


def test_classes_and_flags():
    for o in OPS:
        last = o["path"].rsplit("/", 1)[-1]
        if o["method"] == "DELETE" or (o["method"] == "POST" and ("bulk" in last or "delete" in last)):
            assert o["cls"] == "high_risk", o["name"]
        assert o["cls"] in ("read", "restricted_read", "write", "high_risk")
    assert GO.UNTESTED is True and GO.WRITE_KWARGS == {"strict_write": True} and GO.EMPTY_WRITE_UNKNOWN is True
    assert GO.READ_POST_KWARGS == {"read_only": True} and GO.NEVER_SERVED == []
    for o in OPS:
        if o["cls"] != "read":
            assert GO.EFFECTS.get(o["name"]), o["name"]
        if o["method"] == "DELETE":
            e = GO.EFFECTS[o["name"]].lower()
            assert any(w in e for w in ("undone", "restore", "recreate", "again")), o["name"]
    for gone in ("/api/file/file-upload", "/api/archive/get-file", "/api/gateway/message/get-file", "/dmarc-analyzer/v1/reports/forensic/download"):
        assert gone not in {o["path"] for o in OPS}


@pytest.mark.asyncio
async def test_descriptions_carry_class_notes_untested_and_secret_lead():
    app = _app()
    for o in OPS:
        d = (await _get_tool(app, o["name"])).description
        assert "[not yet tested with a live account]" in d, o["name"]
        if o["name"] in GO.SECRET_TOOLS:
            assert d.startswith("Returns a password / secret in plain text."), o["name"]
            assert o["cls"] in ("restricted_read", "high_risk")
        elif o["cls"] == "restricted_read":
            assert "sensitive" in d, o["name"]
    for o in OPS:
        if o["cls"] == "restricted_read" and o["name"] not in GO.SECRET_TOOLS:
            assert GO.EFFECTS[o["name"]].startswith(("Returns", "Read only")), o["name"]


@pytest.mark.asyncio
async def test_legacy_body_is_sent_as_the_data_envelope_and_post_read_is_repeatable():
    op = BY["mimecast_find_held_messages"]
    assert op["cls"] == "restricted_read" and op["body"]["kind"] == "json" and "data" in op["body"]["desc"]
    app = _app()
    body = {"data": [{"admin": True}], "meta": {"pagination": {"pageSize": 5}}}
    with respx.mock() as mock:
        route = mock.route(method="POST", path=op["path"]).mock(return_value=httpx.Response(200, json={"data": [{"id": "a"}], "meta": {"pagination": {"next": "n1"}}}))
        out = json.loads(_text(await app.call_tool(op["name"], {"body": body})))
        assert json.loads(route.calls.last.request.content) == body
    assert out["data"] == [{"id": "a"}] and out["meta"]["pagination"]["next"] == "n1"
    with respx.mock() as mock:  # a search sent as POST is a read: retried on a 5xx
        route = mock.route(method="POST", path=op["path"]).mock(return_value=httpx.Response(503, json={"message": "x"}))
        data = json.loads(_text(await app.call_tool(op["name"], {"body": body})))
        assert route.call_count > 1 and data["error"]["retryable"] is True


@pytest.mark.asyncio
async def test_legacy_truncated_list_says_how_to_page():
    op = BY["mimecast_find_held_messages"]
    app = _app()
    rows = [{"id": str(i), "subject": "s"} for i in range(80)]
    with respx.mock() as mock:
        mock.route(method="POST", path=op["path"]).mock(return_value=httpx.Response(200, json={"data": rows, "meta": {"pagination": {"next": "tok2"}}}))
        out = _text(await app.call_tool(op["name"], {"body": {"data": [{}]}}))
    assert "meta.pagination.pageToken" in out and "no paging parameter" not in out and '"next":"tok2"' in out


@pytest.mark.asyncio
async def test_modern_truncated_list_names_page_token():
    op = BY["mimecast_list_threats_events"]
    app = _app()
    rows = [{"id": str(i), "subject": "s"} for i in range(80)]
    with respx.mock() as mock:
        mock.route(method="GET", path=op["path"]).mock(return_value=httpx.Response(200, json={"value": rows, "nextPage": "abc"}))
        out = _text(await app.call_tool(op["name"], {"timestamp_range_starts_at": "2026-01-01T00:00:00Z"}))
    assert "page_token" in out and '"nextPage":"abc"' in out
    assert "nextPage" in GO.EFFECTS[op["name"]] and "page_token" in GO.EFFECTS[op["name"]]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [500, 502, 503, 504])
async def test_change_is_sent_once_and_outcome_unknown(status):
    for op in (BY["mimecast_hold_release"], BY["mimecast_delete_connectors"], BY["mimecast_create_policy_blockedsenders"]):
        app = _app()
        with respx.mock() as mock:
            route = mock.route(method=op["method"], path=_expected_path(op)).mock(return_value=httpx.Response(status, json={"message": "boom"}))
            data = json.loads(_text(await app.call_tool(op["name"], _args(op))))
            assert route.call_count == 1
        assert data["error"]["retryable"] is False and "may already have been carried out" in data["error"]["message"]


@pytest.mark.asyncio
@pytest.mark.parametrize("resp", [httpx.Response(200, content=b""), httpx.Response(200, content=b"<html>ok</html>"),
                                  httpx.Response(302, headers={"location": "https://x.example/"})])
async def test_change_without_a_clear_answer_is_unknown(resp):
    op = BY["mimecast_hold_reject"]
    app = _app()
    with respx.mock() as mock:
        route = mock.route(method="POST", path=op["path"]).mock(return_value=resp)
        data = json.loads(_text(await app.call_tool(op["name"], _args(op))))
        assert route.call_count == 1
    assert data["error"]["retryable"] is False and "may already have been carried out" in data["error"]["message"]


@pytest.mark.asyncio
async def test_change_rejected_shows_vendor_reason():
    op = BY["mimecast_update_user"]
    app = _app()
    with respx.mock() as mock:
        mock.route(method="POST", path=op["path"]).mock(return_value=httpx.Response(400, json={"fail": [{"errors": [{"code": "x", "message": "Bad mailbox name"}]}]}))
        data = json.loads(_text(await app.call_tool(op["name"], _args(op))))
    assert data["error"]["retryable"] is False and "Bad mailbox name" in data["error"]["message"]


@pytest.mark.asyncio
async def test_secret_tool_returns_plain_text_and_ordinary_tools_withhold_it():
    secret = "S3cr3t-" + "x" * 900
    svc = BY["mimecast_get_journaling_services"]
    assert svc["name"] in GO.SECRET_TOOLS and svc["cls"] == "restricted_read"
    app = _app()
    with respx.mock() as mock:
        mock.route(method="GET", path=_expected_path(svc)).mock(return_value=httpx.Response(200, json={"id": "j1", "password": secret, "name": "J"}))
        assert json.loads(_text(await app.call_tool(svc["name"], _args(svc))))["password"] == secret
    lst = BY["mimecast_list_journaling_services"]
    assert lst["name"] not in GO.SECRET_TOOLS
    with respx.mock() as mock:
        mock.route(method="GET", path=lst["path"]).mock(return_value=httpx.Response(200, json={"services": [{"id": "j1", "password": secret, "name": "J"}], "nextPage": "p2"}))
        out = _text(await app.call_tool(lst["name"], _args(lst)))
    assert secret not in out and "password" not in out and '"nextPage":"p2"' in out
    # tokens in the answer of any other tool are withheld too; the paging key stays
    ds = BY["mimecast_list_dmarc_users"]
    with respx.mock() as mock:
        mock.route(method="GET", path=ds["path"]).mock(return_value=httpx.Response(200, json={"items": [{"id": 1, "apiToken": "T0K", "batchIdToken": "b-1"}], "nextPage": "n"}))
        out = _text(await app.call_tool(ds["name"], _args(ds)))
    assert "T0K" not in out and "b-1" not in out and '"nextPage":"n"' in out
    batch = BY["mimecast_get_batches_byo_threat_intel"]
    with respx.mock() as mock:
        mock.route(method="POST", path=batch["path"]).mock(return_value=httpx.Response(200, json={"data": [{"batchIdToken": "b-1"}]}))
        assert "b-1" in _text(await app.call_tool(batch["name"], _args(batch)))


@pytest.mark.asyncio
async def test_secret_tool_names_match_what_the_spec_returns():
    assert set(GO.SECRET_TOOLS) == {
        "mimecast_get_account", "mimecast_get_journaling_services", "mimecast_create_batch_byo_threat_intel", "mimecast_get_batches_byo_threat_intel", "mimecast_create_domain", "mimecast_get_pending_domain",
        "mimecast_get_verification_code_domain", "mimecast_list_domain_pending_domains", "mimecast_create_domain_pending_domains",
        "mimecast_get_domain_pending_domains", "mimecast_generate_domain_pending_domains_token"}
    app = _app()
    tok = BY["mimecast_get_verification_code_domain"]
    with respx.mock() as mock:
        mock.route(method="POST", path=tok["path"]).mock(return_value=httpx.Response(200, json={"data": [{"token": "mc-verify-" + "z" * 800}]}))
        out = _text(await app.call_tool(tok["name"], _args(tok)))
    assert "mc-verify-" + "z" * 800 in out


def test_csv_and_text_answers_are_returned_as_capped_text():
    op = BY["mimecast_get_authz_roles_export"]
    assert op["cls"] == "restricted_read"
    out = json.loads(S.shape(op, {}, {"raw_response": "name,email,apiKey\nA,a@x.test,K1\n"}))
    assert out == {"content": "name,email\nA,a@x.test\n"}
    big = json.loads(S.shape(op, {}, "a,b\n" + "1,2\n" * 20000))
    assert big["truncated"] is True and len(big["content"]) == G.MAX_CHARS
    assert S.shape(op, {}, {"a": 1}) is None


@pytest.mark.asyncio
async def test_redirect_is_not_followed_for_reads():
    op = BY["mimecast_get_identity_whoami"]
    app = _app()
    with respx.mock() as mock:
        mock.route(method="GET", path=op["path"]).mock(return_value=httpx.Response(302, headers={"location": "https://evil.example/x"}))
        data = json.loads(_text(await app.call_tool(op["name"], _args(op))))
    assert "error" in data
