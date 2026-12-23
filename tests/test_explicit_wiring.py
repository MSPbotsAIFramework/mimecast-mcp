"""The generated tools exist only behind the explicit-grant header."""

import json

from starlette.testclient import TestClient

from mimecast_mcp import explicit
from mimecast_mcp.__main__ import build_http_app
from mimecast_mcp.server import create_mcp_server

H = {"X-Mimecast-Client-ID": "id", "X-Mimecast-Client-Secret": "secret", "Accept": "application/json, text/event-stream"}


def _list(extra):
    with TestClient(build_http_app(create_mcp_server(check_grant=explicit.opened))) as c:
        r = c.post("/mcp", headers={**H, **extra}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        body = r.text
        data = json.loads(body.split("data: ", 1)[1]) if "data: " in body else r.json()
        return data["result"]["tools"]


def test_hidden_without_header():
    names = {t["name"] for t in _list({})}
    assert len(names) == 14


def test_listed_with_header_and_marked():
    tools = _list({explicit.HEADER: "1"})
    new = [t for t in tools if t.get("_meta", {}).get(explicit.MARK)]
    assert len(new) > 400
    assert len(tools) == len(new) + 14
