"""The hand-written change tools send once and report unclear outcomes as unknown (retryable false)."""

import httpx
import pytest

from test_api_client import Recorder, _call
from test_api_client import isolated  # noqa: F401

CASES = {
    "500": lambda r: httpx.Response(500, text="boom"),
    "timeout": lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("t")),
    "disconnect": lambda r: (_ for _ in ()).throw(httpx.RemoteProtocolError("d")),
    "302": lambda r: httpx.Response(302, headers={"Location": "https://x.example/"}),
    "empty200": lambda r: httpx.Response(200, content=b""),
    "null200": lambda r: httpx.Response(200, content=b"null"),
    "nonjson200": lambda r: httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"}),
}
TOOLS = {
    "mimecast_release_message": ("/api/gateway/hold-release", {"id": "m1", "confirm": True}),
    "mimecast_manage_sender": ("/api/managedsender/permit-or-block-sender", {"action": "block", "sender": "a@x.com", "to": "b@y.com", "confirm": True}),
}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("case", CASES)
async def test_unclear_outcome(monkeypatch, tool, case):
    path, args = TOOLS[tool]
    rec = Recorder(routes={path: CASES[case]})
    out = await _call(monkeypatch, rec, tool, args)
    assert len(rec.api()) == 1
    assert out["error"]["retryable"] is False
    assert "may already have been carried out" in out["error"]["message"]


@pytest.mark.parametrize("tool", TOOLS)
async def test_429_not_carried_out(monkeypatch, tool):
    path, args = TOOLS[tool]
    rec = Recorder(routes={path: lambda r: httpx.Response(429)})
    out = await _call(monkeypatch, rec, tool, args)
    assert out["error"]["retryable"] is True
    assert "Not carried out" in out["error"]["message"]
