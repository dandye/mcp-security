# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""HTTP errors and transport failures from SOAR must reach the caller as
errors, never as a plain None that reads as an empty successful result."""

import asyncio
import json
import socket
import threading
import urllib.parse
from collections.abc import AsyncIterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
import pytest_asyncio
from mcp.server.fastmcp import FastMCP
from mcp.shared.memory import create_connected_server_and_client_session

from secops_soar_mcp import bindings, case_management
from secops_soar_mcp.http_client import HttpClient, SoarApiError
from secops_soar_mcp.marketplace import carbonblackdefense

CASES = "/api/1p/external/v1/cases"
INSTANCES = "/api/1p/external/v1/integrations/CBDefense/integrationInstances"
EXECUTE = "/api/external/v1/cases/ExecuteManualAction"


@dataclass(frozen=True)
class _Request:
    method: str
    path: str
    query_string: str
    headers: httpx.Headers
    body: bytes


def _make_handler(routes: dict) -> type[BaseHTTPRequestHandler]:
    """Each route maps (METHOD, path) to an httpx.Response or a handler callable."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _dispatch(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            target = routes.get((self.command, parsed.path)) or routes.get(
                ("*", parsed.path)
            )
            if target is None:
                response = httpx.Response(404)
            elif callable(target):
                response = target(
                    _Request(
                        method=self.command,
                        path=parsed.path,
                        query_string=parsed.query,
                        headers=httpx.Headers(self.headers.items()),
                        body=body,
                    )
                )
            else:
                response = target
            self.send_response(response.status_code, response.reason_phrase)
            raw_headers = [
                (k.decode("latin-1"), v.decode("latin-1"))
                for k, v in response.headers.raw
                if k.lower() not in (b"content-length", b"connection")
            ]
            for key, value in raw_headers:
                self.send_header(key, value)
            if response.status_code not in (204, 304):
                self.send_header("Content-Length", str(len(response.content)))
            self.send_header("Connection", "close")
            self.end_headers()
            if response.content and response.status_code not in (204, 304):
                self.wfile.write(response.content)

        do_GET = _dispatch
        do_POST = _dispatch
        do_PATCH = _dispatch

        def log_message(self, _format: str, *_args: object) -> None:
            return None

    return Handler


@pytest_asyncio.fixture
async def serve() -> AsyncIterator:
    """Starts a local SOAR stand-in and returns an HttpClient pointed at it."""
    servers: list[tuple[ThreadingHTTPServer, threading.Thread]] = []
    clients: list[HttpClient] = []

    async def start(routes, app_key: str | None = "test-app-key") -> HttpClient:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(routes))
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()
        servers.append((server, thread))
        port = server.server_address[1]
        client = HttpClient(f"http://127.0.0.1:{port}", app_key)
        clients.append(client)
        return client

    yield start
    for client in clients:
        await client.close()
    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _json(status: int, body: dict) -> httpx.Response:
    return httpx.Response(status, json=body)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["get", "post", "patch"])
@pytest.mark.parametrize("status", [400, 401, 403, 404, 500, 503])
async def test_error_status_raises_with_status_and_detail(serve, method, status):
    client = await serve(
        {(method.upper(), CASES): _json(status, {"message": "AppKey not authorized"})}
    )

    with pytest.raises(SoarApiError) as exc_info:
        await getattr(client, method)(CASES)

    message = str(exc_info.value)
    assert f"HTTP {status}" in message
    assert method.upper() in message
    assert CASES in message
    assert "AppKey not authorized" in message
    assert "test-app-key" not in message


@pytest.mark.asyncio
async def test_long_error_body_is_truncated(serve):
    client = await serve({("GET", CASES): httpx.Response(500, text="x" * 10_000)})

    with pytest.raises(SoarApiError) as exc_info:
        await client.get(CASES)

    assert len(str(exc_info.value)) < 1_000


@pytest.mark.asyncio
async def test_query_string_is_not_echoed_in_error(serve):
    client = await serve({("GET", INSTANCES): _json(403, {})})

    with pytest.raises(SoarApiError) as exc_info:
        await client.get(
            INSTANCES + "?$select=identifier", params={"pageToken": "secret-token"}
        )

    message = str(exc_info.value)
    assert INSTANCES in message
    assert "secret-token" not in message
    assert "$select" not in message


@pytest.mark.asyncio
async def test_connection_refused_raises():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    client = HttpClient(f"http://127.0.0.1:{port}", "test-app-key")
    try:
        with pytest.raises(SoarApiError) as exc_info:
            await client.get(CASES)
    finally:
        await client.close()

    assert "GET" in str(exc_info.value) and CASES in str(exc_info.value)


@pytest.mark.asyncio
async def test_timeout_raises(serve, monkeypatch):
    client = await serve({("GET", CASES): _json(200, {})})

    async def timing_out_get(*_args, **_kwargs):
        raise TimeoutError()

    monkeypatch.setattr(client._get_session(), "get", timing_out_get)
    with pytest.raises(SoarApiError) as exc_info:
        await client.get(CASES)

    assert "TimeoutError" in str(exc_info.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["get", "post", "patch"])
async def test_success_still_returns_json(serve, method):
    client = await serve({(method.upper(), CASES): _json(200, {"cases": [{"id": 1}]})})

    assert await getattr(client, method)(CASES) == {"cases": [{"id": 1}]}


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["get", "post", "patch"])
@pytest.mark.parametrize("status", [200, 204])
async def test_empty_success_body_returns_none(serve, method, status):
    client = await serve({(method.upper(), CASES): httpx.Response(status)})

    assert await getattr(client, method)(CASES) is None


@pytest.mark.asyncio
async def test_non_json_success_body_is_not_an_error(serve):
    client = await serve(
        {
            ("GET", CASES): httpx.Response(
                200, text="ok", headers={"Content-Type": "text/plain"}
            )
        }
    )

    assert await client.get(CASES) is None


@pytest.mark.asyncio
async def test_get_valid_scopes_reports_http_error(serve, monkeypatch):
    client = await serve(
        {
            ("GET", "/api/external/v1/settings/GetScopes"): _json(
                401, {"message": "bad key"}
            )
        }
    )
    monkeypatch.setattr(bindings, "http_client", client)

    with pytest.raises(RuntimeError) as exc_info:
        await bindings._get_valid_scopes()

    message = str(exc_info.value)
    assert "credentials" in message.lower()
    assert "HTTP 401" in message


async def _call(client: HttpClient, monkeypatch, tool: str, args: dict):
    monkeypatch.setattr(bindings, "http_client", client)
    monkeypatch.setattr(bindings, "valid_scopes", {"All entities"})
    mcp = FastMCP("test")
    case_management.register_tools(mcp)
    carbonblackdefense.register_tools(mcp)
    async with create_connected_server_and_client_session(mcp._mcp_server) as session:
        return await session.call_tool(tool, args)


CB_ARGS = {
    "case_id": "1",
    "alert_group_identifiers": ["a"],
    "policy_name": "p",
    "target_entities": [],
}


@pytest.mark.asyncio
async def test_case_tool_reports_http_error_to_mcp_client(serve, monkeypatch):
    client = await serve(
        {("GET", CASES): _json(403, {"message": "AppKey not authorized"})}
    )

    result = await _call(client, monkeypatch, "list_cases", {})

    assert result.isError is True
    text = " ".join(c.text for c in result.content)
    assert "HTTP 403" in text and "AppKey not authorized" in text


@pytest.mark.asyncio
async def test_case_tool_success_unchanged(serve, monkeypatch):
    client = await serve({("GET", CASES): _json(200, {"cases": []})})

    result = await _call(client, monkeypatch, "list_cases", {})

    assert result.isError is False
    assert '"cases"' in result.content[0].text


@pytest.mark.asyncio
async def test_marketplace_action_reports_failed_execution(serve, monkeypatch):
    client = await serve(
        {
            ("GET", INSTANCES): _json(
                200, {"integration_instances": [{"identifier": "inst-1"}]}
            ),
            ("POST", EXECUTE): _json(500, {"message": "internal error"}),
        }
    )

    result = await _call(client, monkeypatch, "cb_defense_delete_policy", CB_ARGS)

    text = " ".join(c.text for c in result.content)
    assert '"Failed"' in text
    assert "HTTP 500" in text and "internal error" in text


@pytest.mark.asyncio
async def test_marketplace_action_reports_failed_instance_lookup(serve, monkeypatch):
    client = await serve({("GET", INSTANCES): _json(403, {"message": "forbidden"})})

    result = await _call(client, monkeypatch, "cb_defense_delete_policy", CB_ARGS)

    text = " ".join(c.text for c in result.content)
    assert '"Failed"' in text
    assert "HTTP 403" in text
    assert "NoneType" not in text


CASE_DETAILS = "/api/1p/external/v1/cases/7"
CASE_ALERTS = "/api/1p/external/v1.0/cases/7/caseAlerts"
CASE_COMMENTS = "/api/1p/external/v1/cases/7/comments"


@pytest.mark.asyncio
async def test_full_details_keeps_parts_that_loaded(serve, monkeypatch):
    client = await serve(
        {
            ("GET", CASE_DETAILS): _json(200, {"id": 7, "name": "phish"}),
            ("GET", CASE_ALERTS): _json(200, {"alerts": [{"id": 1}]}),
            ("GET", CASE_COMMENTS): _json(403, {"message": "no comment access"}),
        }
    )

    result = await _call(client, monkeypatch, "get_case_full_details", {"case_id": "7"})

    assert result.isError is False
    data = json.loads(result.content[0].text)
    assert data["case_details"] == {"id": 7, "name": "phish"}
    assert data["case_alerts"] == {"alerts": [{"id": 1}]}
    assert "HTTP 403" in data["case_comments"]["error"]
    assert "no comment access" in data["case_comments"]["error"]


@pytest.mark.asyncio
async def test_full_details_errors_when_every_part_fails(serve, monkeypatch):
    client = await serve(
        {
            ("GET", CASE_DETAILS): _json(404, {}),
            ("GET", CASE_ALERTS): _json(404, {}),
            ("GET", CASE_COMMENTS): _json(404, {}),
        }
    )

    result = await _call(client, monkeypatch, "get_case_full_details", {"case_id": "7"})

    assert result.isError is True
    assert "HTTP 404" in result.content[0].text


@pytest.mark.asyncio
async def test_success_body_uses_declared_charset(serve):
    body = '{"name": "café"}'.encode("latin-1")
    client = await serve(
        {
            ("GET", CASES): httpx.Response(
                200,
                content=body,
                headers={"Content-Type": "application/json; charset=latin-1"},
            )
        }
    )

    assert await client.get(CASES) == {"name": "café"}


@pytest.mark.asyncio
async def test_unknown_charset_is_not_an_error(serve):
    client = await serve(
        {
            ("GET", CASES): httpx.Response(
                200,
                content=b"{}",
                headers={"Content-Type": "application/json; charset=no-such-charset"},
            )
        }
    )

    assert await client.get(CASES) is None


@pytest.mark.asyncio
async def test_redirect_is_not_followed_and_does_not_echo_query_string(serve):
    hits = 0

    def redirect(request: _Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        location = f"http://127.0.0.1:1{INSTANCES}?{request.query_string}"
        return httpx.Response(
            302,
            headers={"Location": location},
            text=f"Redirecting to {location}",
        )

    client = await serve({("GET", INSTANCES): redirect})

    with pytest.raises(SoarApiError) as exc_info:
        await client.get(INSTANCES, params={"pageToken": "secret-token"})

    message = str(exc_info.value)
    assert hits == 1
    assert "HTTP 302" in message
    assert "secret-token" not in message
    assert "127.0.0.1:1" not in message
    assert client.base_url not in message


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["get", "post", "patch"])
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("app_key", ["test-app-key", "", None])
async def test_cross_origin_redirect_never_sends_app_key(
    serve, method, status, app_key
):
    received = []

    def destination(request: _Request) -> httpx.Response:
        received.append(request.headers.get("AppKey"))
        return _json(200, {"ok": True})

    other = await serve({("*", "/destination"): destination})
    client = await serve(
        {
            (method.upper(), CASES): httpx.Response(
                status, headers={"Location": f"{other.base_url}/destination"}
            )
        },
        app_key=app_key,
    )

    with pytest.raises(SoarApiError, match=f"HTTP {status}"):
        if method == "get":
            await client.get(CASES)
        else:
            await getattr(client, method)(CASES, req={"comment": "ok"})

    assert received == []


@pytest.mark.asyncio
async def test_inline_query_and_params_are_merged(serve):
    seen_queries = []

    def handler(request: _Request) -> httpx.Response:
        seen_queries.append(urllib.parse.parse_qs(request.query_string))
        return _json(200, {"ok": True})

    client = await serve({("GET", INSTANCES): handler})

    assert await client.get(
        INSTANCES + "?$select=identifier", params={"pageToken": "tok"}
    ) == {"ok": True}
    assert seen_queries == [{"$select": ["identifier"], "pageToken": ["tok"]}]


@pytest.mark.asyncio
async def test_same_origin_redirect_is_not_followed(serve):
    received = []

    def destination(request: _Request) -> httpx.Response:
        received.append(request.path)
        return _json(200, {"ok": True})

    client = await serve(
        {
            ("GET", CASES): httpx.Response(302, headers={"Location": "/destination"}),
            ("GET", "/destination"): destination,
        }
    )

    with pytest.raises(SoarApiError, match="HTTP 302"):
        await client.get(CASES)

    assert received == []


@pytest.mark.asyncio
async def test_app_key_header_is_sent_on_requests(serve):
    seen_headers = []

    def handler(request: _Request) -> httpx.Response:
        seen_headers.append(request.headers.get("AppKey"))
        return _json(200, {"ok": True})

    client = await serve({("GET", CASES): handler})

    assert await client.get(CASES) == {"ok": True}
    assert seen_headers == ["test-app-key"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_url", ["not-a-url", "ftp://soar.example.com", "http://[::1"]
)
async def test_invalid_or_unsupported_base_url_has_no_unknown_outcome(bad_url):
    client = HttpClient(bad_url, "test-app-key")
    try:
        with pytest.raises(SoarApiError) as exc_info:
            await client.post(EXECUTE, req={})
    finally:
        await client.close()

    assert "outcome is unknown" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_connection_timeout_does_not_echo_url(serve, monkeypatch):
    client = await serve({})
    url = f"{client.base_url}{CASES}?pageToken=secret-token"

    async def timing_out(*_args, **_kwargs):
        raise httpx.ConnectTimeout(f"Connection timeout to host {url}")

    monkeypatch.setattr(client._get_session(), "post", timing_out)
    with pytest.raises(SoarApiError) as exc_info:
        await client.post(CASES, req={})

    message = str(exc_info.value)
    assert "ConnectTimeout" in message
    assert "secret-token" not in message
    # The request never left, so nothing can have run on SOAR.
    assert "outcome is unknown" not in message


@pytest.mark.asyncio
async def test_missing_soar_url_is_named(monkeypatch):
    client = HttpClient(None, "test-app-key")
    monkeypatch.setattr(bindings, "http_client", client)
    try:
        with pytest.raises(SoarApiError, match="SOAR_URL"):
            await client.get(CASES)
        with pytest.raises(RuntimeError, match="SOAR_URL"):
            await bindings._get_valid_scopes()
    finally:
        await client.close()


@pytest_asyncio.fixture
async def dropping_server() -> AsyncIterator[str]:
    """A server that reads the request and closes the connection unanswered."""

    async def handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}"
    server.close()
    await server.wait_closed()


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["post", "patch"])
async def test_write_dropped_after_sending_has_unknown_outcome(dropping_server, method):
    client = HttpClient(dropping_server, "test-app-key")
    try:
        with pytest.raises(SoarApiError) as exc_info:
            await getattr(client, method)(EXECUTE, req={"x": 1})
    finally:
        await client.close()

    message = str(exc_info.value)
    assert "RemoteProtocolError" in message
    assert "outcome is unknown" in message
    assert "check SOAR before retrying" in message


@pytest.mark.asyncio
async def test_read_dropped_is_plain_failure(dropping_server):
    client = HttpClient(dropping_server, "test-app-key")
    try:
        with pytest.raises(SoarApiError) as exc_info:
            await client.get(CASES)
    finally:
        await client.close()

    assert "outcome is unknown" not in str(exc_info.value)


@pytest.mark.asyncio
async def test_refused_write_has_no_unknown_outcome():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    client = HttpClient(f"http://127.0.0.1:{port}", "test-app-key")
    try:
        with pytest.raises(SoarApiError) as exc_info:
            await client.post(EXECUTE, req={})
    finally:
        await client.close()

    message = str(exc_info.value)
    assert "ConnectError" in message
    assert "outcome is unknown" not in message


@pytest.mark.asyncio
async def test_marketplace_action_reports_unknown_outcome(
    serve, dropping_server, monkeypatch
):
    instances = await serve(
        {
            ("GET", INSTANCES): _json(
                200, {"integration_instances": [{"identifier": "inst-1"}]}
            )
        }
    )
    client = HttpClient(dropping_server, "test-app-key")
    real_get = client.get

    async def get(endpoint, params=None):
        if endpoint.startswith(INSTANCES):
            return await instances.get(endpoint, params=params)
        return await real_get(endpoint, params=params)

    monkeypatch.setattr(client, "get", get)
    try:
        result = await _call(client, monkeypatch, "cb_defense_delete_policy", CB_ARGS)
    finally:
        await client.close()

    text = " ".join(c.text for c in result.content)
    assert '"Failed"' in text
    assert "outcome is unknown" in text
