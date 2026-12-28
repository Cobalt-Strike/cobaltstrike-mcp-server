"""The HTTP client against a local aiohttp server over real sockets, which is why these run
on the wall clock. What ``FakeTeamServer`` assumes about the client is pinned here."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from cs_sdk_python.api_client.exceptions import ApiException

from cs_server_mcp import client as client_module
from cs_server_mcp.client import CobaltStrikeClient
from cs_server_mcp.config import Settings

pytestmark = pytest.mark.wall_clock

LOGIN = ("POST", "/api/auth/login")
BEACONS = ("GET", "/api/v1/beacons")
CREDENTIALS = ("GET", "/api/v1/data/credentials")
ADD_CREDENTIAL = ("POST", "/api/v1/data/credentials")
PASSWORD = "hunter2"


@dataclass
class Reply:
    status: int = 200
    body: bytes = b""


@dataclass
class Received:
    method: str
    path: str
    authorization: str | None
    body: Any


@dataclass
class HttpTeamServer:
    """Replies for a route are served in order; the last one repeats."""

    url: str = ""
    received: list[Received] = field(default_factory=list)
    _replies: dict[tuple[str, str], list[Reply]] = field(default_factory=dict)

    def reply(self, route: tuple[str, str], *, status: int = 200, json_body: Any = None) -> None:
        body = b"" if json_body is None else json.dumps(json_body).encode()
        self._replies.setdefault(route, []).append(Reply(status=status, body=body))

    def logs_in_with(self, token: str, *, expires_in: int | None = None) -> None:
        payload: dict[str, Any] = {"access_token": token}
        if expires_in is not None:
            payload["expires_in"] = expires_in
        self.reply(LOGIN, json_body=payload)

    def received_for(self, route: tuple[str, str]) -> list[Received]:
        return [r for r in self.received if (r.method, r.path) == route]

    async def handle(self, request: web.Request) -> web.Response:
        raw = await request.read()
        self.received.append(
            Received(
                request.method,
                request.path,
                request.headers.get("Authorization"),
                json.loads(raw) if raw else None,
            )
        )
        queue = self._replies.get((request.method, request.path), [Reply(status=404)])
        reply = queue.pop(0) if len(queue) > 1 else queue[0]
        return web.Response(status=reply.status, body=reply.body, content_type="application/json")


@pytest.fixture
async def http_teamserver() -> AsyncIterator[HttpTeamServer]:
    teamserver = HttpTeamServer()
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", teamserver.handle)
    async with TestServer(app) as server:
        teamserver.url = f"http://127.0.0.1:{server.port}"
        yield teamserver


def settings_for(teamserver: HttpTeamServer) -> Settings:
    return Settings(url=teamserver.url, username="mcp-service", password=PASSWORD)


class Ticking:
    def __init__(self) -> None:
        self.seconds = 0.0

    def __call__(self) -> float:
        return self.seconds


async def test_list_beacons_logs_in_first_and_sends_the_token_as_a_bearer(
    http_teamserver: HttpTeamServer,
) -> None:
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(BEACONS, json_body=[{"bid": "1234", "computer": "WS01"}])

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        rows = await client.list_beacons()

    assert rows == [{"bid": "1234", "computer": "WS01"}]
    login, beacons = http_teamserver.received
    assert (login.method, login.path) == LOGIN
    assert login.authorization is None
    assert login.body == {
        "username": "mcp-service",
        "password": "hunter2",
        "duration_ms": 86_400_000,
    }
    assert (beacons.method, beacons.path, beacons.authorization) == (*BEACONS, "Bearer tok-1")


@pytest.mark.parametrize("credential_id", [None, "credential-1"])
async def test_credential_reads_keep_read_only_fields_and_exact_values(
    http_teamserver: HttpTeamServer, credential_id: str | None
) -> None:
    record = {
        "id": "credential-1",
        "user": "alice",
        "secret": "  test secret\n",
        "created": "2026-11-16T12:00:00Z",
        "realm": "EXAMPLE",
        "secret_type": "plaintext",
        "host": "WS01",
        "source": "operator",
        "note": "test account",
    }
    route = CREDENTIALS if credential_id is None else ("GET", f"{CREDENTIALS[1]}/{credential_id}")
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(route, json_body=[record] if credential_id is None else record)

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        result = (
            await client.list_credentials()
            if credential_id is None
            else await client.get_credential(credential_id)
        )

    assert result == ([record] if credential_id is None else record)
    assert http_teamserver.received_for(route)[0].authorization == "Bearer tok-1"


@pytest.mark.parametrize(
    "metadata",
    [
        {},
        {
            "realm": "EXAMPLE",
            "secret_type": "plaintext",
            "host": "WS01",
            "source": "operator",
            "note": "test",
        },
    ],
)
async def test_add_credential_sends_the_sdk_wire_fields_and_accepts_an_empty_response(
    http_teamserver: HttpTeamServer, metadata: dict[str, str]
) -> None:
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(ADD_CREDENTIAL)

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        result = await client.add_credential(username="alice", secret="  test secret\n", **metadata)

    assert result is None
    [request] = http_teamserver.received_for(ADD_CREDENTIAL)
    assert request.authorization == "Bearer tok-1"
    assert request.body == {"user": "alice", "secret": "  test secret\n", **metadata}


async def test_failed_credential_post_is_not_retried(http_teamserver: HttpTeamServer) -> None:
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(ADD_CREDENTIAL, status=500)

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        with pytest.raises(ApiException) as raised:
            await client.add_credential(username="alice", secret="test")

    assert raised.value.status == 500
    assert len(http_teamserver.received_for(ADD_CREDENTIAL)) == 1


async def test_request_rejected_with_401_logs_in_again_and_retries_once(
    http_teamserver: HttpTeamServer,
) -> None:
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.logs_in_with("tok-2")
    http_teamserver.reply(BEACONS, status=401)
    http_teamserver.reply(BEACONS, json_body=[])

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        rows = await client.list_beacons()

    assert rows == []
    assert [r.authorization for r in http_teamserver.received_for(BEACONS)] == [
        "Bearer tok-1",
        "Bearer tok-2",
    ]


async def test_token_is_refreshed_before_the_server_would_expire_it(
    http_teamserver: HttpTeamServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A 100 s token refreshes halfway, since half its lifetime is under the minute margin.
    http_teamserver.logs_in_with("tok-1", expires_in=100)
    http_teamserver.logs_in_with("tok-2", expires_in=100)
    http_teamserver.reply(BEACONS, json_body=[])
    clock = Ticking()
    monkeypatch.setattr(client_module, "monotonic", clock)

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        await client.list_beacons()
        clock.seconds = 49.0
        await client.list_beacons()
        clock.seconds = 50.0
        await client.list_beacons()

    assert [r.authorization for r in http_teamserver.received_for(BEACONS)] == [
        "Bearer tok-1",
        "Bearer tok-1",
        "Bearer tok-2",
    ]


async def test_http_failure_with_an_empty_body_carries_an_empty_body(
    http_teamserver: HttpTeamServer,
) -> None:
    # What FakeTeamServer's api_error(404) assumes.
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(BEACONS, status=404)

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        with pytest.raises(ApiException) as raised:
            await client.list_beacons()

    assert raised.value.status == 404
    assert raised.value.body == ""


LISTENER_CASES = [
    (
        "http",
        "http",
        {
            "name": "l-http",
            "color": "DEFAULT",
            "hosts": ["cs.example.test"],
            "host": "cs.example.test",
            "ignoreProxySettings": True,
        },
    ),
    (
        "https",
        "https",
        {
            "name": "l-https",
            "color": "GREEN",
            "hosts": ["cs.example.test"],
            "host": "cs.example.test",
            "ignoreProxySettings": False,
        },
    ),
    (
        "dns",
        "dns",
        {
            "name": "l-dns",
            "color": "PINK",
            "hosts": ["dns.example.test"],
            "host": "dns.example.test",
        },
    ),
    ("smb", "smb", {"name": "l-smb", "color": "YELLOW", "pipename": "cs-pipe"}),
    (
        "tcp",
        "tcp",
        {"name": "l-tcp", "color": "GRAY", "port": 4444, "localHostOnly": True},
    ),
    (
        "externalC2",
        "externalC2",
        {
            "name": "l-extc2",
            "color": "BLUE",
            "port": 2222,
            "localHostOnly": False,
        },
    ),
    (
        "foreignHttp",
        "foreignHttp",
        {"name": "l-fhttp", "color": "DEFAULT", "host": "cs.example.test", "port": 80},
    ),
    (
        "foreignHttps",
        "foreignHttps",
        {"name": "l-fhttps", "color": "DEFAULT", "host": "cs.example.test", "port": 443},
    ),
    (
        "userDefinedC2",
        "userDefinedC2",
        {
            "name": "l-udc2",
            "color": "DEFAULT",
            "port": 3333,
            "localHostOnly": True,
            "debugOnly": False,
            "udc2Bof": "@artifacts/udc2.o",
        },
    ),
]


async def test_every_listener_type_posts_to_its_rest_endpoint(
    http_teamserver: HttpTeamServer,
) -> None:
    http_teamserver.logs_in_with("tok-1")
    for _type, path, config in LISTENER_CASES:
        http_teamserver.reply(
            ("POST", f"/api/v1/listeners/{path}"), json_body={**config, "payload": "test"}
        )

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        for listener_type, path, config in LISTENER_CASES:
            result = await client.create_listener(listener_type, config)
            assert result["name"] == config["name"]
            [request] = http_teamserver.received_for(("POST", f"/api/v1/listeners/{path}"))
            assert request.authorization == "Bearer tok-1"
            assert request.body.items() >= config.items()


async def test_listener_get_update_and_delete_use_the_named_rest_routes(
    http_teamserver: HttpTeamServer,
) -> None:
    config = LISTENER_CASES[0][2]
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(("GET", "/api/v1/listeners/l-http"), json_body=config)
    http_teamserver.reply(
        ("PUT", "/api/v1/listeners/http/l-http"), json_body={**config, "httpPort": 8080}
    )
    http_teamserver.reply(("DELETE", "/api/v1/listeners/l-http"))

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        assert (await client.get_listener("l-http"))["name"] == "l-http"
        await client.update_listener("l-http", "http", config)
        assert await client.delete_listener("l-http") is None

    update_body = http_teamserver.received_for(("PUT", "/api/v1/listeners/http/l-http"))[0].body
    assert update_body.items() >= {**config, "name": "l-http"}.items()
    assert http_teamserver.received_for(("DELETE", "/api/v1/listeners/l-http"))


async def test_payload_generation_posts_the_rest_fields(http_teamserver: HttpTeamServer) -> None:
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(
        ("POST", "/api/v1/payloads/generate/stager"), json_body={"status": "SUCCESS"}
    )
    http_teamserver.reply(
        ("POST", "/api/v1/payloads/generate/stageless"), json_body={"status": "SUCCESS"}
    )

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        await client.generate_stager_payload(
            listener_name="https-main",
            architecture="x64",
            output="Raw",
            payload_file_name="payload.bin",
            hidden=True,
        )
        await client.generate_stageless_payload(
            listener_name="https-main",
            architecture="x86",
            output="C",
            exit_function="Thread",
            system_call_method="Direct",
            use_listener_guard_rails=False,
            guard_rails={"ipAddress": "10.0.0.*", "domain": "corp.test"},
            http_library="winhttp",
            dns_comm_mode="dns",
            payload_file_name="stage.c",
            hidden=True,
            sleep_mask_cna="@artifacts/sleep.cna",
            udrl_cna="@artifacts/udrl.cna",
            options={"key": "value"},
            malleable_override="@files/override.mpo",
            files={"override.mpo": "c2V0IHNsZWVwIDA7"},
        )

    stager = http_teamserver.received_for(("POST", "/api/v1/payloads/generate/stager"))[0].body
    assert stager == {
        "listenerName": "https-main",
        "architecture": "x64",
        "output": "Raw",
        "hidden": True,
        "payloadFileName": "payload.bin",
    }
    stageless = http_teamserver.received_for(("POST", "/api/v1/payloads/generate/stageless"))[
        0
    ].body
    assert stageless["listenerName"] == "https-main"
    assert stageless["architecture"] == "x86"
    assert stageless["output"] == "C"
    assert stageless["exitFunction"] == "Thread"
    assert stageless["systemCallMethod"] == "Direct"
    assert stageless["useListenerGuardRails"] is False
    assert stageless["guardRails"] == {"ipAddress": "10.0.0.*", "domain": "corp.test"}
    assert stageless["httpLibrary"] == "winhttp"
    assert stageless["dnsCommMode"] == "dns"
    assert stageless["hidden"] is True
    assert stageless["sleepMaskCNA"] == "@artifacts/sleep.cna"
    assert stageless["udrlCNA"] == "@artifacts/udrl.cna"
    assert stageless["options"] == {"key": "value"}
    assert stageless["malleableOverride"] == "@files/override.mpo"
    assert stageless["files"] == {"override.mpo": "c2V0IHNsZWVwIDA7"}


async def test_payload_store_upload_metadata_keystrokes_and_deletes_use_their_rest_routes(
    http_teamserver: HttpTeamServer,
) -> None:
    http_teamserver.logs_in_with("tok-1")
    http_teamserver.reply(
        ("POST", "/api/v1/artifacts/payload"),
        json_body={"entry": {"name": "manual.bin"}},
    )
    http_teamserver.reply(
        ("GET", "/api/v1/artifacts/payload/manual.bin/metadata"),
        json_body={"entry": {"name": "manual.bin"}, "metadata": {}},
    )
    http_teamserver.reply(("GET", "/api/v1/data/keystrokes"), json_body=[])
    http_teamserver.reply(("GET", "/api/v1/beacons/1234/keystrokes"), json_body=[])
    http_teamserver.reply(("DELETE", "/api/v1/data/keystrokes/10"))
    http_teamserver.reply(("DELETE", "/api/v1/beacons/1234"))
    http_teamserver.reply(("DELETE", "/api/v1/data/credentials/7"))
    http_teamserver.reply(("DELETE", "/api/v1/data/downloads/9"))
    http_teamserver.reply(("DELETE", "/api/v1/data/screenshots/5"))
    http_teamserver.reply(("DELETE", "/api/v1/config/resetData"))
    http_teamserver.reply(("GET", "/api/v1/payloads/manual.bin"), json_body={"ignored": True})

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        uploaded = await client.upload_payload_store_item(
            name="manual.bin",
            payload_type="Beacon (MSVC)",
            artifact_type="raw",
            architecture="x64",
            payload_base64="TVotZGF0YQ==",
            listener_name="https-main",
            shellcode_id=7,
            hidden=True,
        )
        assert uploaded["entry"]["name"] == "manual.bin"
        assert (await client.get_payload_store_metadata("manual.bin"))["entry"][
            "name"
        ] == "manual.bin"
        assert await client.list_keystrokes() == []
        assert await client.list_keystrokes("1234") == []
        await client.delete_keystroke("10")
        await client.delete_beacon("1234")
        await client.delete_credential("7")
        await client.delete_download("9")
        await client.delete_screenshot("5")
        await client.reset_data()
        stream = await client.open_payload_file("manual.bin")
        await stream.aclose()

    upload = http_teamserver.received_for(("POST", "/api/v1/artifacts/payload"))[0].body
    assert upload == {
        "name": "manual.bin",
        "payloadType": "Beacon (MSVC)",
        "artifactType": "raw",
        "architecture": "x64",
        "payload": "TVotZGF0YQ==",
        "listenerName": "https-main",
        "shellcodeId": 7,
        "hidden": True,
    }
    assert http_teamserver.received_for(("GET", "/api/v1/data/keystrokes"))
    assert http_teamserver.received_for(("GET", "/api/v1/beacons/1234/keystrokes"))
    for route in [
        ("DELETE", "/api/v1/data/keystrokes/10"),
        ("DELETE", "/api/v1/beacons/1234"),
        ("DELETE", "/api/v1/data/credentials/7"),
        ("DELETE", "/api/v1/data/downloads/9"),
        ("DELETE", "/api/v1/data/screenshots/5"),
        ("DELETE", "/api/v1/config/resetData"),
        ("GET", "/api/v1/payloads/manual.bin"),
    ]:
        assert http_teamserver.received_for(route), route


async def test_task_details_and_transcript_writes_use_their_rest_routes(
    http_teamserver: HttpTeamServer,
) -> None:
    http_teamserver.logs_in_with("tok-1")
    task = {
        "taskId": "1-1234",
        "bid": "1234",
        "taskStatus": "COMPLETED",
        "taskCommand": "shell whoami",
        "user": "operator",
        "created": "2026-10-22T12:00:00Z",
        "updated": "2026-10-22T12:00:01Z",
        "result": [{"type": "text", "output": "alice"}],
        "error": [],
    }
    http_teamserver.reply(("GET", "/api/v1/beacons/1234/tasks/detail"), json_body=[task])
    http_teamserver.reply(("POST", "/api/v1/tasks/1-1234/log"))
    http_teamserver.reply(("POST", "/api/v1/tasks/1-1234/error"))

    async with CobaltStrikeClient(settings_for(http_teamserver), password=PASSWORD) as client:
        details = await client.list_beacon_task_details("1234")
        await client.publish_task_log("1-1234", "operator note")
        await client.publish_task_error("1-1234", "beacon refused")

    assert details == [task]
    log = http_teamserver.received_for(("POST", "/api/v1/tasks/1-1234/log"))[0]
    error = http_teamserver.received_for(("POST", "/api/v1/tasks/1-1234/error"))[0]
    assert log.authorization == error.authorization == "Bearer tok-1"
    assert log.body == {"message": "operator note"}
    assert error.body == {"message": "beacon refused"}
    assert (
        http_teamserver.received_for(("GET", "/api/v1/beacons/1234/tasks/detail"))[0].authorization
        == "Bearer tok-1"
    )
