"""Listener tools through MCP validation, model mapping, and error handling."""

from __future__ import annotations

from typing import Any

import pytest

from cs_server_mcp.output_contracts import (
    DeleteReceipt,
    ListenerRecord,
    Listeners,
)
from tests.fake_teamserver import FakeTeamServer
from tests.harness import PROTOCOL_MODES, connect, contract, error_payload, make_settings

HTTP_CONFIG: dict[str, Any] = {
    "name": "http-primary",
    "color": "BLUE",
    "hosts": ["cs.example.test", "backup.example.test"],
    "host": "cs.example.test",
    "ignoreProxySettings": True,
    "httpPort": 80,
}


@pytest.mark.parametrize("mode", PROTOCOL_MODES)
async def test_create_listener_uses_the_typed_endpoint_and_returns_the_descriptor(
    teamserver: FakeTeamServer, mode
) -> None:
    async with connect(make_settings(), teamserver, mode=mode) as mcp:
        result = await mcp.call("cs_create_listener", listener_type="http", config=HTTP_CONFIG)

    record = contract(result, ListenerRecord)
    assert record.name == "http-primary"
    assert record.payload is None
    assert teamserver.listener_requests == [
        {"operation": "create", "type": "http", "config": HTTP_CONFIG}
    ]
    assert teamserver.listeners["http-primary"]["hosts"] == [
        "cs.example.test",
        "backup.example.test",
    ]


async def test_listeners_list_gets_one_and_pages_in_name_order(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_listener("zeta", payload="windows/beacon_http/reverse_http", port="8080")
    teamserver.add_listener("alpha", payload="windows/beacon_smb/bind_pipe", pipename="pipe")
    teamserver.add_listener("beta", payload="windows/beacon_https/reverse_https")

    async with connect(make_settings(), teamserver) as mcp:
        first = contract(await mcp.call("cs_list_listeners", limit=2), Listeners)
        second = contract(
            await mcp.call("cs_list_listeners", limit=2, offset=first.root.next_offset),
            Listeners,
        )
        one = contract(await mcp.call("cs_list_listeners", listener_name="alpha"), ListenerRecord)

    assert first.root.total_records == 3
    assert [row.name for row in first.root.results] == ["alpha", "beta"]
    assert first.root.has_more is True
    assert first.root.next_offset == 2
    assert [row.name for row in second.root.results] == ["zeta"]
    assert second.root.has_more is False
    assert one.name == "alpha"


async def test_update_listener_replaces_and_checks_the_embedded_name(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_listener(**HTTP_CONFIG)
    updated = {**HTTP_CONFIG, "httpPort": 8080, "color": "GREEN"}

    async with connect(make_settings(), teamserver) as mcp:
        record = contract(
            await mcp.call(
                "cs_update_listener",
                listener_name="http-primary",
                listener_type="http",
                config=updated,
            ),
            ListenerRecord,
        )
        mismatch = error_payload(
            await mcp.call(
                "cs_update_listener",
                listener_name="http-primary",
                listener_type="http",
                config={**HTTP_CONFIG, "name": "other"},
            )
        )

    assert record.port is None
    assert teamserver.listener_requests[-1] == {
        "operation": "update",
        "type": "http",
        "name": "http-primary",
        "config": updated,
    }
    assert mismatch["error"]["code"] == "invalid_argument"
    assert len(teamserver.listener_requests) == 1


async def test_invalid_listener_config_is_rejected_before_the_rest_call(
    teamserver: FakeTeamServer,
) -> None:
    invalid = {key: value for key, value in HTTP_CONFIG.items() if key != "hosts"}

    async with connect(make_settings(), teamserver) as mcp:
        result = await mcp.call("cs_create_listener", listener_type="http", config=invalid)

    error = error_payload(result)
    assert error["error"]["code"] == "invalid_argument"
    assert "hosts" in error["error"]["message"]
    assert teamserver.listener_requests == []


async def test_delete_listener_returns_a_receipt_and_a_missing_one_names_the_listing(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_listener(**HTTP_CONFIG)

    async with connect(make_settings(), teamserver) as mcp:
        receipt = contract(
            await mcp.call("cs_delete_listener", listener_name="http-primary"),
            DeleteReceipt,
        )
        missing = error_payload(await mcp.call("cs_delete_listener", listener_name="http-primary"))

    assert receipt.model_dump() == {
        "delete_outcome": "deleted",
        "resource_type": "listener",
        "resource_id": "http-primary",
        "next_step": "Relist with cs_list_listeners to confirm the listener is gone.",
    }
    assert missing["error"]["code"] == "not_found"
    assert "cs_list_listeners" in missing["next_step"]
    assert teamserver.listeners == {}
