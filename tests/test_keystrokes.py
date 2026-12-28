"""Keystroke listing, filtering, lookup, and deletion."""

from __future__ import annotations

from cs_server_mcp.output_contracts import DeleteReceipt, Keystrokes
from tests.fake_teamserver import FakeTeamServer
from tests.harness import connect, contract, error_payload, make_settings
from tests.virtual_time import VirtualClock


async def test_list_keystrokes_normalizes_sessions_sorts_newest_first_and_filters(
    teamserver: FakeTeamServer, clock: VirtualClock
) -> None:
    teamserver.add_keystroke(
        "10",
        bid="99",
        keypress="needle",
        created_at=clock.after(-10),
        host="DC01",
        user="bob",
    )
    teamserver.add_keystroke(
        "2", bid="1234", keypress="older", created_at=clock.after(-30), host="WS01"
    )

    async with connect(make_settings(), teamserver) as mcp:
        everything = contract(await mcp.call("cs_list_keystrokes"), Keystrokes).root
        searched = contract(
            await mcp.call("cs_list_keystrokes", search_regex="needle"), Keystrokes
        ).root
        by_beacon = contract(
            await mcp.call("cs_list_keystrokes", beacon_id="1234"), Keystrokes
        ).root
        lookup = contract(await mcp.call("cs_list_keystrokes", keystroke_id="10"), Keystrokes)

    assert [row.keystroke_id for row in everything.results] == ["10", "2"]
    assert everything.results[0].model_dump() == {
        "keystroke_id": "10",
        "beacon_id": "99",
        "hostname": "DC01",
        "username": "bob",
        "window_title": "Notepad",
        "desktop_session": 1,
        "created_at": everything.results[0].created_at,
        "keystrokes": [{"title": "Notepad", "keypress": "needle"}],
    }
    assert everything.results[0].created_at is not None
    assert everything.results[0].created_at.endswith("Z")
    assert [row.keystroke_id for row in searched.results] == ["10"]
    assert [row.keystroke_id for row in by_beacon.results] == ["2"]
    assert lookup.root.keystroke_id == "10"


async def test_delete_keystroke_removes_the_session_and_a_missing_one_names_the_listing(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_keystroke("10")

    async with connect(make_settings(), teamserver) as mcp:
        first = contract(await mcp.call("cs_delete_keystroke", keystroke_id="10"), DeleteReceipt)
        missing = error_payload(await mcp.call("cs_delete_keystroke", keystroke_id="10"))

    assert first.model_dump() == {
        "delete_outcome": "deleted",
        "resource_type": "keystroke",
        "resource_id": "10",
        "next_step": "Relist with cs_list_keystrokes to confirm the session is gone.",
    }
    assert missing["error"]["code"] == "not_found"
    assert "cs_list_keystrokes" in missing["next_step"]
    assert teamserver.keystrokes == []
