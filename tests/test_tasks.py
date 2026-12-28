"""Detailed task listings and transcript publication tools."""

from __future__ import annotations

from cs_server_mcp.output_contracts import TaskDetailListPage, TaskOutputReceipt
from tests.fake_teamserver import FakeTeamServer
from tests.harness import connect, contract, error_payload, make_settings
from tests.virtual_time import VirtualClock


async def test_list_beacon_task_details_returns_complete_entries_and_pages(
    teamserver: FakeTeamServer, clock: VirtualClock
) -> None:
    teamserver.add_beacon("1234")
    newer = teamserver.add_task(
        "2-1234",
        bid="1234",
        command_line="shell whoami",
        status="COMPLETED",
        output="alice",
        errors=["access denied"],
        created=clock.after(-5),
    )
    newer["tactics"] = ["T1059"]
    newer["taskAcknowledgements"][0]["tactics"] = ["T1059"]
    teamserver.add_task(
        "1-1234",
        bid="1234",
        command_line="ls C:\\Users",
        status="FAILED",
        created=clock.after(-20),
    )

    async with connect(make_settings(), teamserver) as mcp:
        first = contract(
            await mcp.call("cs_list_beacon_task_details", beacon_id="1234", limit=1),
            TaskDetailListPage,
        )
        second = contract(
            await mcp.call(
                "cs_list_beacon_task_details",
                beacon_id="1234",
                limit=1,
                offset=first.next_offset,
            ),
            TaskDetailListPage,
        )
        failed = contract(
            await mcp.call("cs_list_beacon_task_details", beacon_id="1234", status="failed"),
            TaskDetailListPage,
        )

    assert first.total_records == 2
    assert first.has_more is True
    assert first.next_offset == 1
    assert first.results[0].command_execution_id == "2-1234"
    assert first.results[0].command_arguments == "whoami"
    assert first.results[0].result_count == 1
    assert first.results[0].error_count == 1
    assert first.results[0].tactics == ["T1059"]
    assert first.results[0].acknowledgements[0].text == ("Tasked beacon to run: shell whoami")
    assert first.results[0].results == [{"type": "text", "output": "alice"}]
    assert first.results[0].errors == [{"message": "access denied"}]
    assert second.has_more is False
    assert second.results[0].command_execution_id == "1-1234"
    assert [row.command_execution_id for row in failed.results] == ["1-1234"]


async def test_list_beacon_task_details_requires_a_listed_beacon(
    teamserver: FakeTeamServer,
) -> None:
    async with connect(make_settings(), teamserver) as mcp:
        result = await mcp.call("cs_list_beacon_task_details", beacon_id="1234")

    payload = error_payload(result)
    assert payload["tool"] == "cs_list_beacon_task_details"
    assert payload["error"]["code"] == "not_found"


async def test_publish_task_log_and_error_append_to_the_transcript(
    teamserver: FakeTeamServer,
) -> None:
    task = teamserver.add_task("1-1234", bid="1234", command_line="shell whoami", output="first")

    async with connect(make_settings(), teamserver) as mcp:
        log = contract(
            await mcp.call(
                "cs_publish_task_log",
                task_id="1-1234",
                message="operator note",
            ),
            TaskOutputReceipt,
        )
        error = contract(
            await mcp.call(
                "cs_publish_task_error",
                task_id="1-1234",
                message="beacon refused the command",
            ),
            TaskOutputReceipt,
        )

    assert log.model_dump() == {
        "publish_outcome": "published",
        "task_id": "1-1234",
        "output_kind": "log",
        "next_step": (
            "Re-read the task with cs_list_beacon_task_details to confirm the log entry is present."
        ),
    }
    assert error.model_dump() == {
        "publish_outcome": "published",
        "task_id": "1-1234",
        "output_kind": "error",
        "next_step": (
            "Re-read the task with cs_list_beacon_task_details to confirm the error entry is "
            "present."
        ),
    }
    assert task["result"][-1] == {"type": "text", "output": "operator note"}
    assert task["error"] == [{"message": "beacon refused the command"}]
    assert task["taskStatus"] == "FAILED"
    assert teamserver.task_output_requests == [
        {"task_id": "1-1234", "kind": "log", "message": "operator note"},
        {
            "task_id": "1-1234",
            "kind": "error",
            "message": "beacon refused the command",
        },
    ]


async def test_publish_task_output_requires_an_existing_task(
    teamserver: FakeTeamServer,
) -> None:
    async with connect(make_settings(), teamserver) as mcp:
        result = await mcp.call("cs_publish_task_log", task_id="ffff-9999", message="operator note")

    payload = error_payload(result)
    assert payload["tool"] == "cs_publish_task_log"
    assert payload["error"]["code"] == "not_found"
    assert teamserver.task_output_requests == []
