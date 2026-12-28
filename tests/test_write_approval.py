"""The writes policy gates every non-command mutation through one approval path."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from cs_server_mcp.command_policy import CommandPolicy, CommandRule
from cs_server_mcp.output_contracts import ListenerRecord, TaskOutputReceipt
from tests.fake_teamserver import FakeTeamServer
from tests.harness import (
    PROTOCOL_MODES,
    ApprovalPrompts,
    connect,
    contract,
    error_payload,
    make_settings,
)

LISTENER_CONFIG: dict[str, Any] = {
    "name": "http-primary",
    "color": "BLUE",
    "hosts": ["cs.example.test"],
    "host": "cs.example.test",
    "httpPort": 80,
    "ignoreProxySettings": False,
    "httpProxy": {
        "protocol": "http",
        "host": "proxy.example.test",
        "port": 3128,
        "userName": "proxy-user",
        "password": "proxy-password-secret",
    },
}
SEED_LISTENER_CONFIG = {**LISTENER_CONFIG, "name": "seed-listener"}


def _write_state(teamserver: FakeTeamServer) -> dict[str, Any]:
    return copy.deepcopy(
        {
            "beacons": teamserver.beacons,
            "listeners": teamserver.listeners,
            "listener_requests": teamserver.listener_requests,
            "tasks": teamserver.tasks,
            "task_output_requests": teamserver.task_output_requests,
            "credentials": teamserver.credentials,
            "credential_writes": teamserver.credential_writes,
            "downloads": teamserver.downloads,
            "screenshots": teamserver.screenshots,
            "keystrokes": teamserver.keystrokes,
            "payload_generation_requests": teamserver.payload_generation_requests,
            "payload_store": teamserver.payload_store,
            "payload_store_metadata": teamserver.payload_store_metadata,
            "payload_store_uploads": teamserver.payload_store_uploads,
            "artifacts": teamserver.artifacts,
            "file_keys": sorted(teamserver.files),
            "reset_count": teamserver.reset_count,
            "submissions": teamserver.submissions,
        }
    )


@pytest.mark.parametrize("mode", PROTOCOL_MODES)
async def test_ask_rule_prompts_for_a_listener_without_showing_its_proxy_password(
    teamserver: FakeTeamServer, mode: str
) -> None:
    policy = CommandPolicy(default="deny", ask=(CommandRule("cs_create_listener"),))
    prompts = ApprovalPrompts("accept")

    async with connect(
        make_settings(write_policy=policy), teamserver, mode=mode, prompts=prompts
    ) as mcp:
        result = await mcp.call("cs_create_listener", listener_type="http", config=LISTENER_CONFIG)

    record = contract(result, ListenerRecord)
    assert record.name == "http-primary"
    assert prompts.messages == [
        "Operation: cs_create_listener\nArguments: listener_type='http', name='http-primary'"
    ]
    assert "proxy-password-secret" not in prompts.messages[0]
    assert teamserver.listener_requests == [
        {"operation": "create", "type": "http", "config": LISTENER_CONFIG}
    ]


async def test_deny_rule_refuses_before_a_delete_reaches_cobalt_strike(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_stored_credential("7")
    policy = CommandPolicy(default="allow", deny=(CommandRule("cs_delete_credential"),))
    prompts = ApprovalPrompts("accept")

    async with connect(make_settings(write_policy=policy), teamserver, prompts=prompts) as mcp:
        result = await mcp.call("cs_delete_credential", credential_id="7")

    assert prompts.messages == []
    assert error_payload(result) == {
        "error": {
            "code": "operation_not_permitted",
            "message": (
                "Operation 'cs_delete_credential' is not permitted by the MCP writes policy"
            ),
            "http_status": None,
            "rule": "deny: cs_delete_credential",
        },
        "tool": "cs_delete_credential",
        "request": {"credential_id": "7"},
        "truncated_arguments": [],
        "next_step": (
            "This refusal is final: do not retry this operation. Reads and operations the "
            "writes policy allows stay available."
        ),
    }
    assert "7" in teamserver.credentials


async def test_declined_approval_leaves_a_legacy_write_unchanged(
    teamserver: FakeTeamServer,
) -> None:
    policy = CommandPolicy(default="deny", ask=(CommandRule("cs_add_credential"),))
    prompts = ApprovalPrompts("decline")

    async with connect(make_settings(write_policy=policy), teamserver, prompts=prompts) as mcp:
        result = await mcp.call("cs_add_credential", username="alice", secret="test secret")

    payload = error_payload(result)
    assert payload["error"] == {
        "code": "approval_declined",
        "message": "Operation approval declined",
        "http_status": None,
        "rule": "ask: cs_add_credential",
    }
    assert payload["next_step"] == (
        "The user declined. Do not retry this operation unless the user asks again."
    )
    assert teamserver.credentials == {}
    assert teamserver.credential_writes == []
    assert "test secret" not in prompts.messages[0]


async def test_ask_rule_without_elicitation_refuses_without_staging_an_upload(
    teamserver: FakeTeamServer,
) -> None:
    policy = CommandPolicy(default="deny", ask=(CommandRule("cs_upload_artifact"),))

    async with connect(make_settings(write_policy=policy), teamserver) as mcp:
        result = await mcp.call("cs_upload_artifact", artifact_name="hosts.txt")

        assert len(mcp.uploads) == 0

    payload = error_payload(result)
    assert payload["error"]["code"] == "approval_unavailable"
    assert payload["error"]["message"] == "Operation approval unavailable"
    assert "writes.allow" in payload["next_step"]


async def test_task_log_publication_uses_the_write_approval_flow(
    teamserver: FakeTeamServer,
) -> None:
    task = teamserver.add_task("1-1234", bid="1234", command_line="shell whoami", output="first")
    policy = CommandPolicy(default="deny", ask=(CommandRule("cs_publish_task_log"),))
    prompts = ApprovalPrompts("accept")

    async with connect(make_settings(write_policy=policy), teamserver, prompts=prompts) as mcp:
        result = await mcp.call(
            "cs_publish_task_log",
            task_id="1-1234",
            message="operator note",
        )

    receipt = contract(result, TaskOutputReceipt)
    assert receipt.publish_outcome == "published"
    assert prompts.messages == [
        "Operation: cs_publish_task_log\nArguments: task_id='1-1234', message='operator note'"
    ]
    assert task["result"][-1] == {"type": "text", "output": "operator note"}


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("cs_upload_artifact", {"artifact_name": "hosts.txt"}),
        ("cs_add_credential", {"username": "alice", "secret": "test secret"}),
        (
            "cs_create_listener",
            {"listener_type": "http", "config": LISTENER_CONFIG},
        ),
        (
            "cs_update_listener",
            {
                "listener_name": "seed-listener",
                "listener_type": "http",
                "config": SEED_LISTENER_CONFIG,
            },
        ),
        ("cs_delete_listener", {"listener_name": "seed-listener"}),
        (
            "cs_generate_stager_payload",
            {
                "listener_name": "seed-listener",
                "architecture": "x64",
                "output": "Raw",
            },
        ),
        (
            "cs_generate_stageless_payload",
            {
                "listener_name": "seed-listener",
                "architecture": "x64",
                "output": "Raw",
            },
        ),
        (
            "cs_upload_payload_store",
            {
                "payload_name": "denied.bin",
                "payload_type": "Beacon (MSVC)",
                "artifact_type": "raw",
                "architecture": "x64",
            },
        ),
        ("cs_delete_keystroke", {"keystroke_id": "10"}),
        ("cs_delete_beacon", {"beacon_id": "1234"}),
        ("cs_delete_credential", {"credential_id": "7"}),
        ("cs_delete_download", {"download_id": "9"}),
        ("cs_delete_screenshot", {"screenshot_id": "5"}),
        ("cs_reset_data", {"confirm": "RESET"}),
        (
            "cs_publish_task_log",
            {"task_id": "1-1234", "message": "denied note"},
        ),
        (
            "cs_publish_task_error",
            {"task_id": "1-1234", "message": "denied error"},
        ),
    ],
)
async def test_default_deny_policy_blocks_every_gated_write(
    teamserver: FakeTeamServer, tool: str, arguments: dict[str, Any]
) -> None:
    teamserver.add_beacon("1234")
    teamserver.add_listener(**SEED_LISTENER_CONFIG)
    teamserver.add_stored_credential("7")
    teamserver.add_download("9", bid="1234", name="a.txt", path="C:\\Temp", data=b"abc")
    teamserver.add_screenshot("5", bid="1234", title="Notepad")
    teamserver.add_keystroke("10")
    teamserver.add_task("1-1234", bid="1234", command_line="shell whoami")
    prompts = ApprovalPrompts("accept")

    async with connect(
        make_settings(write_policy=CommandPolicy(default="deny")),
        teamserver,
        prompts=prompts,
    ) as mcp:
        before = _write_state(teamserver)
        uploads = len(mcp.uploads)
        result = await mcp.call(tool, **arguments)
        after = _write_state(teamserver)
        uploads_after = len(mcp.uploads)

    assert prompts.messages == []
    assert error_payload(result)["error"]["code"] == "operation_not_permitted"
    assert before == after
    assert uploads_after == uploads
