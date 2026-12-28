"""Deletion tools and the guarded data-model reset."""

from __future__ import annotations

import pytest

from cs_server_mcp.output_contracts import DeleteReceipt, ResetReceipt
from tests.fake_teamserver import FakeTeamServer
from tests.harness import connect, contract, error_payload, make_settings


async def test_delete_beacon_credential_download_and_screenshot_remove_their_records(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_beacon("1234")
    teamserver.add_stored_credential("7")
    teamserver.add_download("9", bid="1234", name="a.txt", path="C:\\Temp", data=b"abc")
    teamserver.add_screenshot("5", bid="1234", title="Notepad")

    async with connect(make_settings(), teamserver) as mcp:
        receipts = [
            contract(await mcp.call("cs_delete_beacon", beacon_id="1234"), DeleteReceipt),
            contract(await mcp.call("cs_delete_credential", credential_id="7"), DeleteReceipt),
            contract(await mcp.call("cs_delete_download", download_id="9"), DeleteReceipt),
            contract(await mcp.call("cs_delete_screenshot", screenshot_id="5"), DeleteReceipt),
        ]

    assert [(receipt.resource_type, receipt.resource_id) for receipt in receipts] == [
        ("beacon", "1234"),
        ("credential", "7"),
        ("download", "9"),
        ("screenshot", "5"),
    ]
    assert all(receipt.next_step.startswith("Relist with cs_list_") for receipt in receipts)
    assert teamserver.beacons == {}
    assert teamserver.credentials == {}
    assert teamserver.downloads == []
    assert teamserver.screenshots == []
    assert ("download", "9") not in teamserver.files
    assert ("screenshot", "5") not in teamserver.files


@pytest.mark.parametrize(
    ("tool", "argument", "missing", "list_tool"),
    [
        ("cs_delete_beacon", "beacon_id", "404", "cs_list_beacons"),
        ("cs_delete_credential", "credential_id", "404", "cs_list_credentials"),
        ("cs_delete_download", "download_id", "404", "cs_list_downloads"),
        ("cs_delete_screenshot", "screenshot_id", "404", "cs_list_screenshots"),
    ],
)
async def test_missing_deletes_name_the_lookup_tool(
    teamserver: FakeTeamServer,
    tool: str,
    argument: str,
    missing: str,
    list_tool: str,
) -> None:
    async with connect(make_settings(), teamserver) as mcp:
        error = error_payload(await mcp.call(tool, **{argument: missing}))

    assert error["error"]["code"] == "not_found"
    assert error["request"] == {argument: missing}
    assert list_tool in error["next_step"]


async def test_reset_data_requires_the_exact_confirmation_and_clears_state(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_beacon("1234")
    teamserver.add_stored_credential("7")

    async with connect(make_settings(), teamserver) as mcp:
        without_confirmation = error_payload(await mcp.call("cs_reset_data"))
        wrong_confirmation = error_payload(await mcp.call("cs_reset_data", confirm="yes"))
        assert teamserver.reset_count == 0
        receipt = contract(await mcp.call("cs_reset_data", confirm="RESET"), ResetReceipt)

    assert without_confirmation["error"]["code"] == "invalid_argument"
    assert wrong_confirmation["error"]["code"] == "invalid_argument"
    assert receipt.reset_outcome == "accepted"
    assert "cs_list_beacons" in receipt.next_step
    assert teamserver.reset_count == 1
    assert teamserver.beacons == {}
    assert teamserver.credentials == {}
