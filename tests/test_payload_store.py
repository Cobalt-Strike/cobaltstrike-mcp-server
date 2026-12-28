"""Payload-store listing, metadata, upload links, and download."""

from __future__ import annotations

import hashlib

from cs_server_mcp.output_contracts import (
    PayloadStoreListPage,
    PayloadStoreMetadataRecord,
    PayloadStoreUploadLink,
    PayloadTransfer,
)
from tests.fake_teamserver import FakeTeamServer
from tests.harness import connect, contract, make_settings

LINK_PREFIX = "http://127.0.0.1:50051/mcp/files/"
PAYLOAD_BYTES = b"MZ-custom-payload"


async def test_list_payload_store_filters_searchs_sorts_and_pages_references(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_artifact("@artifacts/tools/Rubeus.exe")
    teamserver.add_payload_store_item("zeta.exe")
    teamserver.add_payload_store_item("alpha.bin")
    teamserver.add_payload_store_item("middle.exe")

    async with connect(make_settings(), teamserver) as mcp:
        first = contract(await mcp.call("cs_list_payload_store", limit=2), PayloadStoreListPage)
        second = contract(
            await mcp.call("cs_list_payload_store", limit=2, offset=first.next_offset),
            PayloadStoreListPage,
        )
        searched = contract(
            await mcp.call("cs_list_payload_store", search_regex=r"\.exe$"),
            PayloadStoreListPage,
        )

    assert [row.payload_name for row in first.results] == ["alpha.bin", "middle.exe"]
    assert [row.payload_reference for row in first.results] == [
        "@payload:alpha.bin",
        "@payload:middle.exe",
    ]
    assert first.total_records == 3
    assert first.has_more is True
    assert first.next_offset == 2
    assert [row.payload_name for row in second.results] == ["zeta.exe"]
    assert [row.payload_name for row in searched.results] == ["middle.exe", "zeta.exe"]


async def test_get_payload_store_metadata_returns_entry_and_metadata(
    teamserver: FakeTeamServer,
) -> None:
    entry = teamserver.add_payload_store_item(
        "alpha.bin",
        architecture="x86",
        listenerName="http-main",
        payloadTypeName="Beacon (MSVC)",
        artifactType="raw",
    )
    teamserver.payload_store_metadata["alpha.bin"] = {
        "payloadId": 42,
        "attributes": {"exit_function": "process"},
    }

    async with connect(make_settings(), teamserver) as mcp:
        result = contract(
            await mcp.call("cs_get_payload_store_metadata", payload_name="alpha.bin"),
            PayloadStoreMetadataRecord,
        )

    assert result.payload_name == "alpha.bin"
    assert result.entry == entry
    assert result.metadata == {
        "payloadId": 42,
        "attributes": {"exit_function": "process"},
    }


async def test_upload_payload_store_link_uploads_through_the_rest_store(
    teamserver: FakeTeamServer,
) -> None:
    async with connect(make_settings(), teamserver) as mcp:
        link = contract(
            await mcp.call(
                "cs_upload_payload_store",
                payload_name="manual.bin",
                payload_type="Beacon (MSVC)",
                artifact_type="raw",
                architecture="x64",
                listener_name="https-main",
                shellcode_id=7,
                hidden=True,
            ),
            PayloadStoreUploadLink,
        )
        async with mcp.http() as http:
            first = await http.put(link.url, content=PAYLOAD_BYTES)
            second = await http.put(link.url, content=PAYLOAD_BYTES)

    assert link.url.startswith(LINK_PREFIX)
    assert link.expires_at.endswith("Z")
    assert link.max_bytes == 4_000_000
    assert first.status_code == 201
    assert first.headers["cache-control"] == "no-store"
    body = first.json()
    assert body["payload_name"] == "manual.bin"
    assert body["payload_reference"] == "@payload:manual.bin"
    assert body["size_bytes"] == len(PAYLOAD_BYTES)
    assert body["sha256"] == hashlib.sha256(PAYLOAD_BYTES).hexdigest()
    assert body["entry"]["name"] == "manual.bin"
    assert [upload["name"] for upload in teamserver.payload_store_uploads] == ["manual.bin"]
    assert teamserver.payload_store_uploads[0]["listener_name"] == "https-main"
    assert teamserver.payload_store_uploads[0]["shellcode_id"] == 7
    assert teamserver.payload_store_uploads[0]["hidden"] is True
    assert second.status_code == 404, "an upload link stores its item once"


async def test_fetch_payload_downloads_a_payload_store_item(
    teamserver: FakeTeamServer,
) -> None:
    teamserver.add_payload_store_item("manual.bin", data=PAYLOAD_BYTES)

    async with connect(make_settings(), teamserver) as mcp:
        transfer = contract(
            await mcp.call("cs_fetch_payload", payload_file_name="manual.bin"),
            PayloadTransfer,
        )
        async with mcp.http() as http:
            fetched = await http.get(transfer.url)

    assert transfer.payload_file_name == "manual.bin"
    assert transfer.size_bytes == len(PAYLOAD_BYTES)
    assert transfer.sha256 == hashlib.sha256(PAYLOAD_BYTES).hexdigest()
    assert fetched.status_code == 200
    assert fetched.content == PAYLOAD_BYTES
