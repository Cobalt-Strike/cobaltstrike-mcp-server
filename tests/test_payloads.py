"""Payload generation and one-time download links."""

from __future__ import annotations

import pytest

from cs_server_mcp.output_contracts import PayloadGenerationReceipt, PayloadTransfer
from tests.fake_teamserver import FakeTeamServer
from tests.harness import PROTOCOL_MODES, connect, contract, make_settings


async def test_generate_stager_payload_returns_its_name_size_and_hashes(
    teamserver: FakeTeamServer,
) -> None:
    async with connect(make_settings(), teamserver) as mcp:
        result = await mcp.call(
            "cs_generate_stager_payload",
            listener_name="https-main",
            architecture="x64",
            output="PowerShell Command",
            payload_file_name="launcher.txt",
            hidden=True,
        )

    receipt = contract(result, PayloadGenerationReceipt)
    assert receipt.status == "SUCCESS"
    assert receipt.payload_file_name == receipt.name == "launcher.txt"
    assert receipt.notes == "generated"
    assert receipt.size and receipt.size > 0
    assert receipt.hashes and set(receipt.hashes) == {"md5", "sha1", "sha256"}
    assert teamserver.payload_generation_requests == [
        {
            "kind": "stager",
            "listenerName": "https-main",
            "architecture": "x64",
            "output": "PowerShell Command",
            "hidden": True,
            "payloadFileName": "launcher.txt",
        }
    ]


async def test_generate_stageless_payload_forwards_advanced_options(
    teamserver: FakeTeamServer,
) -> None:
    async with connect(make_settings(), teamserver) as mcp:
        result = await mcp.call(
            "cs_generate_stageless_payload",
            listener_name="https-main",
            architecture="x86",
            output="Raw",
            exit_function="Thread",
            system_call_method="Indirect",
            use_listener_guard_rails=False,
            guard_rails={"ipAddress": "10.0.0.*", "domain": "corp.test"},
            http_library="winhttp",
            dns_comm_mode="dns-over-https",
            options={"sleepmask": "custom"},
            sleep_mask_cna="@artifacts/sleep.cna",
            udrl_cna="@artifacts/udrl.cna",
            malleable_override="@files/override.mpo",
            files={"override.mpo": "c2V0IHNsZWVwIDA7"},
            hidden=True,
        )

    receipt = contract(result, PayloadGenerationReceipt)
    assert receipt.status == "SUCCESS"
    assert receipt.payload_file_name
    assert teamserver.payload_generation_requests == [
        {
            "kind": "stageless",
            "listenerName": "https-main",
            "architecture": "x86",
            "output": "Raw",
            "exitFunction": "Thread",
            "systemCallMethod": "Indirect",
            "useListenerGuardRails": False,
            "hidden": True,
            "guardRails": {"ipAddress": "10.0.0.*", "domain": "corp.test"},
            "httpLibrary": "winhttp",
            "dnsCommMode": "dns-over-https",
            "sleepMaskCNA": "@artifacts/sleep.cna",
            "udrlCNA": "@artifacts/udrl.cna",
            "options": {"sleepmask": "custom"},
            "malleableOverride": "@files/override.mpo",
            "files": {"override.mpo": "c2V0IHNsZWVwIDA7"},
        }
    ]


@pytest.mark.parametrize("mode", PROTOCOL_MODES)
async def test_fetch_payload_stages_generated_bytes_behind_a_one_time_link(
    teamserver: FakeTeamServer, mode
) -> None:
    async with connect(make_settings(), teamserver, mode=mode) as mcp:
        generated = contract(
            await mcp.call(
                "cs_generate_stager_payload",
                listener_name="https-main",
                architecture="x64",
                output="Raw",
            ),
            PayloadGenerationReceipt,
        )
        assert generated.payload_file_name is not None
        transfer = contract(
            await mcp.call("cs_fetch_payload", payload_file_name=generated.payload_file_name),
            PayloadTransfer,
        )
        async with mcp.http() as http:
            first = await http.get(transfer.url)
            second = await http.get(transfer.url)

    assert transfer.payload_file_name == generated.payload_file_name
    assert first.status_code == 200
    assert first.content.startswith(b"MZ-stager-https-main-x64-Raw")
    assert first.headers["cache-control"] == "no-store"
    assert second.status_code == 404
