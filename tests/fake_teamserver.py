"""An in-memory team server behind ``CobaltStrikeClient``'s method surface.

Records are seeded in the camelCase shapes the REST API lists. A beacon's answer lands when
its scheduled time passes on the virtual clock, and ``fail`` injects the exceptions the
real client raises.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from http import HTTPStatus
from typing import Any

import aiohttp
from cs_sdk_python.api_client.exceptions import ApiException

from cs_server_mcp.client import _listener_model
from tests.virtual_time import VirtualClock

GLOBAL_CATALOG = "0"
PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
C2_PROFILE = 'set sleeptime "60000";\nhttp-get {\n    set uri "/updates";\n}'
SYSTEM_INFORMATION = "Cobalt Strike 4.13\nJava 17.0.2"


def api_error(status: int, detail: str | None = None) -> ApiException:
    """``detail`` None is the empty body a live server sends with most 404s."""
    body = "" if detail is None else json.dumps({"message": detail})
    return ApiException(status=status, reason=HTTPStatus(status).phrase, body=body)


def connection_failure() -> aiohttp.ClientConnectionError:
    return aiohttp.ClientConnectionError("Cannot connect to host teamserver.example:50443")


@dataclass
class FakeBinaryStream:
    media_type: str
    filename: str | None
    content_length: int | None
    data: bytes

    async def chunks(self, size: int = 65_536) -> AsyncIterator[bytes]:
        for start in range(0, len(self.data), size):
            yield self.data[start : start + size]

    async def aclose(self) -> None:
        pass


@dataclass
class _Answer:
    task_id: str
    at: datetime
    output: str | None


class FakeTeamServer:
    def __init__(self, clock: VirtualClock) -> None:
        self.clock = clock
        self.username = "mcp-service"
        self.beacons: dict[str, dict[str, Any]] = {}
        self.catalog: list[dict[str, Any]] = []
        self.tasks: dict[str, dict[str, Any]] = {}
        self.task_output_requests: list[dict[str, Any]] = []
        self.artifacts: list[dict[str, Any]] = []
        self.listeners: dict[str, dict[str, Any]] = {}
        self.listener_requests: list[dict[str, Any]] = []
        self.payload_generation_requests: list[dict[str, Any]] = []
        self.payload_store: dict[str, dict[str, Any]] = {}
        self.payload_store_metadata: dict[str, dict[str, Any]] = {}
        self.payload_store_uploads: list[dict[str, Any]] = []
        self.keystrokes: list[dict[str, Any]] = []
        self.reset_count = 0
        self.credentials: dict[str, dict[str, Any]] = {}
        self.credential_writes: list[dict[str, Any]] = []
        self.downloads: list[dict[str, Any]] = []
        self.active_downloads: dict[str, list[dict[str, Any]]] = {}
        self.screenshots: list[dict[str, Any]] = []
        # (resource, id) -> (media type, suggested file name, bytes)
        self.files: dict[tuple[str, str], tuple[str, str | None, bytes]] = {}
        self.job_commands = {"execute-assembly", "powershell", "powerpick", "keylogger"}
        self.submissions: list[dict[str, Any]] = []
        self.logins = 0
        self.kill_date = "2026-12-31"
        self._answers: list[_Answer] = []
        self._failures: dict[str, BaseException] = {}
        self._task_counter = 0
        self._job_counter = 0

    def fail(self, method: str, exc: BaseException) -> None:
        """Raise ``exc`` from the next call of ``method`` only."""
        self._failures[method] = exc

    def _check(self, method: str) -> None:
        exc = self._failures.pop(method, None)
        if exc is not None:
            raise exc

    # Seeding

    def add_beacon(
        self,
        bid: str = "1234",
        *,
        alive: bool = True,
        sleep_seconds: int = 5,
        hostname: str = "WS01",
        username: str = "alice",
        last_checkin: datetime | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        checked_in = self.clock.now() if last_checkin is None else last_checkin
        record = {
            "bid": bid,
            "pbid": "",
            "computer": hostname,
            "user": username,
            "isAdmin": False,
            "process": "explorer.exe",
            "pid": 4242,
            "listener": "https-main",
            "alive": alive,
            "lastCheckinTime": self.clock.epoch_ms(checked_in),
            "note": note,
            "internal": "10.0.0.5",
            "external": "203.0.113.9",
            "host": "10.0.0.5",
            "version": "10.0",
            "build": 19045,
            "systemArch": "x64",
            "beaconArch": "x64",
            "impersonated": "",
            "pivotHint": "",
            "port": 0,
            "supportsSleep": True,
            "linkState": None,
            "session": "beacon",
            "sleep": {"sleep": sleep_seconds, "jitter": 10},
        }
        self.beacons[bid] = record
        return record

    def add_command(
        self, name: str, *, groups: Sequence[str] = ("builtin",), description: str | None = None
    ) -> dict[str, Any]:
        row = {
            "name": name,
            "description": f"{name} help" if description is None else description,
            "details": f"Use: {name} [arguments]",
            "groups": list(groups),
        }
        self.catalog.append(row)
        return row

    def add_task(
        self,
        task_id: str,
        *,
        bid: str,
        command_line: str,
        status: str = "COMPLETED",
        output: str | None = None,
        errors: Iterable[str] = (),
        created: datetime | None = None,
        updated: datetime | None = None,
        jid: int | None = None,
        acknowledged: bool = True,
        user: str = "operator",
    ) -> dict[str, Any]:
        created_at = self.clock.now() if created is None else created
        task = {
            "taskId": task_id,
            "bid": bid,
            "taskStatus": status,
            "taskCommand": command_line,
            "user": user,
            "created": self.clock.epoch_ms(created_at),
            "updated": self.clock.epoch_ms(updated) if updated is not None else 0,
            "jid": jid,
            "tactics": [],
            "taskAcknowledgements": (
                [{"text": f"Tasked beacon to run: {command_line}", "tactics": []}]
                if acknowledged
                else []
            ),
            "result": [{"type": "text", "output": output}] if output is not None else [],
            "error": [{"message": message} for message in errors],
        }
        self.tasks[task_id] = task
        return task

    def add_download(
        self,
        download_id: str,
        *,
        bid: str,
        name: str,
        path: str,
        data: bytes,
        downloaded_at: datetime | None = None,
    ) -> dict[str, Any]:
        moment = self.clock.now() if downloaded_at is None else downloaded_at
        row = {
            "id": download_id,
            "bid": bid,
            "name": name,
            "path": path,
            "timestamp": self.clock.epoch_ms(moment),
            "size": len(data),
        }
        self.downloads.append(row)
        self.files[("download", download_id)] = ("application/octet-stream", name, data)
        return row

    def add_active_download(
        self, bid: str, *, name: str, path: str, size: int, received: int
    ) -> dict[str, Any]:
        row = {"name": name, "path": path, "size": size, "received": received}
        self.active_downloads.setdefault(bid, []).append(row)
        return row

    def add_screenshot(
        self, screenshot_id: str, *, bid: str, title: str, created_at: datetime | None = None
    ) -> dict[str, Any]:
        """Served as octet-stream named screenshot.jpg, as a live team server does."""
        beacon = self.beacons.get(bid, {})
        moment = self.clock.now() if created_at is None else created_at
        row = {
            "id": screenshot_id,
            "bid": bid,
            "computer": beacon.get("computer"),
            "user": beacon.get("user"),
            "title": title,
            "timestamp": self.clock.epoch_ms(moment),
        }
        self.screenshots.append(row)
        self.files[("screenshot", screenshot_id)] = (
            "application/octet-stream",
            "screenshot.jpg",
            PNG_BYTES,
        )
        return row

    def add_artifact(self, reference: str, *, key: str | None = None) -> dict[str, Any]:
        row = {
            "symbolicReference": reference,
            "key": reference.removeprefix("@artifacts/") if key is None else key,
        }
        self.artifacts.append(row)
        return row

    def add_listener(self, name: str, **fields: Any) -> dict[str, Any]:
        row = {"name": name, **fields}
        self.listeners[name] = row
        return row

    def add_payload_store_item(
        self,
        name: str,
        *,
        data: bytes = b"MZ-payload-store",
        **fields: Any,
    ) -> dict[str, Any]:
        entry = {
            "id": fields.pop("id", f"store-{name}"),
            "name": name,
            "payloadTypeName": fields.pop("payloadTypeName", "Beacon"),
            "artifactType": fields.pop("artifactType", "exe"),
            "architecture": fields.pop("architecture", "x64"),
            "listenerName": fields.pop("listenerName", None),
            "fileSize": len(data),
            "shellcodeId": fields.pop("shellcodeId", None),
            "timestamp": self.clock.epoch_ms(self.clock.now()),
            "creator": fields.pop("creator", self.username),
            "hidden": fields.pop("hidden", False),
            "hashes": {
                "md5": hashlib.md5(data).hexdigest(),
                "sha1": hashlib.sha1(data).hexdigest(),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
            **fields,
        }
        self.payload_store[name] = entry
        self.payload_store_metadata[name] = {}
        self.files[("payload", name)] = ("application/octet-stream", name, data)
        self.artifacts.append({"symbolicReference": f"@payload:{name}", "key": name})
        return entry

    def add_keystroke(
        self,
        keystroke_id: str,
        *,
        bid: str = "1234",
        keypress: str = "secret",
        created_at: datetime | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        moment = self.clock.now() if created_at is None else created_at
        row = {
            "id": keystroke_id,
            "bid": bid,
            "keystrokes": [{"title": "Notepad", "keypress": keypress}],
            "session": 1,
            "host": "WS01",
            "title": "Notepad",
            "user": "alice",
            "timestamp": moment.isoformat().replace("+00:00", "Z"),
            **fields,
        }
        self.keystrokes.append(row)
        return row

    def add_stored_credential(
        self,
        credential_id: str,
        *,
        username: str = "alice",
        secret: str = "test secret",
        **fields: Any,
    ) -> dict[str, Any]:
        row = {
            "id": credential_id,
            "user": username,
            "secret": secret,
            "created": self.clock.now().isoformat(),
            **fields,
        }
        self.credentials[credential_id] = row
        return row

    def beacon_answers(self, task_id: str, *, at: datetime | None = None, output: str) -> None:
        """Once ``at`` passes on the clock the task completes and the beacon checks in."""
        self._answers.append(_Answer(task_id, self.clock.now() if at is None else at, output))
        self._deliver_due()

    def _deliver_due(self) -> None:
        now = self.clock.now()
        for answer in sorted((a for a in self._answers if a.at <= now), key=lambda a: a.at):
            task = self.tasks[answer.task_id]
            task["result"].append({"type": "text", "output": answer.output})
            task["taskStatus"] = "COMPLETED"
            task["updated"] = self.clock.epoch_ms(answer.at)
            beacon = self.beacons.get(task["bid"])
            if beacon is not None:
                beacon["lastCheckinTime"] = max(
                    beacon["lastCheckinTime"], self.clock.epoch_ms(answer.at)
                )
        self._answers = [a for a in self._answers if a.at > now]

    def _served_beacon(self, record: Mapping[str, Any]) -> dict[str, Any]:
        age_ms = max(0, self.clock.epoch_ms(self.clock.now()) - record["lastCheckinTime"])
        return {
            **copy.deepcopy(record),
            "lastCheckinMs": age_ms,
            "lastCheckinFormatted": f"{age_ms // 1000}s",
        }

    def _catalog_for(self, bid: str) -> list[dict[str, Any]]:
        if bid != GLOBAL_CATALOG and bid not in self.beacons:
            raise api_error(404)
        return self.catalog

    @staticmethod
    def _summary(task: Mapping[str, Any]) -> dict[str, Any]:
        # Summaries omit the arrays only the detail endpoint carries.
        return {
            key: copy.deepcopy(value)
            for key, value in task.items()
            if key not in {"result", "error", "taskAcknowledgements"}
        }

    def _console_task(
        self, bid: str, command_line: str, *, status: str, jid: int | None = None
    ) -> dict[str, Any]:
        self._task_counter += 1
        task_id = f"{self._task_counter:x}-{bid}"
        self.tasks[task_id] = {
            "taskId": task_id,
            "bid": bid,
            "taskStatus": status,
            "taskCommand": command_line,
            "user": self.username,
            "created": self.clock.epoch_ms(self.clock.now()),
            "updated": 0,
            "jid": jid,
            "tactics": [],
            "taskAcknowledgements": [
                {"text": f"Tasked beacon to run: {command_line}", "tactics": []}
            ],
            "result": [],
            "error": [],
        }
        return self.tasks[task_id]

    # The client's method surface

    async def __aenter__(self) -> FakeTeamServer:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        pass

    async def login(self) -> None:
        self.logins += 1
        self._check("login")

    async def get_teamserver_ip(self) -> str:
        return "10.0.0.1"

    async def get_kill_date(self) -> str:
        return self.kill_date

    async def get_c2_profile(self) -> str:
        return C2_PROFILE

    async def get_system_information(self) -> str:
        return SYSTEM_INFORMATION

    async def list_beacons(self) -> list[dict[str, Any]]:
        self._check("list_beacons")
        self._deliver_due()
        return [self._served_beacon(record) for record in self.beacons.values()]

    async def get_beacon(self, bid: str) -> dict[str, Any]:
        self._check("get_beacon")
        self._deliver_due()
        record = self.beacons.get(bid)
        if record is None:
            raise api_error(404)
        return self._served_beacon(record)

    async def list_beacon_commands(self, bid: str) -> list[dict[str, Any]]:
        self._check("list_beacon_commands")
        return [copy.deepcopy(row) for row in self._catalog_for(bid)]

    async def get_beacon_command(self, bid: str, command: str) -> dict[str, Any]:
        self._check("get_beacon_command")
        row = next((row for row in self._catalog_for(bid) if row["name"] == command), None)
        if row is None:
            raise api_error(404)
        return copy.deepcopy(row)

    async def list_jump_techniques(self, bid: str) -> list[dict[str, Any]]:
        return []

    async def list_remote_exec_techniques(self, bid: str) -> list[dict[str, Any]]:
        return []

    async def list_elevate_techniques(self, bid: str) -> list[dict[str, Any]]:
        return []

    async def list_runasadmin_techniques(self, bid: str) -> list[dict[str, Any]]:
        return []

    async def list_listeners(self) -> list[dict[str, Any]]:
        self._check("list_listeners")
        return [copy.deepcopy(row) for row in self.listeners.values()]

    async def get_listener(self, name: str) -> dict[str, Any]:
        self._check("get_listener")
        row = self.listeners.get(name)
        if row is None:
            raise api_error(404)
        return copy.deepcopy(row)

    async def create_listener(self, listener_type: str, config: dict[str, Any]) -> dict[str, Any]:
        self._check("create_listener")
        _listener_model(listener_type, config, name=None)
        name = config["name"]
        if name in self.listeners:
            raise api_error(400, "listener already exists")
        row = {**copy.deepcopy(config), "listener_type": listener_type}
        self.listeners[name] = row
        self.listener_requests.append(
            {"operation": "create", "type": listener_type, "config": copy.deepcopy(config)}
        )
        return copy.deepcopy(row)

    async def update_listener(
        self, name: str, listener_type: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        self._check("update_listener")
        _listener_model(listener_type, config, name=name)
        if name not in self.listeners:
            raise api_error(404)
        row = {**copy.deepcopy(config), "name": name, "listener_type": listener_type}
        self.listeners[name] = row
        self.listener_requests.append(
            {
                "operation": "update",
                "type": listener_type,
                "name": name,
                "config": copy.deepcopy(config),
            }
        )
        return copy.deepcopy(row)

    async def delete_listener(self, name: str) -> None:
        self._check("delete_listener")
        if name not in self.listeners:
            raise api_error(404)
        self.listeners.pop(name)

    async def execute_console_command(
        self, bid: str, *, command: str, arguments: str | None
    ) -> dict[str, Any]:
        # Like a live server, accepts a beacon ID it does not list.
        self._check("execute_console_command")
        self.submissions.append({"beacon_id": bid, "command": command, "arguments": arguments})
        command_line = command if not arguments else f"{command} {arguments}"
        jid = None
        if command in self.job_commands:
            self._job_counter += 1
            jid = self._job_counter
        task = self._console_task(bid, command_line, status="IN_PROGRESS", jid=jid)
        return {
            "name": command,
            "status": "SUCCESS",
            "message": f"Tasked beacon {bid}",
            "taskId": task["taskId"],
        }

    async def list_tasks(self) -> list[dict[str, Any]]:
        self._check("list_tasks")
        self._deliver_due()
        return [self._summary(task) for task in self.tasks.values()]

    async def list_beacon_tasks(self, bid: str) -> list[dict[str, Any]]:
        self._check("list_beacon_tasks")
        self._deliver_due()
        if bid not in self.beacons:
            raise api_error(404)
        return [self._summary(task) for task in self.tasks.values() if task["bid"] == bid]

    async def list_beacon_task_details(self, bid: str) -> list[dict[str, Any]]:
        self._check("list_beacon_task_details")
        self._deliver_due()
        if bid not in self.beacons:
            raise api_error(404)
        return [copy.deepcopy(task) for task in self.tasks.values() if task["bid"] == bid]

    async def get_task(self, task_id: str) -> dict[str, Any]:
        self._check("get_task")
        self._deliver_due()
        task = self.tasks.get(task_id)
        if task is None:
            raise api_error(404)
        return copy.deepcopy(task)

    async def publish_task_log(self, task_id: str, message: str) -> None:
        self._check("publish_task_log")
        self._deliver_due()
        task = self.tasks.get(task_id)
        if task is None:
            raise api_error(404)
        task["result"].append({"type": "text", "output": message})
        task["updated"] = self.clock.epoch_ms(self.clock.now())
        self.task_output_requests.append({"task_id": task_id, "kind": "log", "message": message})

    async def publish_task_error(self, task_id: str, message: str) -> None:
        self._check("publish_task_error")
        self._deliver_due()
        task = self.tasks.get(task_id)
        if task is None:
            raise api_error(404)
        task["error"].append({"message": message})
        task["taskStatus"] = "FAILED"
        task["updated"] = self.clock.epoch_ms(self.clock.now())
        self.task_output_requests.append({"task_id": task_id, "kind": "error", "message": message})

    async def list_artifacts(self) -> list[dict[str, Any]]:
        self._check("list_artifacts")
        return [copy.deepcopy(row) for row in self.artifacts]

    async def list_credentials(self) -> list[dict[str, Any]]:
        self._check("list_credentials")
        return [copy.deepcopy(row) for row in self.credentials.values()]

    async def get_credential(self, credential_id: str) -> dict[str, Any]:
        self._check("get_credential")
        if credential_id not in self.credentials:
            raise api_error(404)
        return copy.deepcopy(self.credentials[credential_id])

    async def add_credential(
        self,
        *,
        username: str,
        secret: str,
        realm: str | None = None,
        secret_type: str | None = None,
        host: str | None = None,
        source: str | None = None,
        note: str | None = None,
    ) -> None:
        fields = {
            "username": username,
            "secret": secret,
            "realm": realm,
            "secret_type": secret_type,
            "host": host,
            "source": source,
            "note": note,
        }
        self.credential_writes.append(fields)
        self._check("add_credential")
        credential_id = 1
        while str(credential_id) in self.credentials:
            credential_id += 1
        self.add_stored_credential(str(credential_id), **fields)

    async def list_downloads(self) -> list[dict[str, Any]]:
        self._check("list_downloads")
        return [copy.deepcopy(row) for row in self.downloads]

    async def list_active_downloads(self, bid: str) -> list[dict[str, Any]]:
        self._check("list_active_downloads")
        return [copy.deepcopy(row) for row in self.active_downloads.get(bid, [])]

    async def open_download_file(self, download_id: str) -> FakeBinaryStream:
        self._check("open_download_file")
        return self._open("download", download_id)

    async def list_screenshots(self) -> list[dict[str, Any]]:
        self._check("list_screenshots")
        return [copy.deepcopy(row) for row in self.screenshots]

    async def open_screenshot_image(self, screenshot_id: str) -> FakeBinaryStream:
        self._check("open_screenshot_image")
        return self._open("screenshot", screenshot_id)

    def _generated_payload(self, name: str, data: bytes, fields: dict[str, Any]) -> dict[str, Any]:
        self.files[("payload", name)] = ("application/octet-stream", name, data)
        return {
            "status": "SUCCESS",
            "notes": "generated",
            "payloadFileName": name,
            "name": name,
            "size": len(data),
            "created": self.clock.now().isoformat().replace("+00:00", "Z"),
            "hashes": {
                "md5": hashlib.md5(data).hexdigest(),
                "sha1": hashlib.sha1(data).hexdigest(),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
            "inputs": fields,
        }

    async def generate_stager_payload(
        self,
        *,
        listener_name: str,
        architecture: str,
        output: str,
        payload_file_name: str | None = None,
        hidden: bool = False,
    ) -> dict[str, Any]:
        self._check("generate_stager_payload")
        fields = {
            "listenerName": listener_name,
            "architecture": architecture,
            "output": output,
            "hidden": hidden,
        }
        if payload_file_name is not None:
            fields["payloadFileName"] = payload_file_name
        self.payload_generation_requests.append({"kind": "stager", **fields})
        name = payload_file_name or f"stager-{len(self.payload_generation_requests)}-{architecture}"
        data = f"MZ-stager-{listener_name}-{architecture}-{output}".encode()
        return self._generated_payload(name, data, fields)

    async def generate_stageless_payload(
        self,
        *,
        listener_name: str,
        architecture: str,
        output: str,
        exit_function: str = "Process",
        system_call_method: str = "None",
        use_listener_guard_rails: bool = True,
        guard_rails: dict[str, str] | None = None,
        http_library: str | None = None,
        dns_comm_mode: str | None = None,
        payload_file_name: str | None = None,
        hidden: bool = False,
        sleep_mask_cna: str | None = None,
        udrl_cna: str | None = None,
        options: dict[str, str] | None = None,
        malleable_override: str | None = None,
        files: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self._check("generate_stageless_payload")
        fields: dict[str, Any] = {
            "listenerName": listener_name,
            "architecture": architecture,
            "output": output,
            "exitFunction": exit_function,
            "systemCallMethod": system_call_method,
            "useListenerGuardRails": use_listener_guard_rails,
            "hidden": hidden,
        }
        for key, value in {
            "guardRails": guard_rails,
            "httpLibrary": http_library,
            "dnsCommMode": dns_comm_mode,
            "payloadFileName": payload_file_name,
            "sleepMaskCNA": sleep_mask_cna,
            "udrlCNA": udrl_cna,
            "options": options,
            "malleableOverride": malleable_override,
            "files": files,
        }.items():
            if value is not None:
                fields[key] = value
        self.payload_generation_requests.append({"kind": "stageless", **fields})
        name = (
            payload_file_name or f"stageless-{len(self.payload_generation_requests)}-{architecture}"
        )
        data = f"MZ-stageless-{listener_name}-{architecture}-{output}".encode()
        return self._generated_payload(name, data, fields)

    async def open_payload_file(self, payload_file_name: str) -> FakeBinaryStream:
        self._check("open_payload_file")
        return self._open("payload", payload_file_name)

    async def upload_payload_store_item(
        self,
        *,
        name: str,
        payload_type: str,
        artifact_type: str,
        architecture: str,
        payload_base64: str,
        listener_name: str | None = None,
        shellcode_id: int | None = None,
        hidden: bool = False,
    ) -> dict[str, Any]:
        self._check("upload_payload_store_item")
        try:
            data = base64.b64decode(payload_base64, validate=True)
        except ValueError:
            raise api_error(400, "payload is not valid base64") from None
        if name in self.payload_store:
            raise api_error(400, "payload store item already exists")
        fields = {
            "name": name,
            "payload_type": payload_type,
            "artifact_type": artifact_type,
            "architecture": architecture,
            "payload_base64": payload_base64,
            "listener_name": listener_name,
            "shellcode_id": shellcode_id,
            "hidden": hidden,
        }
        self.payload_store_uploads.append(fields)
        entry = self.add_payload_store_item(
            name,
            data=data,
            payloadTypeName=payload_type,
            artifactType=artifact_type,
            architecture=architecture,
            listenerName=listener_name,
            shellcodeId=shellcode_id,
            hidden=hidden,
        )
        return {"entry": copy.deepcopy(entry)}

    async def get_payload_store_metadata(self, name: str) -> dict[str, Any]:
        self._check("get_payload_store_metadata")
        entry = self.payload_store.get(name)
        if entry is None:
            raise api_error(404)
        return {
            "entry": copy.deepcopy(entry),
            "metadata": copy.deepcopy(self.payload_store_metadata.get(name, {})),
        }

    async def list_keystrokes(self, beacon_id: str | None = None) -> list[dict[str, Any]]:
        self._check("list_keystrokes")
        return [
            copy.deepcopy(row)
            for row in self.keystrokes
            if beacon_id is None or row["bid"] == beacon_id
        ]

    async def delete_beacon(self, beacon_id: str) -> None:
        self._check("delete_beacon")
        if self.beacons.pop(beacon_id, None) is None:
            raise api_error(404)

    async def delete_credential(self, credential_id: str) -> None:
        self._check("delete_credential")
        if self.credentials.pop(credential_id, None) is None:
            raise api_error(404)

    async def delete_download(self, download_id: str) -> None:
        self._check("delete_download")
        index = next((i for i, row in enumerate(self.downloads) if row["id"] == download_id), None)
        if index is None:
            raise api_error(404)
        self.downloads.pop(index)
        self.files.pop(("download", download_id), None)

    async def delete_screenshot(self, screenshot_id: str) -> None:
        self._check("delete_screenshot")
        index = next(
            (i for i, row in enumerate(self.screenshots) if row["id"] == screenshot_id), None
        )
        if index is None:
            raise api_error(404)
        self.screenshots.pop(index)
        self.files.pop(("screenshot", screenshot_id), None)

    async def delete_keystroke(self, keystroke_id: str) -> None:
        self._check("delete_keystroke")
        index = next(
            (i for i, row in enumerate(self.keystrokes) if row["id"] == keystroke_id), None
        )
        if index is None:
            raise api_error(404)
        self.keystrokes.pop(index)

    async def reset_data(self) -> None:
        self._check("reset_data")
        self.reset_count += 1
        self.beacons.clear()
        self.listeners.clear()
        self.credentials.clear()
        self.downloads.clear()
        self.active_downloads.clear()
        self.screenshots.clear()
        self.keystrokes.clear()
        self.payload_store.clear()
        self.payload_store_metadata.clear()

    def _open(self, resource: str, content_id: str) -> FakeBinaryStream:
        entry = self.files.get((resource, content_id))
        if entry is None:
            raise api_error(404)
        media_type, filename, data = entry
        return FakeBinaryStream(media_type, filename, len(data), data)
