# Cobalt Strike MCP Server

Version 0.2 of the official Cobalt Strike MCP

## Tools

| Name | Description |
| --- | --- |
| cs_list_beacons | List beacons, or get one beacon by ID |
| cs_list_commands | List the commands beacons can run, with their help text |
| cs_execute_command | Execute one command on a beacon and return a submission receipt |
| cs_list_command_executions | List past command executions, or get one by ID |
| cs_read_command_output | Read the output of one command execution as plain text |
| cs_list_beacon_task_details | List one beacon's tasks with their full structured output and errors |
| cs_publish_task_log | Publish a log entry to an existing task's transcript |
| cs_publish_task_error | Publish an error entry to a task's transcript, which can mark the task failed |
| cs_list_artifacts | List artifacts stored on the team server for beacons to use |
| cs_upload_artifact | Get a one-time link that stores a file as a new artifact |
| cs_list_payload_store | List payload-store items available as `@payload:name` references |
| cs_upload_payload_store | Get a one-time link that stores a file as a new payload-store item |
| cs_get_payload_store_metadata | Read a payload-store item's entry and build metadata |
| cs_list_listeners | List listeners, or get one by name |
| cs_create_listener | Create a Cobalt Strike listener by type |
| cs_update_listener | Replace an existing listener |
| cs_delete_listener | Delete a listener |
| cs_generate_stager_payload | Generate a stager payload and save it in the payload store |
| cs_generate_stageless_payload | Generate a stageless payload and save it in the payload store |
| cs_fetch_payload | Get a one-time link to download a generated payload or payload-store item |
| cs_list_keystrokes | List or look up captured keystroke sessions |
| cs_delete_keystroke | Delete a captured keystroke session |
| cs_delete_beacon | Remove a beacon from the team server model |
| cs_delete_credential | Delete a stored credential |
| cs_delete_download | Delete a completed download |
| cs_delete_screenshot | Delete a screenshot |
| cs_reset_data | Reset the team server data model (requires `confirm="RESET"`) |
| cs_list_credentials | List stored credentials, or get one credential by ID |
| cs_add_credential | Add one credential to the team server's store |
| cs_list_downloads | List files downloaded from beacons, with transfers in progress |
| cs_fetch_download | Get a one-time link to fetch a download's file |
| cs_list_screenshots | List screenshots taken on beacons |
| cs_fetch_screenshot | Get a one-time link to fetch a screenshot's image |
| cs_get_team_server | Get team server information |

## Requirements

- Cobalt Strike 4.13+
- Must run on the team server host
- Python 3.13+
- uv
- Optimized for Codex CLI and Claude Code, but should be compatible with any MCP client

## Usage

### Team Server

1. Create `config.yml`

```bash
cp config.example.yml config.yml
```

2. Update `config.yml` as needed (or use environment variable overrides)

| Setting | Environment variable | Default |
|---|---|---|
| `cobalt_strike.url` | `CS_MCP_URL` | `https://localhost:50443` |
| `cobalt_strike.username` | `CS_MCP_USERNAME` | `mcp` |
| | `CS_MCP_PASSWORD` | |
| `cobalt_strike.password_path` | `CS_MCP_PASSWORD_PATH` | `/run/secrets/cs_password` |
| `cobalt_strike.verify_ssl` | `CS_MCP_VERIFY_SSL` | `false` |
| `cobalt_strike.token_duration_ms` | `CS_MCP_TOKEN_DURATION_MS` | `86400000` |
| `limits.session_idle_timeout_seconds` | `CS_MCP_SESSION_IDLE_TIMEOUT_SECONDS` | `1800` |
| `limits.request_timeout_seconds` | `CS_MCP_REQUEST_TIMEOUT_SECONDS` | `30` |
| `limits.max_response_chars` | `CS_MCP_MAX_RESPONSE_CHARS` | `40000` |
| `limits.max_upload_bytes` | `CS_MCP_MAX_UPLOAD_BYTES` | `4000000` |
| `limits.output_wait_seconds` | `CS_MCP_OUTPUT_WAIT_SECONDS` | `30` |
| `commands.default` | `CS_MCP_COMMANDS_DEFAULT` | `ask` |
| `commands.allow` | `CS_MCP_COMMANDS_ALLOW` | [] |
| `commands.ask` | `CS_MCP_COMMANDS_ASK` | [] |
| `commands.deny` | `CS_MCP_COMMANDS_DENY` | [] |
| `writes.default` | `CS_MCP_WRITES_DEFAULT` | `ask` |
| `writes.allow` | `CS_MCP_WRITES_ALLOW` | [] |
| `writes.ask` | `CS_MCP_WRITES_ASK` | [] |
| `writes.deny` | `CS_MCP_WRITES_DENY` | [] |
| `artifacts.directory` | `CS_MCP_ARTIFACTS_DIRECTORY` | `../server/rest-server/restapi/artifacts` |

`commands` rules govern `cs_execute_command` and also support `group:<glob>` rules against
command help groups. `writes` rules govern every other tool that changes team-server state,
including upload-link creation, listener and payload changes, deletions, resets, and
task-transcript publication, and accept tool-name globs. In both sections `deny` takes
priority over `ask` and `allow`. Each write prompt names the operation and its non-secret
targets, while credential values, notes, and listener configs are never shown. Approvals
are single-use and bound to the exact arguments.

3. Start the MCP server

```bash
uv sync --locked --no-dev
uv run --locked --no-dev cobaltstrike-mcp-server --config ./config.yml
```

### Operator Workstation

4. Add to your preferred client

You may need to port forward or allow 50051 from your client to the team server.

*Codex CLI*

```bash
codex mcp add cobaltstrike --url http://teamserver:50051/mcp
```

*Claude Code*

```bash
claude mcp add --transport http cobaltstrike http://teamserver:50051/mcp
```

5. Install the SpecterOps Skills marketplace (optional)

We recommend installing the [SpecterOps skills repo](https://github.com/SpecterOps/skills) and its Cobalt Strike operations plugin.

*Codex CLI*

```bash
codex plugin marketplace add SpecterOps/skills
```

*Claude Code*

```bash
/plugin marketplace add SpecterOps/skills
```

Once the marketplace is installed, make sure to enable the `c2-cobaltstrike` plugin.
