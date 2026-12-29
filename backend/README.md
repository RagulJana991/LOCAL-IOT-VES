# VES backend and dashboard

[Project overview](../README.md) · [Verification notes](../docs/verification.md) · [Server repository](https://github.com/RagulJana991/LOCAL-IOT-CLOUD)

FastAPI serves the [dashboard](app/modules/runtime/dashboard.html) and the API from one process. The [runtime manager](app/runtime/manager.py) coordinates sampling, device commands and cloud delivery. SQLAlchemy and SQLite store local configuration, queued events and command history.

## Choose a session

Complete the [Python setup](../README.md#run-the-printer-demo) first. Run the commands below in `backend/` with the virtual environment active. Use one session at a time on port 8090.

| Session | Command | State |
| --- | --- | --- |
| Try the printer | `python demo_printer.py` | Starts with a single stopped printer in a temporary database. Uses an in-memory secret store. |
| Keep a configuration | `python -m uvicorn app.main:app --host 127.0.0.1 --port 8090` | Defaults to `data/ves.db` under the repository root. Reads credentials through the OS keyring. |

The persistent session needs a working [keyring](app/core/security.py) when reading device credentials. If a headless machine reports `NoKeyringError`, use the isolated demo for local experiments. Configure an OS keyring before saving real connection profiles.

The [settings](app/core/config.py) read optional `VES_` variables from the environment or a repository-root `.env`. The [database startup code](app/database/session.py) creates tables and runs additive migrations. The built-in dashboard requires no separate frontend server.

## Inspect a running session

Open [the dashboard](http://127.0.0.1:8090/dashboard) or [interactive API docs](http://127.0.0.1:8090/docs). In the API docs, get the local `device_id` from the instances list. The cloud device ID is a separate field.

| Request | What to inspect |
| --- | --- |
| `GET /health` | API and SQLite status |
| `GET /api/v1/system/info` | Application version and catalogue counts |
| `GET /api/v1/protocols` | Check `implemented` and `operational` on each entry. The catalogue also lists planned adapters. |
| `GET /api/v1/runtime/instances` | Local devices, selected protocols and runtime state |
| `POST /api/v1/runtime/devices/{device_id}/modbus/poll-once` | Take one diagnostic reading across the mapped registers. |
| `GET /api/v1/runtime/devices/{device_id}/modbus` | Compare raw register values, decoded readings, error counts and machine status. |
| `GET /api/v1/runtime/devices/{device_id}/telemetry` | Check pending events, queue depth and generated count. |

The [runtime routes](app/modules/runtime/router.py) also support starting, pausing, resuming, stopping and restarting an instance. The [command handler](app/runtime/commands.py) records command outcomes and handles retries.

## Connect to LocalIoTCloud

Use the persistent session for these steps. A diagnostic poll needs neither an MQTT broker nor a cloud connection.

1. **Prepare PC1.** Use a test project with an active gateway and device on [LocalIoTCloud](https://github.com/RagulJana991/LOCAL-IOT-CLOUD). For the industrial example, configure a Modbus TCP profile and its sensor mappings. Keep credentials and certificates outside the repository.
2. **Identify the device on PC2.** Use the [connection API](app/modules/cloud_connection/router.py) or [CLI](app/cli.py) to create a server profile and authenticate an operator. Select **Load Cloud Devices** on the dashboard and verify the gateway and cloud device IDs. Store the device's own credentials for the selected transport.
3. **Check the profile.** With the device API key configured, choose **Sync Profile from PC1**. The [sync service](app/modules/runtime/service.py) calls the [server's profile endpoint](https://github.com/RagulJana991/LOCAL-IOT-CLOUD/blob/main/backend/app/modules/telemetry/api/telemetry_router.py) with `X-Device-Key`. Confirm the target host, unit ID, register addresses, types and scaling before polling.
4. **Check acquisition.** Use the in-process server for the virtual printer. For an authorised external test device, disable the virtual server and select its address. **Poll Now** checks read-only acquisition. If port 1502 is occupied, choose an unused local port and save the Modbus settings.
5. **Check delivery.** For MQTT, verify broker details and device credentials. Start the runtime, compare machine and transport status, then match a timestamp and sensor value with the server's [live or historical readings](https://github.com/RagulJana991/LOCAL-IOT-CLOUD/blob/main/frontend/README.md). Stop the runtime when the test is complete.

A profile sync loads register mappings for an existing device. The separate workflow for assigning a new server template, issuing credentials and activating that device still needs a two-computer check.

## Run the regression tests

```sh
python -m pytest -q
```

For the Modbus and delivery checks only, run the following command.

```sh
python -m pytest -q tests/test_phase5a_modbus.py tests/test_phase5a1_diagnostics.py tests/test_outbox_provenance_guard.py
```

Some tests open local TCP sockets. Test fixtures use temporary databases, mock cloud responses and test credentials. See the [verification notes](../docs/verification.md) for expected outcomes.
