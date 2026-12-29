# LocalIoTCloud Virtual Edge Simulator

**Test an industrial IoT gateway with a virtual 3D printer and real Modbus TCP connections.**

[Run the printer demo](#run-the-printer-demo) · [How it works](#how-a-reading-travels) · [Test results](docs/verification.md) · [LocalIoTCloud server](https://github.com/RagulJana991/LOCAL-IOT-CLOUD)

The Virtual Edge Simulator (VES) lets you test what happens when a machine stops responding, a gateway loses its cloud connection or a queued reading has the wrong source. It runs on a laptop without a physical printer, PLC or cloud account.

![VES dashboard after one diagnostic poll showing the four raw registers, decoded measurements and zero errors](docs/modbus-poll.png)

*Local run with the printer idle. The nozzle register held 250. Applying its scale of 0.1 gives 25 °C. No telemetry was queued by the diagnostic.*

## Run the printer demo

Use Python 3.12. From the repository root, create a virtual environment and activate it.

**Windows PowerShell**

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux or macOS**

```sh
cd backend
python3 -m venv .venv
source .venv/bin/activate
```

**Install and start the demo**

```sh
python -m pip install -r requirements.txt
python demo_printer.py
```

1. Open [the local dashboard](http://127.0.0.1:8090/dashboard). The [demo launcher](backend/demo_printer.py) registers **Lab printer** and leaves continuous sampling stopped.
2. In section 5, select **Poll Now (FC03/FC04)**. VES starts a temporary Modbus server on the loopback interface, reads four sensors and releases the socket.
3. Look for **4 reads, 0 errors and SUCCESS** on the first poll. The machine then shows **DISCONNECTED** and the virtual server shows **STOPPED**. The last diagnostic succeeded and the temporary connection has closed.

Press Ctrl+C to exit. The demo uses a temporary SQLite database and in-memory credential storage. Keep real credentials out of this session. For persistent devices, see the [backend guide](backend/README.md).

## How a reading travels

In continuous operation, VES reads the machine and delivers measurements to the cloud independently. The gateway can stay connected to MQTT while the printer is offline.

```mermaid
flowchart TD
    A["Virtual printer"] --> B["Read-only Modbus TCP server"]
    B --> C["Gateway poller"]
    D["External Modbus equipment"] --> C
    C --> E["Decoded readings with source and event ID"]
    E --> F[("SQLite outbox")]
    F --> G{"Verified Modbus source?"}
    G -->|Yes| H["Cloud adapter"]
    G -->|No| I["Quarantine for inspection"]
    H --> J["LocalIoTCloud"]
```

This diagram follows a device configured for Modbus. Directly simulated devices have a separate path. **Poll Now** is a diagnostic and bypasses the delivery queue.

| Capability | Where to look |
| --- | --- |
| Simulate a print job, repeat it with a fixed seed or inject a thermal fault | [Printer model](backend/app/simulation/hardware_models/printer_3d.py) · [Dashboard](backend/app/modules/runtime/dashboard.html) |
| Read holding registers (FC03) and input registers (FC04) with scaling and byte ordering | [Modbus client](backend/app/protocols/modbus/client.py) · [Register codec](backend/app/protocols/modbus/codec.py) |
| Send readings through four cloud protocols | [MQTT](backend/app/protocols/mqtt/adapter.py) · [HTTPS](backend/app/protocols/http/adapter.py) · [WebSocket](backend/app/protocols/websocket/adapter.py) · [CoAP](backend/app/protocols/coap/adapter.py) |
| Buffer readings during an outage and check their source before delivery | [SQLite outbox](backend/app/runtime/outbox.py) · [Runtime manager](backend/app/runtime/manager.py) |
| Validate register mappings fetched from the server and keep the previous configuration on failure | [Profile service](backend/app/modules/runtime/service.py) · [Sample profile](backend/tests/fixtures/pc1_modbus_profile_sanitized.json) |

## What the tests demonstrate

**50 tests passed locally** on 28 December 2026. The suite includes real loopback Modbus sockets, simulated cloud responses and a mock MQTT broker.

One [queue regression test](backend/tests/test_outbox_provenance_guard.py) places 60 unverified records ahead of three verified Modbus readings. VES quarantines all 60, delivers the three verified readings in order to the test adapter and leaves the queue empty.

Run the suite from the activated environment in `backend/` with `python -m pytest -q`. See the [verification notes](docs/verification.md) for the measured results and the checks that still need a live server.

## Use VES with LocalIoTCloud

In the two-computer lab, [LocalIoTCloud](https://github.com/RagulJana991/LOCAL-IOT-CLOUD) runs on PC1. VES runs on PC2 as the gateway and simulated equipment. The [connection guide](backend/README.md#connect-to-localiotcloud) covers device identity, register profiles and delivery checks.

The [version file](VERSION) still reports `0.1.0`. The current source also includes Modbus diagnostics, device profile sync and checks on the origin of queued readings. See the [server development notes](https://github.com/RagulJana991/LOCAL-IOT-CLOUD/blob/main/docs/README.md#device-template-progress) for the separate work on template inheritance.
