# What the simulator verifies

[Printer demo](../README.md#run-the-printer-demo) · [Backend setup](../backend/README.md) · [LocalIoTCloud](https://github.com/RagulJana991/LOCAL-IOT-CLOUD)

On 28 December 2026, **50 tests passed across 12 files** in a clean Python 3.12 environment on Linux. The focused Modbus, diagnostics and outbox run passed all 17 tests. The full run includes those 17. The test runner also reported a pytest-asyncio deprecation warning about the default fixture loop scope.

## Read a printer without publishing telemetry

The [demo](../backend/demo_printer.py) registers a stopped printer with a local Modbus TCP server. A browser check used **Poll Now** in the dashboard and inspected the result via the runtime API. The first poll returned four successful reads and zero errors. Continuous sampling stayed stopped, with zero generated events and zero pending events.

| Sensor | Function | Address | Raw value | Decoded value |
| --- | --- | ---: | ---: | ---: |
| Nozzle temperature | FC03 | 0 | 250 | 25 °C |
| Bed temperature | FC03 | 1 | 250 | 25 °C |
| Power | FC04 | 2 | 120 | 12 W |
| Print progress | FC04 | 3 | 0 | 0% |

[View the dashboard capture](modbus-poll.png)

These are the [default printer mappings](../backend/app/protocols/modbus/codec.py). The [sample PC1 profile](../backend/tests/fixtures/pc1_modbus_profile_sanitized.json) uses a different layout. Its four sensors occupy five registers because power is a 32-bit float spanning two registers. The diagnostics suite checks both decoding and configuration validation.

## Failure cases

| Scenario | Expected behaviour | Test |
| --- | --- | --- |
| The machine disconnects while MQTT stays online | VES records the machine failure separately and resumes polling after reconnection. | [Modbus TCP](../backend/tests/test_phase5a_modbus.py) |
| A profile contains overlapping register mappings | VES rejects the update and retains the previous configuration. | [Profile validation](../backend/tests/test_phase5a1_diagnostics.py) |
| A Modbus device has 60 unverified events ahead of three verified readings | The test adapter receives the three valid events in order. The other 60 are quarantined. | [Outbox checks](../backend/tests/test_outbox_provenance_guard.py) |
| A delivery attempt needs new credentials | VES retains the buffered reading and reuses its event ID on retry. | [Protocol contracts](../backend/tests/test_phase4_protocols.py) |

## Reproduce the results

After [installing the dependencies](../README.md#run-the-printer-demo), run these commands from `backend/`.

```sh
python -m pip check
python -m pytest -q
```

| Test files | Tests |
| --- | ---: |
| [Modbus TCP](../backend/tests/test_phase5a_modbus.py), [diagnostics](../backend/tests/test_phase5a1_diagnostics.py) and [outbox](../backend/tests/test_outbox_provenance_guard.py) | 17 |
| [Cloud sessions](../backend/tests/test_cloud_auth_refresh.py), [connection API](../backend/tests/test_cloud_connection_api.py) and [CLI](../backend/tests/test_cli.py) | 13 |
| [Printer and MQTT](../backend/tests/test_printer_and_mqtt.py), [protocol contracts](../backend/tests/test_phase4_protocols.py) and [adapter lifecycle and credential handling](../backend/tests/test_protocols_and_security.py) | 13 |
| [Database](../backend/tests/test_database_models.py), [runtime API](../backend/tests/test_runtime_and_api.py) and [demo isolation](../backend/tests/test_demo_printer.py) | 7 |
| **Total** | **50** |

The Modbus tests open real loopback TCP sockets. Cloud API responses and broker delivery are simulated. A live two-computer check would still need to confirm that a template applied on PC1 reaches PC2 and that a new reading appears in the server's history.
