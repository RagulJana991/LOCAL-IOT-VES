"""The dashboard demo should start offline, isolated from the user's database."""

import httpx

from demo_printer import create_demo


async def test_demo_registers_one_stopped_printer_in_isolated_database(tmp_path, monkeypatch):
    normal_db = tmp_path / "normal.db"
    demo_db = tmp_path / "printer.db"
    monkeypatch.setenv("VES_DATABASE_URL", f"sqlite+aiosqlite:///{normal_db.as_posix()}")
    app = create_demo(demo_db)

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://demo"
        ) as client:
            response = await client.get("/api/v1/runtime/instances")
            response.raise_for_status()
            (printer,) = response.json()
            assert printer["name"] == "Lab printer"
            assert printer["runtime_status"] == "STOPPED"
            assert printer["cloud_connection_id"] is None
            assert printer["outbox"]["queue_depth"] == 0
            profile = printer["modbus_profile"]
            assert profile["host"] == "127.0.0.1"
            assert profile["server_enabled"] and profile["read_only"]
            assert {row["sensor_code"] for row in profile["register_mappings"]} == {
                "NOZZLE_TEMP", "BED_TEMP", "POWER", "PRINT_PROGRESS"
            }

    assert demo_db.is_file()
    assert not normal_db.exists()
