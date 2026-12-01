import json
import os
import sys
import tempfile
from pathlib import Path

from aegis.benchmark import Gateway, available_port
from aegis.protocol import MqttDevice

with tempfile.TemporaryDirectory(prefix="aegis-browser-") as temporary:
    binary = Path(os.environ.get("AEGIS_TEST_GATEWAY", "target/debug/aegis-edge"))
    gateway = Gateway(binary, Path(temporary), "facility", available_port(), available_port())
    gateway.start()
    try:
        api = gateway.api()
        viewer = api.request("PUT", "/api/v1/principals/operator-view", {"role": "viewer"})["bearer"]
        api.request(
            "PUT",
            "/api/v1/rules",
            {
                "id": "heat",
                "metric": "temperature",
                "above": True,
                "threshold": 35,
                "cooldown_ms": 1000,
                "enabled": True,
            },
        )
        for name, label in (("motor", "Induction Motor"), ("pump", "Cooling Pump")):
            token = api.request(
                "POST", "/api/v1/devices", {"id": name, "label": label, "target": "simulator"}
            )["token"]
            with MqttDevice("127.0.0.1", gateway.mqtt_port, name, token) as device:
                for sequence in range(1, 5):
                    device.publish(
                        {
                            "sequence": sequence,
                            "timestamp_ms": 1735689601000 + sequence * 1000,
                            "temperature": 35.0 + sequence,
                            "humidity": 50.0,
                            "vibration": 0.1 * sequence,
                            "voltage": 228.0,
                            "current": 3.25,
                            "energy": 0.25 * sequence,
                        }
                    )
        print(json.dumps({"url": api.origin, "token": viewer}), flush=True)
        sys.stdin.readline()
    finally:
        gateway.stop()
