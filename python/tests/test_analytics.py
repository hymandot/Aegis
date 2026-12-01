from __future__ import annotations

import contextlib
import itertools
import math
import os
import random
import tempfile
import unittest
from pathlib import Path
from typing import Any

from aegis.analytics import Baseline, Detector, connect, evaluate, process_batch
from aegis.simulator import records

NATIVE = Path(os.environ.get("AEGIS_TEST_SIMULATOR", "target/aegis-simulator"))


def sample(sequence: int, vibration: float = 1.0, energy: float | None = None) -> dict[str, int | float]:
    return {
        "sequence": sequence,
        "temperature": 30.0,
        "humidity": 50.0,
        "vibration": vibration,
        "voltage": 228.0,
        "current": 5.0,
        "energy": sequence if energy is None else energy,
    }


class FakeApi:
    def __init__(self) -> None:
        self.break_write = True
        self.writes: list[Any] = []

    def request(self, method: str, path: str, body: object = None) -> Any:
        if method == "GET":
            if "after=0" in path:
                return [{"id": 1, "device": "pump", "sample": sample(1)}]
            return []
        if self.break_write:
            raise ConnectionError("temporarily offline")
        self.writes.append(body)
        return None


class PredictiveTests(unittest.TestCase):
    def test_constant_noise_learns_stable_variance_property(self) -> None:
        rng = random.Random(9012)
        for _ in range(100):
            mean = rng.uniform(-100.0, 100.0)
            model = Baseline()
            for _ in range(250):
                model.learn(mean + rng.uniform(-0.035, 0.035))
            self.assertTrue(math.isfinite(model.variance) and model.variance >= 0.0)
            self.assertAlmostEqual(model.mean, mean, delta=0.01)

    def test_detector_warns_on_wear_and_detects_spikes_and_meter_reset(self) -> None:
        detector = Detector()
        for index in range(1, 21):
            self.assertFalse(detector.observe(sample(index))["anomalous"])
        self.assertTrue(detector.observe(sample(21, 10.0))["anomalous"])
        self.assertTrue(detector.observe(sample(22, energy=0))["anomalous"])
        warnings = [
            detector.observe(sample(index, 1 + (index - 22) * 0.08))["maintenance"]
            for index in range(23, 37)
        ]
        self.assertEqual(sum(warnings), 1)
        clone = Detector.decode(detector.encode())
        self.assertEqual(clone.observe(sample(37)), detector.observe(sample(37)))
        with self.assertRaises(ValueError):
            clone.observe(sample(37))

    def test_checkpoint_waits_for_durable_api_write(self) -> None:
        fake = FakeApi()
        with (
            tempfile.TemporaryDirectory() as directory,
            contextlib.closing(connect(Path(directory) / "state.sqlite3")) as storage,
        ):
            with self.assertRaises(ConnectionError):
                process_batch(fake, storage)
            self.assertEqual(storage.execute("SELECT position FROM checkpoint").fetchone()[0], 0)
            fake.break_write = False
            self.assertEqual(process_batch(fake, storage), 1)
            self.assertEqual(process_batch(fake, storage), 0)
            self.assertEqual(len(fake.writes), 1)
            self.assertEqual(storage.execute("SELECT position FROM checkpoint").fetchone()[0], 1)

    @unittest.skipUnless(NATIVE.is_file(), "set AEGIS_TEST_SIMULATOR to a compiled native simulator")
    def test_native_sequence_is_reproducible_and_energy_increases(self) -> None:
        first = list(records(NATIVE, 3, 10, 7))
        self.assertEqual(first, list(records(NATIVE, 3, 10, 7)))
        self.assertNotEqual(first, list(records(NATIVE, 3, 10, 8)))
        self.assertEqual(len(first), 30)
        for index in range(3):
            energy = [point["sample"]["energy"] for point in first[index::3]]
            self.assertTrue(all(a < b for a, b in itertools.pairwise(energy)))
        outcome = evaluate(NATIVE, 100, 100, 20262)
        self.assertGreater(outcome["f1"], 0.90)
        self.assertEqual(outcome["wearing_devices_warned"], 10)
