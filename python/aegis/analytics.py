from __future__ import annotations

import json
import math
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol, TypedDict

from .protocol import Api, ApiError
from .simulator import records

SENSORS = {"temperature": 0.18, "humidity": 0.25, "vibration": 0.034, "voltage": 0.5, "current": 0.06}


@dataclass
class Baseline:
    count: int = 0
    mean: float = 0.0
    variance: float = 0.0

    def learn(self, value: float) -> None:
        self.count += 1
        weight = 1.0 / min(self.count, 100)
        delta = value - self.mean
        self.mean += weight * delta
        self.variance = (1 - weight) * (self.variance + weight * delta * delta)

    def score(self, value: float, floor: float) -> float:
        return abs(value - self.mean) / max(floor, math.sqrt(max(0.0, self.variance)))


class Decision(TypedDict):
    score: float
    anomalous: bool
    maintenance: bool


@dataclass
class Detector:
    stats: dict[str, Baseline] = field(default_factory=lambda: {name: Baseline() for name in SENSORS})
    vibration: list[tuple[int, float]] = field(default_factory=list)
    warning: bool = False
    last_sequence: int = 0
    last_energy: float | None = None

    def observe(self, sample: dict[str, int | float]) -> Decision:
        sequence = int(sample["sequence"])
        if sequence <= self.last_sequence:
            raise ValueError("analysis observations must be ordered per device")
        energy = float(sample["energy"])
        meter_reset = self.last_energy is not None and energy + 0.01 < self.last_energy
        self.last_energy = energy
        if self.last_sequence and sequence - self.last_sequence > 8:
            self.vibration.clear()
            self.warning = False
        self.last_sequence = sequence
        values = {name: float(sample[name]) for name in SENSORS}
        trained = self.stats["vibration"].count >= 20
        scores = (
            {name: self.stats[name].score(value, SENSORS[name]) for name, value in values.items()}
            if trained
            else {}
        )
        score = max(max(scores.values(), default=0.0), 5.0 if meter_reset else 0.0)
        anomalous = score >= 4.0
        for name, value in values.items():
            if scores.get(name, 0.0) < 3.0:
                self.stats[name].learn(value)
        vibration = values["vibration"]
        baseline = self.stats["vibration"].mean
        if not trained or vibration <= baseline + 2.5:
            self.vibration.append((sequence, vibration))
            self.vibration = self.vibration[-8:]
        if len(self.vibration) == 8:
            mean_x = sum(index for index, _ in self.vibration) / 8
            mean_y = sum(value for _, value in self.vibration) / 8
            variance = sum((index - mean_x) ** 2 for index, _ in self.vibration)
            slope = sum((index - mean_x) * (value - mean_y) for index, value in self.vibration) / variance
            rising = trained and slope > 0.037 and vibration > baseline + 0.20
        else:
            rising = False
        maintenance = rising and not self.warning
        if rising or vibration <= baseline + 0.10:
            self.warning = rising
        return {
            "score": round(min(score, 1_000_000.0), 5),
            "anomalous": anomalous,
            "maintenance": maintenance,
        }

    def encode(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), allow_nan=False)

    @classmethod
    def decode(cls, raw: str) -> Detector:
        value = json.loads(raw)
        value["stats"] = {key: Baseline(**stat) for key, stat in value["stats"].items()}
        value["vibration"] = [tuple(item) for item in value["vibration"]]
        return cls(**value)


class AnalyticsApi(Protocol):
    def request(self, method: str, path: str, body: object = None) -> Any: ...


def process_batch(api: AnalyticsApi, storage: sqlite3.Connection) -> int:
    cursor = storage.execute("SELECT position FROM checkpoint WHERE id=1").fetchone()[0]
    observations = api.request("GET", f"/api/v1/telemetry?after={cursor}&limit=128")
    if not observations:
        return 0
    models: dict[str, Detector] = {}
    decisions = []
    for observation in observations:
        device = observation["device"]
        if device not in models:
            stored = storage.execute("SELECT body FROM models WHERE device=?", (device,)).fetchone()
            models[device] = Detector.decode(stored[0]) if stored else Detector()
        decision = models[device].observe(observation["sample"])
        decisions.append({"row_id": observation["id"], **decision})
    api.request("PUT", "/api/v1/analysis", decisions)
    with storage:
        storage.executemany(
            "INSERT INTO models(device, body) VALUES(?,?) ON CONFLICT(device) DO UPDATE SET body=excluded.body",
            [(key, model.encode()) for key, model in models.items()],
        )
        storage.execute("UPDATE checkpoint SET position=? WHERE id=1", (observations[-1]["id"],))
    return len(observations)


def connect(path: Path) -> sqlite3.Connection:
    storage = sqlite3.connect(path)
    storage.executescript(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA cache_size=-4096; PRAGMA max_page_count=32768; CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY CHECK(id=1), position INTEGER NOT NULL); INSERT OR IGNORE INTO checkpoint VALUES(1,0); CREATE TABLE IF NOT EXISTS models (device TEXT PRIMARY KEY, body TEXT NOT NULL);"
    )
    return storage


def worker(api: Api, state: Path, once: bool = False) -> int:
    processed = 0
    storage = connect(state)
    try:
        while True:
            try:
                amount = process_batch(api, storage)
            except ApiError as error:
                if once or error.status not in (429, 500, 503):
                    raise
                time.sleep(1)
                continue
            except OSError:
                if once:
                    raise
                time.sleep(1)
                continue
            processed += amount
            if not amount:
                if once:
                    return processed
                time.sleep(0.35)
    finally:
        storage.close()


def evaluate(executable: Path, devices: int, rounds: int, seed: int) -> dict[str, int | float]:
    models: dict[str, Detector] = {}
    confusion = {"true_positive": 0, "false_positive": 0, "true_negative": 0, "false_negative": 0}
    wear_devices: set[str] = set()
    predicted: dict[str, int] = {}
    false_maintenance = 0
    for record in records(executable, devices, rounds, seed):
        device = record["device"]
        if device not in models:
            models[device] = Detector()
        decision = models[device].observe(record["sample"])
        correct = decision["anomalous"] == record["anomaly"]
        confusion[
            ("true_" if correct else "false_") + ("positive" if decision["anomalous"] else "negative")
        ] += 1
        if record["wear"]:
            wear_devices.add(device)
        if decision["maintenance"] and not record["wear"]:
            false_maintenance += 1
        if decision["maintenance"] and record["wear"]:
            predicted.setdefault(device, int(record["sample"]["sequence"]))
    tp, fp, tn, fn = confusion.values()
    return {
        **confusion,
        "precision": tp / max(1, tp + fp),
        "recall": tp / max(1, tp + fn),
        "accuracy": (tp + tn) / max(1, tp + fp + tn + fn),
        "f1": 2 * tp / max(1, 2 * tp + fp + fn),
        "wearing_devices": len(wear_devices),
        "wearing_devices_warned": len(predicted),
        "false_maintenance_warnings": false_maintenance,
        "mean_rounds_before_round_60": sum(60 - turn for turn in predicted.values())
        / max(1, len(predicted)),
        "seed": seed,
        "rounds": rounds,
        "devices": devices,
    }
