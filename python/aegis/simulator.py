from __future__ import annotations

import json
import subprocess
from collections.abc import Generator
from pathlib import Path
from typing import TypedDict


class Record(TypedDict):
    device: str
    anomaly: bool
    wear: bool
    sample: dict[str, int | float]


def records(executable: Path, devices: int, rounds: int, seed: int) -> Generator[Record, None, None]:
    arguments = [str(executable.resolve()), str(devices), str(rounds), str(seed)]
    with subprocess.Popen(arguments, stdout=subprocess.PIPE, text=True, encoding="utf-8") as process:
        if process.stdout is None:
            raise RuntimeError("could not read simulator output")
        try:
            for line in process.stdout:
                record: Record = json.loads(line)
                yield record
            if process.wait() != 0:
                raise RuntimeError("native simulator failed")
        finally:
            if process.poll() is None:
                process.terminate()
