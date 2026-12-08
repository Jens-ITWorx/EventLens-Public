import json
from pathlib import Path

from .models import NormalizedEvent


def load_demo() -> list[NormalizedEvent]:
    path = Path(__file__).resolve().parents[2] / "samples" / "demo-events.json"
    return [
        NormalizedEvent.model_validate(item)
        for item in json.loads(path.read_text(encoding="utf-8"))
    ]
