import json
from pathlib import Path
from typing import Any, Dict


def write_json_report(report: Dict[str, Any], output_path: str) -> None:
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w") as f:
        json.dump(report, f, indent=2)
