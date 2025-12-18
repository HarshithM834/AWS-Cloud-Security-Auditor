# This will define the data structure that is being outputted so every check returns consistent results

from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Any, Dict

@dataclass(frozen=True)
class Finding:
    service  : str
    region  : str
    resource_id  : str
    issue_code  : str
    severity  : str
    description  : str
    remediation  : str
    evidence  : Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["generated_at"] = datetime.utcnow().isoformat() + "Z"

        return d
    