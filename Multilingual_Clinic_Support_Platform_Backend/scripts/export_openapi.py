"""Write the OpenAPI document to a file (for frontend client generation / CI).

Usage:
    python -m scripts.export_openapi                 # -> openapi.json
    python -m scripts.export_openapi docs/openapi.json
"""
import json
import sys
from pathlib import Path

from app.main import app


def main() -> None:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "openapi.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(app.openapi(), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {target} ({len(app.openapi()['paths'])} paths)")


if __name__ == "__main__":
    main()
