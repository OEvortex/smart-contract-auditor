"""Minimal JSON + HTML report writer.

The HTML template uses Jinja2 with autoescape on so user-supplied
contract names and finding descriptions cannot inject script tags.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape


_TEMPLATES = Path(__file__).resolve().parent / "templates"


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def write_json(report: dict, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, default=str))


def write_html(report: dict, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    safe = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "target":    html.escape(str(report.get("target", ""))),
        "chain":     html.escape(str(report.get("chain", "ethereum"))),
        "risk_score": int(report.get("risk_score", 0)),
        "findings": [
            {
                "title":       html.escape(str(f.get("title", ""))),
                "severity":    html.escape(str(f.get("severity", ""))),
                "description": html.escape(str(f.get("description", ""))),
                "fix":         html.escape(str(f.get("fix", ""))),
            }
            for f in report.get("findings", [])
        ],
    }
    template = _env().get_template("report.html.j2")
    out.write_text(template.render(safe))
