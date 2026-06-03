"""Tests for the report writer."""

import json

from chainaudit.report import write_html, write_json


def test_json_and_html_round_trip(tmp_path):
    report = {
        "target": "<script>alert(1)</script>",
        "chain": "ethereum",
        "risk_score": 50,
        "findings": [
            {
                "title": "Reentrancy",
                "severity": "CRITICAL",
                "description": "<bad>",
                "fix": "use a guard",
            }
        ],
    }
    write_json(report, tmp_path / "r.json")
    write_html(report, tmp_path / "r.html")

    data = json.loads((tmp_path / "r.json").read_text())
    assert data["risk_score"] == 50

    html_doc = (tmp_path / "r.html").read_text()
    # User-supplied strings must be escaped, not rendered as HTML.
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;" in html_doc
    assert "&lt;bad&gt;" in html_doc
