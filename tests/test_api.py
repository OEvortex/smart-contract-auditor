"""Tests for the FastAPI app."""

import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from chainaudit.api import app


@pytest.fixture
def client():
    return TestClient(app)


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"ok": True}


def test_scan_sol_rejects_non_sol(client):
    r = client.post("/scan", files={"file": ("x.txt", b"hello", "text/plain")})
    assert r.status_code == 400


def test_scan_sol_empty_rejected(client):
    r = client.post("/scan", files={"file": ("x.sol", b"", "text/plain")})
    assert r.status_code == 400


def test_scan_zip_no_contracts(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.md", "hi")
    r = client.post("/scan/zip", files={"file": ("a.zip", buf.getvalue(), "application/zip")})
    assert r.status_code == 400
