"""FastAPI app for single-file and zip scans.

The app does not mutate sys.path at request time, does not call
os.chdir, and uses tempfile.TemporaryDirectory as a context manager
so temp dirs are always cleaned up — even on exception.
"""

from __future__ import annotations

import tempfile
import zipfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile

from . import scanner
from .report import write_html, write_json


app = FastAPI(title="ChainAudit API", version="2.0.0")


_MAX_SOL = 500 * 1024
_MAX_RS  = 500 * 1024
_MAX_ZIP = 5 * 1024 * 1024
_MAX_FILES_IN_ZIP = 20


@app.get("/health")
def health() -> dict:
    return {"ok": True}


@app.post("/scan")
async def scan_sol(file: UploadFile = File(...)) -> dict:
    name = file.filename or ""
    if not name.endswith(".sol"):
        raise HTTPException(400, "expected .sol file")
    data = await file.read()
    if not data:
        raise HTTPException(400, "empty file")
    if len(data) > _MAX_SOL:
        raise HTTPException(413, "file too large")

    with tempfile.TemporaryDirectory(prefix="ca-") as tmp:
        path = Path(tmp) / Path(name).name
        path.write_bytes(data)
        result = scanner.scan(path)
    result["file_name"] = name
    return result


@app.post("/scan/rust")
async def scan_rust(file: UploadFile = File(...)) -> dict:
    name = file.filename or ""
    if not name.endswith(".rs"):
        raise HTTPException(400, "expected .rs file")
    data = await file.read()
    if not data:
        raise HTTPException(400, "empty file")
    if len(data) > _MAX_RS:
        raise HTTPException(413, "file too large")

    with tempfile.TemporaryDirectory(prefix="ca-rs-") as tmp:
        path = Path(tmp) / Path(name).name
        path.write_bytes(data)
        result = scanner.scan(path)
    result["file_name"] = name
    return result


@app.post("/scan/zip")
async def scan_zip(file: UploadFile = File(...)) -> dict:
    name = file.filename or ""
    if not name.endswith(".zip"):
        raise HTTPException(400, "expected .zip file")
    data = await file.read()
    if not data:
        raise HTTPException(400, "empty zip")
    if len(data) > _MAX_ZIP:
        raise HTTPException(413, "zip too large")

    with tempfile.TemporaryDirectory(prefix="ca-zip-") as tmp:
        try:
            zf = zipfile.ZipFile(__import__("io").BytesIO(data))
        except zipfile.BadZipFile:
            raise HTTPException(400, "not a valid zip")

        names = [n for n in zf.namelist() if (n.endswith(".sol") or n.endswith(".rs"))
                 and not n.startswith(".") and "__MACOSX" not in n]
        if not names:
            raise HTTPException(400, "zip contains no .sol or .rs files")
        if len(names) > _MAX_FILES_IN_ZIP:
            raise HTTPException(413, f"too many files (max {_MAX_FILES_IN_ZIP})")

        results = []
        worst_risk = 0
        for n in names:
            base = Path(n).name
            target = Path(tmp) / base
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(n))
            r = scanner.scan(target)
            r["file_name"] = base
            results.append(r)
            if r.get("ok") and r.get("risk_score", 0) > worst_risk:
                worst_risk = r["risk_score"]

        return {
            "files":             results,
            "files_scanned":     len(results),
            "files_failed":      sum(1 for r in results if not r.get("ok")),
            "worst_risk_score":  worst_risk,
        }
