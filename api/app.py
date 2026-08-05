"""FastAPI backend for the mcpscan web UI.

Wraps the existing scanner. Two endpoints mirror the two CLI modes:

    POST /api/scan/source   multipart upload of a server's files -> static scan
    POST /api/scan/live     a URL (+ optional token)            -> live scan

Both return the same JSON the CLI's --format json produces, plus a "mode" tag
so the frontend knows which shape it received.

Run it:  uvicorn api.app:app --reload --port 8000
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from mcpscan.core.registry import all_rules
from mcpscan.engine import NoServerFound, scan as run_scan
from mcpscan.live import (
    LiveScanError,
    fetch_tools,
    run_live_scan,
)
from mcpscan.live.report import to_dict as live_to_dict
from mcpscan.report.json_out import to_dict as source_to_dict

app = FastAPI(title="mcpscan API", version="0.1.0")

# The React dev server runs on a different origin; allow it to call us.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/rules")
def rules() -> dict:
    return {
        "rules": [
            {
                "id": e.meta.id,
                "title": e.meta.title,
                "severity": e.meta.severity.value,
                "owasp": e.meta.owasp,
                "cwe": e.meta.cwe,
            }
            for e in all_rules()
        ]
    }


def _safe_relpath(name: str) -> Path:
    """Reject path traversal in an uploaded file's relative path."""
    parts = [p for p in Path(name.replace("\\", "/")).parts if p not in ("", ".", "..")]
    if not parts:
        raise HTTPException(status_code=400, detail=f"bad filename: {name!r}")
    return Path(*parts)


@app.post("/api/scan/source")
async def scan_source(files: list[UploadFile] = File(...)) -> dict:
    """Save the uploaded server files to a temp dir and run the static scan."""
    if not files:
        raise HTTPException(status_code=400, detail="no files uploaded")

    with tempfile.TemporaryDirectory(prefix="mcpscan-") as tmp:
        root = Path(tmp)
        wrote_py = False
        for upload in files:
            rel = _safe_relpath(upload.filename or "unnamed")
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(await upload.read())
            if dest.suffix == ".py":
                wrote_py = True

        if not wrote_py:
            raise HTTPException(status_code=422, detail="No .py files in the upload.")

        try:
            report = run_scan(root)
        except NoServerFound:
            raise HTTPException(
                status_code=422,
                detail="No MCP server detected. The upload has no tools built on the MCP SDK.",
            )

        payload = source_to_dict(report)
        # The temp path is meaningless to the user; show what they uploaded.
        payload["target"] = "uploaded source"
        return {"mode": "source", **payload}


class LiveRequest(BaseModel):
    url: str
    token: str | None = None


@app.post("/api/scan/live")
def scan_live(req: LiveRequest) -> dict:
    """Connect to a live MCP endpoint and scan its advertised tool surface."""
    if not req.url.strip():
        raise HTTPException(status_code=400, detail="url is required")

    headers = {}
    if req.token:
        headers["Authorization"] = f"Bearer {req.token.strip()}"

    try:
        tools = fetch_tools(req.url.strip(), headers=headers)
    except LiveScanError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    if not tools:
        raise HTTPException(status_code=422, detail="No tools advertised by this endpoint.")

    report = run_live_scan(tools, target=req.url.strip())
    return {"mode": "live", **live_to_dict(report)}
