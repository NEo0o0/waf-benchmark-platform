import json
import os
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.datastructures import UploadFile

BACKEND = "python-fastapi"
TAINT_KEY = os.environ.get("TAINT_KEY") or "taint_key"

app = FastAPI(title="Echo Python FastAPI", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse(status_code=200, content={"status": "ok", "backend": BACKEND})


def collect_taint(node: Any, target_key: str, prefix: str, locations: list[str], values: list[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            loc = f"{prefix}.{k}"
            if str(k) == target_key:
                if isinstance(v, list):
                    for item in v:
                        locations.append(loc)
                        values.append(json.dumps(item, ensure_ascii=False) if isinstance(item, (dict, list)) else str(item))
                elif isinstance(v, dict):
                    locations.append(loc)
                    values.append(json.dumps(v, ensure_ascii=False))
                else:
                    locations.append(loc)
                    values.append(str(v))
            elif isinstance(v, (dict, list)):
                collect_taint(v, target_key, loc, locations, values)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            collect_taint(item, target_key, f"{prefix}.{idx}", locations, values)


def query_to_dict(request: Request) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in request.query_params.multi_items():
        if k in out:
            out[k] = out[k] + [v] if isinstance(out[k], list) else [out[k], v]
        else:
            out[k] = v
    return out


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def echo_all(request: Request) -> JSONResponse:
    headers = {k.lower(): v for k, v in request.headers.items()}
    correlation_id = headers.get("x-correlation-id") or None
    path = request.url.path or "/"
    content_type = headers.get("content-type", "")
    ct_lower = content_type.lower()

    raw_bytes = await request.body()
    raw_preview = raw_bytes[:512].decode("utf-8", errors="replace")

    body_parsed: Any = None
    files: list[dict[str, Any]] = []
    parse_error: str | None = None

    if "json" in ct_lower:
        if raw_bytes.strip():
            try:
                body_parsed = json.loads(raw_bytes.decode("utf-8", errors="strict"))
            except Exception as exc:
                parse_error = f"json.loads: {exc}"
    elif ct_lower.startswith("multipart/form-data") or "application/x-www-form-urlencoded" in ct_lower:
        try:
            form = await request.form()
            fields: dict[str, Any] = {}
            for key, val in form.multi_items():
                if isinstance(val, UploadFile):
                    file_bytes = await val.read()
                    files.append({
                        "field": str(key),
                        "filename": val.filename or "",
                        "content_type": val.content_type or "",
                        "size": len(file_bytes),
                        "content_preview": file_bytes[:512].decode("utf-8", errors="replace"),
                    })
                else:
                    sval = str(val)
                    if key in fields:
                        fields[key] = fields[key] + [sval] if isinstance(fields[key], list) else [fields[key], sval]
                    else:
                        fields[key] = sval
            body_parsed = fields if fields else None
        except Exception as exc:
            parse_error = f"form: {exc}"

    query_dict = query_to_dict(request)
    taint_locations: list[str] = []
    taint_values: list[str] = []

    if parse_error is None:
        segments = [s for s in path.split("/") if s]
        for idx, raw_seg in enumerate(segments):
            seg = unquote(raw_seg)
            if seg == TAINT_KEY and idx + 1 < len(segments):
                taint_locations.append(f"path.{idx}")
                taint_values.append(unquote(segments[idx + 1]))
            elif seg.startswith(f"{TAINT_KEY}="):
                taint_locations.append(f"path.{idx}")
                taint_values.append(seg[len(TAINT_KEY) + 1 :])

        collect_taint(query_dict, TAINT_KEY, "query", taint_locations, taint_values)
        collect_taint(headers, TAINT_KEY.lower(), "headers", taint_locations, taint_values)
        if body_parsed is not None:
            collect_taint(body_parsed, TAINT_KEY, "body_parsed", taint_locations, taint_values)
        for idx, file_item in enumerate(files):
            if file_item["field"] == TAINT_KEY:
                taint_locations.append(f"files.{idx}.content_preview")
                taint_values.append(file_item["content_preview"])

    status = 400 if parse_error is not None else 200
    taint_found = parse_error is None and len(taint_values) > 0

    payload = {
        "backend": BACKEND,
        "correlation_id": correlation_id,
        "method": request.method,
        "path": path,
        "content_type": content_type,
        "headers": headers,
        "query": query_dict,
        "body_parsed": None if parse_error is not None else body_parsed,
        "files": files,
        "parse_error": parse_error,
        "raw_body_preview": raw_preview,
        "taint": {
            "key": TAINT_KEY,
            "found": taint_found,
            "locations": taint_locations,
            "values": taint_values,
        },
    }

    print(
        json.dumps(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "backend": BACKEND,
                "correlation_id": correlation_id,
                "method": request.method,
                "path": path,
                "status": status,
                "parse_error": parse_error,
                "taint_found": taint_found,
                "taint_values": taint_values,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )

    resp_headers = {"X-Correlation-ID": correlation_id} if correlation_id else {}
    return JSONResponse(status_code=status, content=payload, headers=resp_headers)
