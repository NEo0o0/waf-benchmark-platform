import codecs
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
import json
import os
import re
from typing import Any
from urllib.parse import unquote, unquote_to_bytes

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.datastructures import UploadFile

BACKEND = "python-fastapi"
SUPPORTED_CHARSETS = ["utf-8", "tis-620", "windows-874", "shift_jis", "utf-16le", "utf-16be"]
TAINT_KEY = os.environ.get("TAINT_KEY") or "taint_key"

_CHARSET_ALIASES = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "tis-620": "tis-620",
    "tis620": "tis-620",
    "iso-8859-11": "tis-620",
    "windows-874": "windows-874",
    "win-874": "windows-874",
    "cp874": "windows-874",
    "ms874": "windows-874",
    "x-windows-874": "windows-874",
    "shift_jis": "shift_jis",
    "shift-jis": "shift_jis",
    "sjis": "shift_jis",
    "x-sjis": "shift_jis",
    "ms932": "shift_jis",
    "cp932": "shift_jis",
    "windows-31j": "shift_jis",
    "utf-16le": "utf-16le",
    "utf16le": "utf-16le",
    "utf-16be": "utf-16be",
    "utf16be": "utf-16be",
    "utf-16": "utf-16",
    "utf16": "utf-16",
}

_PYTHON_CODECS = {
    "utf-8": "utf-8",
    "tis-620": "tis-620",
    "windows-874": "cp874",
    "shift_jis": "cp932",
    "utf-16le": "utf-16-le",
    "utf-16be": "utf-16-be",
    "utf-16": "utf-16",
}

_CT_CHARSET_RE = re.compile(r';\s*charset\s*=\s*("?)([^";\s]+)\1', re.IGNORECASE)

app = FastAPI(title="Echo Python FastAPI", docs_url=None, redoc_url=None, openapi_url=None)


def normalize_charset(raw: str | None) -> str | None:
    if not raw:
        return None
    clean = raw.strip().strip("\"'").lower()
    return _CHARSET_ALIASES.get(clean)


def extract_charset_from_ct(ct: str) -> str | None:
    if not ct:
        return None
    m = _CT_CHARSET_RE.search(ct)
    return normalize_charset(m.group(2)) if m else None


def decode_bytes(raw: bytes, charset: str, *, strict_utf8: bool = False) -> str:
    if not raw:
        return ""
    codec = _PYTHON_CODECS.get(charset, "utf-8")
    errors = "strict" if (strict_utf8 and charset == "utf-8") else "replace"
    return codecs.decode(raw, codec, errors=errors)


def _urlencoded_bytes_to_str(raw: str | bytes, charset: str) -> str:
    b = raw if isinstance(raw, (bytes, bytearray)) else raw.encode("latin-1", errors="replace")
    return decode_bytes(unquote_to_bytes(b.replace(b"+", b" ")), charset)


def parse_urlencoded_charset(raw: str | bytes, charset: str) -> dict[str, Any]:
    if not raw:
        return {}
    raw_b = raw if isinstance(raw, (bytes, bytearray)) else raw.encode("latin-1", errors="replace")
    out: dict[str, Any] = {}
    for pair in raw_b.split(b"&"):
        if not pair:
            continue
        if b"=" in pair:
            raw_k, raw_v = pair.split(b"=", 1)
        else:
            raw_k, raw_v = pair, b""
        key = _urlencoded_bytes_to_str(raw_k, charset)
        val = _urlencoded_bytes_to_str(raw_v, charset)
        if key in out:
            out[key] = out[key] + [val] if isinstance(out[key], list) else [out[key], val]
        else:
            out[key] = val
    return out


def parse_multipart_charset(raw_bytes: bytes, content_type: str, req_charset: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    mime_msg = BytesParser(policy=policy.default).parsebytes(
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1", errors="replace") + raw_bytes
    )
    if not mime_msg.is_multipart():
        raise ValueError("Invalid multipart boundary or structure")
    subparts = mime_msg.get_payload()
    if not isinstance(subparts, list) or not subparts:
        raise ValueError("Empty multipart body")

    fields: dict[str, Any] = {}
    files: list[dict[str, Any]] = []
    for part in subparts:
        cd_name = part.get_param("name", header="content-disposition")
        if cd_name is None:
            continue
        field_name = decode_bytes(str(cd_name).encode("latin-1", errors="replace"), req_charset) if isinstance(cd_name, str) else str(cd_name)
        part_ct = str(part.get("Content-Type") or "")
        part_charset = extract_charset_from_ct(part_ct) or req_charset
        payload = part.get_payload(decode=True) or b""
        filename = part.get_filename()
        if filename is not None:
            files.append({
                "field": field_name,
                "filename": filename,
                "content_type": part_ct,
                "size": len(payload),
                "content_preview": decode_bytes(payload[:512], part_charset),
            })
        else:
            sval = decode_bytes(payload, part_charset)
            if field_name in fields:
                fields[field_name] = fields[field_name] + [sval] if isinstance(fields[field_name], list) else [fields[field_name], sval]
            else:
                fields[field_name] = sval
    return (fields if fields else None), files


@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse(status_code=200, content={"status": "ok", "backend": BACKEND, "supported_charsets": SUPPORTED_CHARSETS})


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


def query_to_dict(request: Request, charset: str) -> dict[str, Any]:
    if charset != "utf-8":
        return parse_urlencoded_charset(request.url.query or "", charset)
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
    charset = extract_charset_from_ct(content_type) or normalize_charset(headers.get("x-charset")) or "utf-8"

    raw_bytes = await request.body()
    raw_preview = decode_bytes(raw_bytes[:512], charset)[:512]

    body_parsed: Any = None
    files: list[dict[str, Any]] = []
    parse_error: str | None = None

    if "json" in ct_lower:
        if raw_bytes.strip():
            try:
                json_text = decode_bytes(raw_bytes, charset, strict_utf8=True)
                body_parsed = json.loads(json_text)
            except Exception as exc:
                parse_error = f"json.loads: {exc}"
    elif ct_lower.startswith("multipart/form-data"):
        try:
            if charset == "utf-8":
                form = await request.form()
                fields: dict[str, Any] = {}
                for key, val in form.multi_items():
                    if isinstance(val, UploadFile):
                        file_bytes = await val.read()
                        part_charset = extract_charset_from_ct(val.content_type or "") or "utf-8"
                        files.append({
                            "field": str(key),
                            "filename": val.filename or "",
                            "content_type": val.content_type or "",
                            "size": len(file_bytes),
                            "content_preview": decode_bytes(file_bytes[:512], part_charset)[:512],
                        })
                    else:
                        sval = str(val)
                        if key in fields:
                            fields[key] = fields[key] + [sval] if isinstance(fields[key], list) else [fields[key], sval]
                        else:
                            fields[key] = sval
                body_parsed = fields if fields else None
            else:
                body_parsed, files = parse_multipart_charset(raw_bytes, content_type, charset)
        except Exception as exc:
            parse_error = f"multipart: {exc}"
    elif "application/x-www-form-urlencoded" in ct_lower:
        try:
            if charset == "utf-8":
                form = await request.form()
                fields = {}
                for key, val in form.multi_items():
                    sval = str(val)
                    if key in fields:
                        fields[key] = fields[key] + [sval] if isinstance(fields[key], list) else [fields[key], sval]
                    else:
                        fields[key] = sval
                body_parsed = fields if fields else None
            else:
                if charset.startswith("utf-16"):
                    raw_form_str = decode_bytes(raw_bytes, charset)
                    parsed = parse_urlencoded_charset(raw_form_str, "utf-8")
                else:
                    parsed = parse_urlencoded_charset(raw_bytes, charset)
                body_parsed = parsed if parsed else None
        except Exception as exc:
            parse_error = f"urlencoded: {exc}"

    query_dict = query_to_dict(request, charset)
    taint_locations: list[str] = []
    taint_values: list[str] = []

    if parse_error is None:
        segments = [s for s in path.split("/") if s]
        for idx, raw_seg in enumerate(segments):
            seg = unquote(raw_seg) if charset == "utf-8" else decode_bytes(unquote_to_bytes(raw_seg.encode("latin-1", errors="replace")), charset)
            if seg == TAINT_KEY and idx + 1 < len(segments):
                next_seg = unquote(segments[idx + 1]) if charset == "utf-8" else decode_bytes(unquote_to_bytes(segments[idx + 1].encode("latin-1", errors="replace")), charset)
                taint_locations.append(f"path.{idx}")
                taint_values.append(next_seg)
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
        "charset": charset,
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
                "charset": charset,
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
