'use strict';

const express = require('express');
const Busboy = require('busboy');
const iconv = require('iconv-lite');

const BACKEND = 'nodejs-express';
const SUPPORTED_CHARSETS = ['utf-8', 'tis-620', 'windows-874', 'shift_jis', 'utf-16le', 'utf-16be'];
const TAINT_KEY = process.env.TAINT_KEY || 'taint_key';
const PORT = Number(process.env.PORT || 8080);

const app = express();
app.disable('x-powered-by');

function normalizeCharset(raw) {
  if (!raw) return null;
  const clean = String(raw).trim().replace(/^["']|["']$/g, '').toLowerCase();
  const map = {
    'utf-8': 'utf-8',
    'utf8': 'utf-8',
    'tis-620': 'tis-620',
    'tis620': 'tis-620',
    'iso-8859-11': 'tis-620',
    'windows-874': 'windows-874',
    'win-874': 'windows-874',
    'cp874': 'windows-874',
    'ms874': 'windows-874',
    'x-windows-874': 'windows-874',
    'shift_jis': 'shift_jis',
    'shift-jis': 'shift_jis',
    'sjis': 'shift_jis',
    'x-sjis': 'shift_jis',
    'ms932': 'shift_jis',
    'cp932': 'shift_jis',
    'windows-31j': 'shift_jis',
    'utf-16le': 'utf-16le',
    'utf16le': 'utf-16le',
    'utf-16be': 'utf-16be',
    'utf16be': 'utf-16be',
    'utf-16': 'utf-16',
    'utf16': 'utf-16',
  };
  return map[clean] || null;
}

function extractCharsetFromCt(ct) {
  if (!ct) return null;
  const match = String(ct).match(/;\s*charset\s*=\s*("?)([^";\s]+)\1/i);
  return match ? normalizeCharset(match[2]) : null;
}

function detectCharset(req) {
  return (
    extractCharsetFromCt(req.headers['content-type']) ||
    normalizeCharset(req.headers['x-charset']) ||
    'utf-8'
  );
}

function decodeBuffer(buf, charset) {
  if (!buf || buf.length === 0) return '';
  if (!charset || charset === 'utf-8') return buf.toString('utf8');
  if (iconv.encodingExists(charset)) {
    return iconv.decode(buf, charset);
  }
  return buf.toString('utf8');
}

function percentDecodeToBuffer(str) {
  const s = String(str).replace(/\+/g, ' ');
  const bytes = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '%' && i + 2 < s.length && /^[0-9a-fA-F]{2}$/.test(s.slice(i + 1, i + 3))) {
      bytes.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const code = s.charCodeAt(i);
      if (code < 256) {
        bytes.push(code);
      } else {
        for (const b of Buffer.from(s[i], 'utf8')) bytes.push(b);
      }
    }
  }
  return Buffer.from(bytes);
}

function parseUrlencodedCharset(rawStr, charset) {
  if (!rawStr) return {};
  const out = {};
  for (const pair of rawStr.split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    const rawKey = eq >= 0 ? pair.slice(0, eq) : pair;
    const rawVal = eq >= 0 ? pair.slice(eq + 1) : '';
    const key = decodeBuffer(percentDecodeToBuffer(rawKey), charset);
    const val = decodeBuffer(percentDecodeToBuffer(rawVal), charset);
    if (Object.prototype.hasOwnProperty.call(out, key)) {
      out[key] = Array.isArray(out[key]) ? [...out[key], val] : [out[key], val];
    } else {
      out[key] = val;
    }
  }
  return out;
}

app.get('/health', (_req, res) => {
  res.status(200).json({ status: 'ok', backend: BACKEND, supported_charsets: SUPPORTED_CHARSETS });
});

const captureRaw = (req, _res, buf) => {
  req.rawBody = buf;
};

const utf8Json = express.json({ type: ['application/json', 'application/*+json'], verify: captureRaw });
const utf8Urlencoded = express.urlencoded({ extended: true, verify: captureRaw });

function readRawBody(req, callback) {
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
    const buf = Buffer.concat(chunks);
    req.rawBody = buf;
    callback(null, buf);
  });
  req.on('error', (err) => callback(err));
}

app.use((req, res, next) => {
  const charset = detectCharset(req);
  req.detectedCharset = charset;
  const ct = (req.headers['content-type'] || '').toLowerCase();

  if (charset === 'utf-8') {
    if (ct.includes('json')) return utf8Json(req, res, next);
    if (ct.includes('x-www-form-urlencoded')) return utf8Urlencoded(req, res, next);
    return next();
  }

  if (ct.includes('json')) {
    return readRawBody(req, (err, buf) => {
      if (err) return next(err);
      if (!buf || buf.length === 0) return next();
      const text = decodeBuffer(buf, charset).trim();
      if (!text) return next();
      try {
        req.body = JSON.parse(text);
        return next();
      } catch (parseErr) {
        parseErr.status = 400;
        return next(parseErr);
      }
    });
  }

  if (ct.includes('x-www-form-urlencoded')) {
    return readRawBody(req, (err, buf) => {
      if (err) return next(err);
      if (!buf || buf.length === 0) return next();
      try {
        const rawStr = charset.startsWith('utf-16') ? decodeBuffer(buf, charset) : buf.toString('latin1');
        const parsed = charset.startsWith('utf-16')
          ? parseUrlencodedCharset(rawStr, 'utf-8')
          : parseUrlencodedCharset(rawStr, charset);
        req.body = Object.keys(parsed).length > 0 ? parsed : null;
        return next();
      } catch (parseErr) {
        parseErr.status = 400;
        return next(parseErr);
      }
    });
  }

  return next();
});

app.use((req, res, next) => {
  const ct = (req.headers['content-type'] || '').toLowerCase();
  if (!ct.startsWith('multipart/form-data')) {
    return next();
  }

  const reqCharset = req.detectedCharset || 'utf-8';
  const fields = {};
  const files = [];
  const rawChunks = [];
  let rawLen = 0;

  req.on('data', (chunk) => {
    if (rawLen < 512) {
      const slice = chunk.subarray(0, 512 - rawLen);
      rawChunks.push(slice);
      rawLen += slice.length;
    }
  });

  let settled = false;
  const fail = (err) => {
    if (settled) return;
    settled = true;
    req.rawBody = Buffer.concat(rawChunks);
    err.status = 400;
    next(err);
  };

  let bb;
  try {
    bb = Busboy({ headers: req.headers, defCharset: 'latin1' });
  } catch (err) {
    return fail(err);
  }

  bb.on('field', (name, val, info) => {
    const partCharset = extractCharsetFromCt(info && info.mimeType) || reqCharset;
    const decodedName = decodeBuffer(Buffer.from(String(name), 'latin1'), reqCharset);
    const decodedVal = decodeBuffer(Buffer.from(String(val), 'latin1'), partCharset);
    if (Object.prototype.hasOwnProperty.call(fields, decodedName)) {
      fields[decodedName] = Array.isArray(fields[decodedName])
        ? [...fields[decodedName], decodedVal]
        : [fields[decodedName], decodedVal];
    } else {
      fields[decodedName] = decodedVal;
    }
  });

  bb.on('file', (field, stream, info) => {
    const chunks = [];
    let total = 0;
    stream.on('data', (chunk) => {
      total += chunk.length;
      if (chunks.reduce((acc, c) => acc + c.length, 0) < 512) {
        chunks.push(chunk);
      }
    });
    stream.on('end', () => {
      const fileMime = (info && info.mimeType) || '';
      const fileCharset = extractCharsetFromCt(fileMime) || reqCharset;
      files.push({
        field: decodeBuffer(Buffer.from(String(field), 'latin1'), reqCharset),
        filename: decodeBuffer(Buffer.from(String((info && info.filename) || ''), 'latin1'), reqCharset),
        content_type: fileMime,
        size: total,
        content_preview: decodeBuffer(Buffer.concat(chunks), fileCharset).slice(0, 512),
      });
    });
  });

  bb.on('error', fail);
  bb.on('close', () => {
    if (settled) return;
    settled = true;
    req.rawBody = Buffer.concat(rawChunks);
    req.body = Object.keys(fields).length > 0 ? fields : null;
    req.parsedFiles = files;
    next();
  });

  req.pipe(bb);
});

app.use((req, _res, next) => {
  if (req.rawBody !== undefined || req.readableEnded) {
    return next();
  }
  const ct = (req.headers['content-type'] || '').toLowerCase();
  if (ct.includes('json') || ct.includes('x-www-form-urlencoded') || ct.startsWith('multipart/form-data')) {
    return next();
  }
  const chunks = [];
  let len = 0;
  req.on('data', (chunk) => {
    if (len < 512) {
      const slice = chunk.subarray(0, 512 - len);
      chunks.push(slice);
      len += slice.length;
    }
  });
  req.on('end', () => {
    req.rawBody = Buffer.concat(chunks);
    next();
  });
  req.on('error', next);
});

function normalizeHeaders(rawHeaders) {
  const out = {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

function collectTaint(node, targetKey, prefix, locations, values) {
  if (node === null || typeof node !== 'object') return;
  for (const [k, v] of Object.entries(node)) {
    const loc = `${prefix}.${k}`;
    if (k === targetKey) {
      if (Array.isArray(v)) {
        for (const item of v) {
          locations.push(loc);
          values.push(typeof item === 'object' && item !== null ? JSON.stringify(item) : String(item));
        }
      } else if (v !== null && typeof v === 'object') {
        locations.push(loc);
        values.push(JSON.stringify(v));
      } else {
        locations.push(loc);
        values.push(String(v));
      }
    } else if (v !== null && typeof v === 'object') {
      collectTaint(v, targetKey, loc, locations, values);
    }
  }
}

function safeDecode(seg, charset) {
  if (!charset || charset === 'utf-8') {
    try {
      return decodeURIComponent(seg);
    } catch {
      return seg;
    }
  }
  return decodeBuffer(percentDecodeToBuffer(seg), charset);
}

function buildEchoResponse(req, parseError = null) {
  const headers = normalizeHeaders(req.headers);
  const correlationId = headers['x-correlation-id'] || null;
  const rawUri = req.originalUrl || req.url || '/';
  const qIdx = rawUri.indexOf('?');
  const path = qIdx >= 0 ? rawUri.slice(0, qIdx) : rawUri;
  const rawQuery = qIdx >= 0 ? rawUri.slice(qIdx + 1) : '';
  const contentType = headers['content-type'] || '';
  const charset = req.detectedCharset || detectCharset(req);
  const rawPreview = req.rawBody ? decodeBuffer(req.rawBody.subarray(0, 512), charset).slice(0, 512) : '';
  const files = req.parsedFiles || [];
  const bodyParsed = parseError || req.body === undefined ? null : req.body;
  const query = charset === 'utf-8' ? (req.query || {}) : parseUrlencodedCharset(rawQuery, charset);

  const taintLocations = [];
  const taintValues = [];

  if (!parseError) {
    const segments = path.split('/').filter(Boolean);
    for (let i = 0; i < segments.length; i++) {
      const seg = safeDecode(segments[i], charset);
      if (seg === TAINT_KEY && i + 1 < segments.length) {
        taintLocations.push(`path.${i}`);
        taintValues.push(safeDecode(segments[i + 1], charset));
      } else if (seg.startsWith(`${TAINT_KEY}=`)) {
        taintLocations.push(`path.${i}`);
        taintValues.push(seg.slice(TAINT_KEY.length + 1));
      }
    }

    collectTaint(query, TAINT_KEY, 'query', taintLocations, taintValues);
    collectTaint(headers, TAINT_KEY.toLowerCase(), 'headers', taintLocations, taintValues);
    if (bodyParsed !== null) {
      collectTaint(bodyParsed, TAINT_KEY, 'body_parsed', taintLocations, taintValues);
    }
    files.forEach((file, idx) => {
      if (file.field === TAINT_KEY) {
        taintLocations.push(`files.${idx}.content_preview`);
        taintValues.push(file.content_preview);
      }
    });
  }

  const status = parseError ? 400 : 200;
  const taintFound = !parseError && taintValues.length > 0;

  return {
    status,
    correlationId,
    payload: {
      backend: BACKEND,
      correlation_id: correlationId,
      method: req.method,
      path,
      content_type: contentType,
      charset,
      headers,
      query,
      body_parsed: bodyParsed,
      files,
      parse_error: parseError,
      raw_body_preview: rawPreview,
      taint: {
        key: TAINT_KEY,
        found: taintFound,
        locations: taintLocations,
        values: taintValues,
      },
    },
  };
}

function sendAndLog(res, req, result) {
  if (result.correlationId) {
    res.setHeader('X-Correlation-ID', result.correlationId);
  }
  console.log(JSON.stringify({
    timestamp: new Date().toISOString(),
    backend: BACKEND,
    correlation_id: result.correlationId,
    method: req.method,
    path: result.payload.path,
    charset: result.payload.charset,
    status: result.status,
    parse_error: result.payload.parse_error,
    taint_found: result.payload.taint.found,
    taint_values: result.payload.taint.values,
  }));
  res.status(result.status).json(result.payload);
}

app.all('*', (req, res) => {
  sendAndLog(res, req, buildEchoResponse(req, null));
});

app.use((err, req, res, _next) => {
  const msg = err && err.message ? err.message : 'Body parse error';
  sendAndLog(res, req, buildEchoResponse(req, msg));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(JSON.stringify({ timestamp: new Date().toISOString(), backend: BACKEND, event: 'listening', port: PORT }));
});
