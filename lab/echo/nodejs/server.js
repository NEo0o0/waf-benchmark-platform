'use strict';

const express = require('express');
const Busboy = require('busboy');

const BACKEND = 'nodejs-express';
const TAINT_KEY = process.env.TAINT_KEY || 'taint_key';
const PORT = Number(process.env.PORT || 8080);

const app = express();
app.disable('x-powered-by');

app.get('/health', (_req, res) => {
  res.status(200).json({ status: 'ok', backend: BACKEND });
});

const captureRaw = (req, _res, buf) => {
  req.rawBody = buf;
};

app.use(express.json({ type: ['application/json', 'application/*+json'], verify: captureRaw }));
app.use(express.urlencoded({ extended: true, verify: captureRaw }));

app.use((req, res, next) => {
  const ct = (req.headers['content-type'] || '').toLowerCase();
  if (!ct.startsWith('multipart/form-data')) {
    return next();
  }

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
    bb = Busboy({ headers: req.headers });
  } catch (err) {
    return fail(err);
  }

  bb.on('field', (name, val) => {
    if (Object.prototype.hasOwnProperty.call(fields, name)) {
      fields[name] = Array.isArray(fields[name]) ? [...fields[name], val] : [fields[name], val];
    } else {
      fields[name] = val;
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
      files.push({
        field,
        filename: info.filename || '',
        content_type: info.mimeType || '',
        size: total,
        content_preview: Buffer.concat(chunks).toString('utf8').slice(0, 512),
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

function safeDecode(seg) {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

function buildEchoResponse(req, parseError = null) {
  const headers = normalizeHeaders(req.headers);
  const correlationId = headers['x-correlation-id'] || null;
  const rawUri = req.originalUrl || req.url || '/';
  const path = rawUri.split('?')[0];
  const contentType = headers['content-type'] || '';
  const rawPreview = req.rawBody ? req.rawBody.toString('utf8').slice(0, 512) : '';
  const files = req.parsedFiles || [];
  const bodyParsed = parseError || req.body === undefined ? null : req.body;

  const taintLocations = [];
  const taintValues = [];

  if (!parseError) {
    const segments = path.split('/').filter(Boolean);
    for (let i = 0; i < segments.length; i++) {
      const seg = safeDecode(segments[i]);
      if (seg === TAINT_KEY && i + 1 < segments.length) {
        taintLocations.push(`path.${i}`);
        taintValues.push(safeDecode(segments[i + 1]));
      } else if (seg.startsWith(`${TAINT_KEY}=`)) {
        taintLocations.push(`path.${i}`);
        taintValues.push(seg.slice(TAINT_KEY.length + 1));
      }
    }

    collectTaint(req.query, TAINT_KEY, 'query', taintLocations, taintValues);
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
      headers,
      query: req.query || {},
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
