<?php

declare(strict_types=1);

$backend = 'php-native';
$supportedCharsets = ['utf-8', 'tis-620', 'windows-874', 'shift_jis', 'utf-16le', 'utf-16be'];
$taintKey = getenv('TAINT_KEY') ?: 'taint_key';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$rawUri = $_SERVER['REQUEST_URI'] ?? '/';
$uriParts = explode('?', $rawUri, 2);
$path = $uriParts[0];
$rawQuery = $uriParts[1] ?? '';

function emit_json(int $status, array $payload, ?string $correlationId = null): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    if ($correlationId !== null && $correlationId !== '') {
        header('X-Correlation-ID: ' . $correlationId);
    }
    echo json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}

function normalize_charset(?string $raw): ?string
{
    if ($raw === null) {
        return null;
    }
    $clean = strtolower(trim($raw, " \t\n\r\0\x0B\"'"));
    return match ($clean) {
        'utf-8', 'utf8' => 'utf-8',
        'tis-620', 'tis620', 'iso-8859-11' => 'tis-620',
        'windows-874', 'win-874', 'cp874', 'ms874', 'x-windows-874' => 'windows-874',
        'shift_jis', 'shift-jis', 'sjis', 'x-sjis', 'ms932', 'cp932', 'windows-31j' => 'shift_jis',
        'utf-16le', 'utf16le' => 'utf-16le',
        'utf-16be', 'utf16be' => 'utf-16be',
        'utf-16', 'utf16' => 'utf-16',
        default => null,
    };
}

function extract_charset_from_ct(string $ct): ?string
{
    if (preg_match('/;\s*charset\s*=\s*("?)([^";\s]+)\1/i', $ct, $m)) {
        return normalize_charset($m[2]);
    }
    return null;
}

function iconv_name(string $charset): string
{
    return match ($charset) {
        'tis-620' => 'TIS-620',
        'windows-874' => 'WINDOWS-874',
        'shift_jis' => 'SHIFT_JIS',
        'utf-16le' => 'UTF-16LE',
        'utf-16be' => 'UTF-16BE',
        'utf-16' => 'UTF-16',
        default => 'UTF-8',
    };
}

function decode_bytes(string $bytes, string $charset): string
{
    if ($bytes === '' || $charset === 'utf-8') {
        return $bytes;
    }
    $converted = @iconv(iconv_name($charset), 'UTF-8//IGNORE', $bytes);
    return $converted === false ? $bytes : $converted;
}

function transcode_tree(mixed $node, string $charset): mixed
{
    if ($charset === 'utf-8') {
        return $node;
    }
    if (is_string($node)) {
        return decode_bytes($node, $charset);
    }
    if (is_array($node)) {
        $out = [];
        foreach ($node as $k => $v) {
            $newKey = is_string($k) ? decode_bytes($k, $charset) : $k;
            $out[$newKey] = transcode_tree($v, $charset);
        }
        return $out;
    }
    return $node;
}

function parse_urlencoded_charset(string $raw, string $charset): array
{
    if ($raw === '') {
        return [];
    }
    $out = [];
    foreach (explode('&', $raw) as $pair) {
        if ($pair === '') {
            continue;
        }
        $eqPos = strpos($pair, '=');
        $rawKey = $eqPos === false ? $pair : substr($pair, 0, $eqPos);
        $rawVal = $eqPos === false ? '' : substr($pair, $eqPos + 1);
        $key = decode_bytes(rawurldecode(str_replace('+', ' ', $rawKey)), $charset);
        $val = decode_bytes(rawurldecode(str_replace('+', ' ', $rawVal)), $charset);
        if (array_key_exists($key, $out)) {
            $out[$key] = is_array($out[$key]) ? [...$out[$key], $val] : [$out[$key], $val];
        } else {
            $out[$key] = $val;
        }
    }
    return $out;
}

if ($method === 'GET' && $path === '/health') {
    emit_json(200, ['status' => 'ok', 'backend' => $backend, 'supported_charsets' => $supportedCharsets]);
    exit;
}

$rawHeaders = function_exists('getallheaders') ? (getallheaders() ?: []) : [];
$headers = [];
foreach ($rawHeaders as $k => $v) {
    $headers[strtolower((string) $k)] = is_array($v) ? implode(', ', $v) : (string) $v;
}

$correlationId = $headers['x-correlation-id'] ?? null;
if ($correlationId === '') {
    $correlationId = null;
}

$contentType = $headers['content-type'] ?? '';
$charset = extract_charset_from_ct($contentType)
    ?? normalize_charset($headers['x-charset'] ?? null)
    ?? 'utf-8';

$rawInput = file_get_contents('php://input');
$rawBytes = $rawInput === false ? '' : $rawInput;
$rawPreview = decode_bytes(substr($rawBytes, 0, 512), $charset);

$query = $charset === 'utf-8' ? $_GET : parse_urlencoded_charset($rawQuery, $charset);

$bodyParsed = null;
$parseError = null;
$ctLower = strtolower($contentType);

if (str_contains($ctLower, 'json')) {
    if (trim($rawBytes) !== '') {
        $jsonText = $charset === 'utf-8' ? $rawBytes : decode_bytes($rawBytes, $charset);
        $decoded = json_decode($jsonText, true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            $parseError = 'json_decode: ' . json_last_error_msg();
        } else {
            $bodyParsed = $decoded;
        }
    }
} elseif (!empty($_POST)) {
    $bodyParsed = transcode_tree($_POST, $charset);
} elseif (str_contains($ctLower, 'application/x-www-form-urlencoded') && $rawBytes !== '') {
    if ($charset === 'utf-8') {
        parse_str($rawBytes, $parsedForm);
        $bodyParsed = $parsedForm;
    } else {
        $bodyParsed = parse_urlencoded_charset($rawBytes, $charset);
    }
}

$files = [];
foreach ($_FILES as $field => $info) {
    if (!is_array($info['name'])) {
        $items = [$info];
    } else {
        $items = [];
        foreach ($info['name'] as $idx => $name) {
            $items[] = [
                'name' => $name,
                'type' => $info['type'][$idx] ?? '',
                'tmp_name' => $info['tmp_name'][$idx] ?? '',
                'error' => $info['error'][$idx] ?? UPLOAD_ERR_NO_FILE,
                'size' => $info['size'][$idx] ?? 0,
            ];
        }
    }
    foreach ($items as $item) {
        if (($item['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            $parseError = $parseError ?? ('upload_error: ' . (string) $item['error']);
            continue;
        }
        $tmp = $item['tmp_name'] ?? '';
        $rawContent = ($tmp !== '' && is_readable($tmp)) ? (string) file_get_contents($tmp, false, null, 0, 512) : '';
        $fileMime = (string) ($item['type'] ?? '');
        $fileCharset = extract_charset_from_ct($fileMime) ?? $charset;
        $files[] = [
            'field' => decode_bytes((string) $field, $charset),
            'filename' => decode_bytes((string) ($item['name'] ?? ''), $charset),
            'content_type' => $fileMime,
            'size' => (int) ($item['size'] ?? 0),
            'content_preview' => decode_bytes($rawContent, $fileCharset),
        ];
    }
}

function collect_taint(mixed $node, string $taintKey, string $prefix, array &$locations, array &$values): void
{
    if (!is_array($node)) {
        return;
    }
    foreach ($node as $k => $v) {
        $loc = $prefix . '.' . (string) $k;
        if ((string) $k === $taintKey) {
            if (is_array($v)) {
                array_walk_recursive($v, static function ($leaf) use ($loc, &$locations, &$values): void {
                    $locations[] = $loc;
                    $values[] = (string) $leaf;
                });
            } else {
                $locations[] = $loc;
                $values[] = (string) $v;
            }
        } elseif (is_array($v)) {
            collect_taint($v, $taintKey, $loc, $locations, $values);
        }
    }
}

$taintLocations = [];
$taintValues = [];

if ($parseError === null) {
    $segments = array_values(array_filter(explode('/', $path), static fn ($s) => $s !== ''));
    for ($i = 0, $n = count($segments); $i < $n; $i++) {
        $seg = decode_bytes(rawurldecode($segments[$i]), $charset);
        if ($seg === $taintKey && $i + 1 < $n) {
            $taintLocations[] = 'path.' . $i;
            $taintValues[] = decode_bytes(rawurldecode($segments[$i + 1]), $charset);
        } elseif (str_starts_with($seg, $taintKey . '=')) {
            $taintLocations[] = 'path.' . $i;
            $taintValues[] = substr($seg, strlen($taintKey) + 1);
        }
    }

    collect_taint($query, $taintKey, 'query', $taintLocations, $taintValues);
    collect_taint($headers, strtolower($taintKey), 'headers', $taintLocations, $taintValues);
    if ($bodyParsed !== null) {
        collect_taint($bodyParsed, $taintKey, 'body_parsed', $taintLocations, $taintValues);
    }
    foreach ($files as $idx => $file) {
        if ($file['field'] === $taintKey) {
            $taintLocations[] = 'files.' . $idx . '.content_preview';
            $taintValues[] = $file['content_preview'];
        }
    }
}

$status = $parseError !== null ? 400 : 200;
$taintFound = $parseError === null && count($taintValues) > 0;

$response = [
    'backend' => $backend,
    'correlation_id' => $correlationId,
    'method' => $method,
    'path' => $path,
    'content_type' => $contentType,
    'charset' => $charset,
    'headers' => $headers,
    'query' => empty($query) ? new stdClass() : $query,
    'body_parsed' => $bodyParsed,
    'files' => $files,
    'parse_error' => $parseError,
    'raw_body_preview' => $rawPreview,
    'taint' => [
        'key' => $taintKey,
        'found' => $taintFound,
        'locations' => $taintLocations,
        'values' => $taintValues,
    ],
];

$logEntry = json_encode([
    'timestamp' => gmdate('c'),
    'backend' => $backend,
    'correlation_id' => $correlationId,
    'method' => $method,
    'path' => $path,
    'charset' => $charset,
    'status' => $status,
    'parse_error' => $parseError,
    'taint_found' => $taintFound,
    'taint_values' => $taintValues,
], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

file_put_contents('php://stdout', $logEntry . "\n");
emit_json($status, $response, $correlationId);
