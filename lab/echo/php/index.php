<?php

declare(strict_types=1);

$backend = 'php-native';
$taintKey = getenv('TAINT_KEY') ?: 'taint_key';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$rawUri = $_SERVER['REQUEST_URI'] ?? '/';
$path = explode('?', $rawUri, 2)[0];

function emit_json(int $status, array $payload, ?string $correlationId = null): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    if ($correlationId !== null && $correlationId !== '') {
        header('X-Correlation-ID: ' . $correlationId);
    }
    echo json_encode($payload, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}

if ($method === 'GET' && $path === '/health') {
    emit_json(200, ['status' => 'ok', 'backend' => $backend]);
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
$rawInput = file_get_contents('php://input');
$rawBytes = $rawInput === false ? '' : $rawInput;
$rawPreview = substr($rawBytes, 0, 512);

$bodyParsed = null;
$parseError = null;
$ctLower = strtolower($contentType);

if (str_contains($ctLower, 'json')) {
    if (trim($rawBytes) !== '') {
        $decoded = json_decode($rawBytes, true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            $parseError = 'json_decode: ' . json_last_error_msg();
        } else {
            $bodyParsed = $decoded;
        }
    }
} elseif (!empty($_POST)) {
    $bodyParsed = $_POST;
} elseif (str_contains($ctLower, 'application/x-www-form-urlencoded') && $rawBytes !== '') {
    parse_str($rawBytes, $parsedForm);
    $bodyParsed = $parsedForm;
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
        $content = ($tmp !== '' && is_readable($tmp)) ? (string) file_get_contents($tmp, false, null, 0, 512) : '';
        $files[] = [
            'field' => (string) $field,
            'filename' => (string) ($item['name'] ?? ''),
            'content_type' => (string) ($item['type'] ?? ''),
            'size' => (int) ($item['size'] ?? 0),
            'content_preview' => $content,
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
    // Path segments: /.../taint_key/<value> or /.../taint_key=<value>
    $segments = array_values(array_filter(explode('/', $path), static fn ($s) => $s !== ''));
    for ($i = 0, $n = count($segments); $i < $n; $i++) {
        $seg = rawurldecode($segments[$i]);
        if ($seg === $taintKey && $i + 1 < $n) {
            $taintLocations[] = 'path.' . $i;
            $taintValues[] = rawurldecode($segments[$i + 1]);
        } elseif (str_starts_with($seg, $taintKey . '=')) {
            $taintLocations[] = 'path.' . $i;
            $taintValues[] = substr($seg, strlen($taintKey) + 1);
        }
    }

    collect_taint($_GET, $taintKey, 'query', $taintLocations, $taintValues);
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
    'headers' => $headers,
    'query' => empty($_GET) ? new stdClass() : $_GET,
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
    'status' => $status,
    'parse_error' => $parseError,
    'taint_found' => $taintFound,
    'taint_values' => $taintValues,
], JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

file_put_contents('php://stdout', $logEntry . "\n");
emit_json($status, $response, $correlationId);
