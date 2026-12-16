package com.waflab.echo;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.Part;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@RestController
public class EchoController {

    private static final String BACKEND = "java-springboot";
    private static final List<String> SUPPORTED_CHARSETS = List.of(
        "utf-8", "tis-620", "windows-874", "shift_jis", "utf-16le", "utf-16be"
    );
    private static final Pattern CT_CHARSET_PATTERN = Pattern.compile(
        ";\\s*charset\\s*=\\s*(\"?)([^\"\\s;]+)\\1", Pattern.CASE_INSENSITIVE
    );

    private final String taintKey;
    private final ObjectMapper objectMapper;

    public EchoController(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        String envKey = System.getenv("TAINT_KEY");
        this.taintKey = (envKey != null && !envKey.isEmpty()) ? envKey : "taint_key";
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "ok");
        body.put("backend", BACKEND);
        body.put("supported_charsets", SUPPORTED_CHARSETS);
        return ResponseEntity.ok(body);
    }

    @RequestMapping("/**")
    public ResponseEntity<Map<String, Object>> echoAll(HttpServletRequest request) {
        Map<String, String> headers = extractHeaders(request);
        String correlationId = headers.get("x-correlation-id");
        if (correlationId != null && correlationId.isEmpty()) {
            correlationId = null;
        }

        String path = request.getRequestURI() != null ? request.getRequestURI() : "/";
        String contentType = headers.getOrDefault("content-type", "");
        String ctLower = contentType.toLowerCase(Locale.ROOT);
        String reqCharsetName = detectCharset(contentType, headers.get("x-charset"));
        Charset reqCharset = resolveJavaCharset(reqCharsetName);

        Map<String, List<String>> queryMulti = parseUrlencodedCharset(request.getQueryString(), reqCharset);

        Object bodyParsed = null;
        List<Map<String, Object>> files = new ArrayList<>();
        String parseError = null;
        String rawPreview = "";

        if (ctLower.contains("json")) {
            byte[] rawBytes = readAllBytesQuietly(request);
            rawPreview = previewBytes(rawBytes, reqCharset);
            if (rawBytes.length > 0) {
                String jsonText = new String(rawBytes, reqCharset);
                if (!jsonText.trim().isEmpty()) {
                    try {
                        bodyParsed = objectMapper.readValue(jsonText, Object.class);
                    } catch (Exception exc) {
                        parseError = "jackson: " + safeMessage(exc);
                    }
                }
            }
        } else if (ctLower.startsWith("multipart/form-data")) {
            try {
                Collection<Part> parts = request.getParts();
                Map<String, List<String>> fields = new LinkedHashMap<>();
                for (Part part : parts) {
                    String partCharsetName = extractCharsetFromCt(part.getContentType());
                    Charset partCharset = partCharsetName != null ? resolveJavaCharset(partCharsetName) : reqCharset;
                    if (part.getSubmittedFileName() != null) {
                        byte[] fileBytes = part.getInputStream().readAllBytes();
                        Map<String, Object> fileMap = new LinkedHashMap<>();
                        fileMap.put("field", part.getName());
                        fileMap.put("filename", part.getSubmittedFileName());
                        fileMap.put("content_type", part.getContentType() != null ? part.getContentType() : "");
                        fileMap.put("size", fileBytes.length);
                        fileMap.put("content_preview", previewBytes(fileBytes, partCharset));
                        files.add(fileMap);
                    } else {
                        byte[] partBytes = part.getInputStream().readAllBytes();
                        String val = new String(partBytes, partCharset);
                        fields.computeIfAbsent(part.getName(), k -> new ArrayList<>()).add(val);
                    }
                }
                if (!fields.isEmpty()) {
                    bodyParsed = collapseMultiMap(fields);
                }
            } catch (Exception exc) {
                parseError = "multipart: " + safeMessage(exc);
            }
        } else if (ctLower.contains("application/x-www-form-urlencoded")) {
            try {
                if ("utf-8".equals(reqCharsetName)) {
                    Map<String, String[]> paramMap = request.getParameterMap();
                    Map<String, List<String>> formFields = subtractQueryParams(paramMap, queryMulti);
                    if (!formFields.isEmpty()) {
                        bodyParsed = collapseMultiMap(formFields);
                    }
                } else {
                    byte[] rawBytes = readAllBytesQuietly(request);
                    rawPreview = previewBytes(rawBytes, reqCharset);
                    if (rawBytes.length > 0) {
                        Map<String, List<String>> parsedForm = reqCharsetName.startsWith("utf-16")
                            ? parseUrlencodedCharset(new String(rawBytes, reqCharset), StandardCharsets.UTF_8)
                            : parseUrlencodedCharset(new String(rawBytes, StandardCharsets.ISO_8859_1), reqCharset);
                        if (!parsedForm.isEmpty()) {
                            bodyParsed = collapseMultiMap(parsedForm);
                        }
                    }
                }
            } catch (Exception exc) {
                parseError = "urlencoded: " + safeMessage(exc);
            }
        } else {
            rawPreview = previewBytes(readUpToQuietly(request, 512), reqCharset);
        }

        Map<String, Object> query = collapseMultiMap(queryMulti);
        List<String> taintLocations = new ArrayList<>();
        List<String> taintValues = new ArrayList<>();

        if (parseError == null) {
            String[] rawSegments = path.split("/");
            int segIdx = 0;
            List<String> segments = new ArrayList<>();
            for (String s : rawSegments) {
                if (!s.isEmpty()) {
                    segments.add(s);
                }
            }
            for (int i = 0; i < segments.size(); i++) {
                String seg = urlDecode(segments.get(i), reqCharset);
                if (seg.equals(taintKey) && i + 1 < segments.size()) {
                    taintLocations.add("path." + segIdx);
                    taintValues.add(urlDecode(segments.get(i + 1), reqCharset));
                } else if (seg.startsWith(taintKey + "=")) {
                    taintLocations.add("path." + segIdx);
                    taintValues.add(seg.substring(taintKey.length() + 1));
                }
                segIdx++;
            }

            collectTaint(query, taintKey, "query", taintLocations, taintValues);
            collectTaint(headers, taintKey.toLowerCase(Locale.ROOT), "headers", taintLocations, taintValues);
            if (bodyParsed != null) {
                collectTaint(bodyParsed, taintKey, "body_parsed", taintLocations, taintValues);
            }
            for (int i = 0; i < files.size(); i++) {
                Map<String, Object> file = files.get(i);
                if (taintKey.equals(file.get("field"))) {
                    taintLocations.add("files." + i + ".content_preview");
                    taintValues.add(String.valueOf(file.get("content_preview")));
                }
            }
        }

        int statusCode = parseError != null ? 400 : 200;
        boolean taintFound = parseError == null && !taintValues.isEmpty();

        Map<String, Object> taint = new LinkedHashMap<>();
        taint.put("key", taintKey);
        taint.put("found", taintFound);
        taint.put("locations", taintLocations);
        taint.put("values", taintValues);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("backend", BACKEND);
        response.put("correlation_id", correlationId);
        response.put("method", request.getMethod());
        response.put("path", path);
        response.put("content_type", contentType);
        response.put("charset", reqCharsetName);
        response.put("headers", headers);
        response.put("query", query);
        response.put("body_parsed", parseError != null ? null : bodyParsed);
        response.put("files", files);
        response.put("parse_error", parseError);
        response.put("raw_body_preview", rawPreview);
        response.put("taint", taint);

        emitStdoutLog(correlationId, request.getMethod(), path, reqCharsetName, statusCode, parseError, taintFound, taintValues);

        HttpHeaders respHeaders = new HttpHeaders();
        respHeaders.setContentType(MediaType.APPLICATION_JSON);
        if (correlationId != null) {
            respHeaders.set("X-Correlation-ID", correlationId);
        }
        return new ResponseEntity<>(response, respHeaders, HttpStatus.valueOf(statusCode));
    }

    private String normalizeCharset(String raw) {
        if (raw == null) {
            return null;
        }
        String clean = raw.trim().replaceAll("^[\"']|[\"']$", "").toLowerCase(Locale.ROOT);
        return switch (clean) {
            case "utf-8", "utf8" -> "utf-8";
            case "tis-620", "tis620", "iso-8859-11" -> "tis-620";
            case "windows-874", "win-874", "cp874", "ms874", "x-windows-874" -> "windows-874";
            case "shift_jis", "shift-jis", "sjis", "x-sjis", "ms932", "cp932", "windows-31j" -> "shift_jis";
            case "utf-16le", "utf16le" -> "utf-16le";
            case "utf-16be", "utf16be" -> "utf-16be";
            case "utf-16", "utf16" -> "utf-16";
            default -> null;
        };
    }

    private String extractCharsetFromCt(String ct) {
        if (ct == null || ct.isEmpty()) {
            return null;
        }
        Matcher m = CT_CHARSET_PATTERN.matcher(ct);
        return m.find() ? normalizeCharset(m.group(2)) : null;
    }

    private String detectCharset(String contentType, String xCharset) {
        String fromCt = extractCharsetFromCt(contentType);
        if (fromCt != null) {
            return fromCt;
        }
        String fromHeader = normalizeCharset(xCharset);
        return fromHeader != null ? fromHeader : "utf-8";
    }

    private Charset resolveJavaCharset(String canonical) {
        String jvmName = switch (canonical) {
            case "tis-620" -> "TIS-620";
            case "windows-874" -> "windows-874";
            case "shift_jis" -> "windows-31j";
            case "utf-16le" -> "UTF-16LE";
            case "utf-16be" -> "UTF-16BE";
            case "utf-16" -> "UTF-16";
            default -> "UTF-8";
        };
        try {
            return Charset.forName(jvmName);
        } catch (Exception ignored) {
            return StandardCharsets.UTF_8;
        }
    }

    private byte[] percentDecodeBytes(String s) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c == '+') {
                baos.write(' ');
            } else if (c == '%' && i + 2 < len) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    baos.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
                baos.write((byte) c);
            } else if (c < 256) {
                baos.write((byte) c);
            } else {
                byte[] utf = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                baos.writeBytes(utf);
            }
        }
        return baos.toByteArray();
    }

    private String urlDecode(String s, Charset charset) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        return new String(percentDecodeBytes(s), charset);
    }

    private Map<String, List<String>> parseUrlencodedCharset(String raw, Charset charset) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        if (raw == null || raw.isEmpty()) {
            return out;
        }
        for (String pair : raw.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int idx = pair.indexOf('=');
            String key = idx >= 0 ? urlDecode(pair.substring(0, idx), charset) : urlDecode(pair, charset);
            String val = idx >= 0 ? urlDecode(pair.substring(idx + 1), charset) : "";
            out.computeIfAbsent(key, k -> new ArrayList<>()).add(val);
        }
        return out;
    }

    private void emitStdoutLog(String correlationId, String method, String path, String charset,
                               int status, String parseError, boolean taintFound, List<String> taintValues) {
        Map<String, Object> log = new LinkedHashMap<>();
        log.put("timestamp", Instant.now().toString());
        log.put("backend", BACKEND);
        log.put("correlation_id", correlationId);
        log.put("method", method);
        log.put("path", path);
        log.put("charset", charset);
        log.put("status", status);
        log.put("parse_error", parseError);
        log.put("taint_found", taintFound);
        log.put("taint_values", taintValues);
        try {
            System.out.println(objectMapper.writeValueAsString(log));
        } catch (JsonProcessingException ignored) {
        }
    }

    private Map<String, String> extractHeaders(HttpServletRequest request) {
        Map<String, String> out = new LinkedHashMap<>();
        Enumeration<String> names = request.getHeaderNames();
        if (names == null) {
            return out;
        }
        while (names.hasMoreElements()) {
            String name = names.nextElement();
            List<String> vals = Collections.list(request.getHeaders(name));
            out.put(name.toLowerCase(Locale.ROOT), String.join(", ", vals));
        }
        return out;
    }

    private Map<String, List<String>> subtractQueryParams(Map<String, String[]> paramMap,
                                                            Map<String, List<String>> queryMulti) {
        Map<String, List<String>> formFields = new LinkedHashMap<>();
        for (Map.Entry<String, String[]> entry : paramMap.entrySet()) {
            String key = entry.getKey();
            List<String> allVals = new ArrayList<>();
            Collections.addAll(allVals, entry.getValue());
            List<String> qVals = queryMulti.get(key);
            if (qVals != null) {
                for (String qv : qVals) {
                    allVals.remove(qv);
                }
            }
            if (!allVals.isEmpty()) {
                formFields.put(key, allVals);
            }
        }
        return formFields;
    }

    private Map<String, Object> collapseMultiMap(Map<String, List<String>> multi) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : multi.entrySet()) {
            List<String> vals = entry.getValue();
            out.put(entry.getKey(), vals.size() == 1 ? vals.get(0) : vals);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private void collectTaint(Object node, String targetKey, String prefix,
                              List<String> locations, List<String> values) {
        if (node instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String k = String.valueOf(entry.getKey());
                Object v = entry.getValue();
                String loc = prefix + "." + k;
                if (k.equals(targetKey)) {
                    if (v instanceof List<?> list) {
                        for (Object item : list) {
                            locations.add(loc);
                            values.add(stringifyValue(item));
                        }
                    } else {
                        locations.add(loc);
                        values.add(stringifyValue(v));
                    }
                } else if (v instanceof Map<?, ?> || v instanceof List<?>) {
                    collectTaint(v, targetKey, loc, locations, values);
                }
            }
        } else if (node instanceof List<?> list) {
            for (int i = 0; i < list.size(); i++) {
                collectTaint(list.get(i), targetKey, prefix + "." + i, locations, values);
            }
        }
    }

    private String stringifyValue(Object val) {
        if (val instanceof Map<?, ?> || val instanceof List<?>) {
            try {
                return objectMapper.writeValueAsString(val);
            } catch (JsonProcessingException ignored) {
            }
        }
        return String.valueOf(val);
    }

    private byte[] readAllBytesQuietly(HttpServletRequest request) {
        try {
            return request.getInputStream().readAllBytes();
        } catch (Exception ignored) {
            return new byte[0];
        }
    }

    private byte[] readUpToQuietly(HttpServletRequest request, int maxBytes) {
        try (InputStream is = request.getInputStream()) {
            return is.readNBytes(maxBytes);
        } catch (Exception ignored) {
            return new byte[0];
        }
    }

    private String previewBytes(byte[] bytes, Charset charset) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        int len = Math.min(bytes.length, 512);
        return new String(bytes, 0, len, charset);
    }

    private String safeMessage(Exception exc) {
        return exc.getMessage() != null ? exc.getMessage() : exc.getClass().getSimpleName();
    }
}
