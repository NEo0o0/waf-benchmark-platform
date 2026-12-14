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

import java.io.InputStream;
import java.net.URLDecoder;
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

@RestController
public class EchoController {

    private static final String BACKEND = "java-springboot";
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
        Map<String, List<String>> queryMulti = parseQueryMulti(request.getQueryString());

        Object bodyParsed = null;
        List<Map<String, Object>> files = new ArrayList<>();
        String parseError = null;
        String rawPreview = "";

        if (ctLower.contains("json")) {
            byte[] rawBytes = readAllBytesQuietly(request);
            rawPreview = previewBytes(rawBytes);
            if (rawBytes.length > 0 && !new String(rawBytes, StandardCharsets.UTF_8).trim().isEmpty()) {
                try {
                    bodyParsed = objectMapper.readValue(rawBytes, Object.class);
                } catch (Exception exc) {
                    parseError = "jackson: " + safeMessage(exc);
                }
            }
        } else if (ctLower.startsWith("multipart/form-data")) {
            try {
                Collection<Part> parts = request.getParts();
                Map<String, List<String>> fields = new LinkedHashMap<>();
                for (Part part : parts) {
                    if (part.getSubmittedFileName() != null) {
                        byte[] fileBytes = part.getInputStream().readAllBytes();
                        Map<String, Object> fileMap = new LinkedHashMap<>();
                        fileMap.put("field", part.getName());
                        fileMap.put("filename", part.getSubmittedFileName());
                        fileMap.put("content_type", part.getContentType() != null ? part.getContentType() : "");
                        fileMap.put("size", fileBytes.length);
                        fileMap.put("content_preview", previewBytes(fileBytes));
                        files.add(fileMap);
                    } else {
                        String val = new String(part.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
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
                Map<String, String[]> paramMap = request.getParameterMap();
                Map<String, List<String>> formFields = subtractQueryParams(paramMap, queryMulti);
                if (!formFields.isEmpty()) {
                    bodyParsed = collapseMultiMap(formFields);
                }
            } catch (Exception exc) {
                parseError = "urlencoded: " + safeMessage(exc);
            }
        } else {
            rawPreview = previewBytes(readUpToQuietly(request, 512));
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
                String seg = urlDecode(segments.get(i));
                if (seg.equals(taintKey) && i + 1 < segments.size()) {
                    taintLocations.add("path." + segIdx);
                    taintValues.add(urlDecode(segments.get(i + 1)));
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
        response.put("headers", headers);
        response.put("query", query);
        response.put("body_parsed", parseError != null ? null : bodyParsed);
        response.put("files", files);
        response.put("parse_error", parseError);
        response.put("raw_body_preview", rawPreview);
        response.put("taint", taint);

        emitStdoutLog(correlationId, request.getMethod(), path, statusCode, parseError, taintFound, taintValues);

        HttpHeaders respHeaders = new HttpHeaders();
        respHeaders.setContentType(MediaType.APPLICATION_JSON);
        if (correlationId != null) {
            respHeaders.set("X-Correlation-ID", correlationId);
        }
        return new ResponseEntity<>(response, respHeaders, HttpStatus.valueOf(statusCode));
    }

    private void emitStdoutLog(String correlationId, String method, String path, int status,
                               String parseError, boolean taintFound, List<String> taintValues) {
        Map<String, Object> log = new LinkedHashMap<>();
        log.put("timestamp", Instant.now().toString());
        log.put("backend", BACKEND);
        log.put("correlation_id", correlationId);
        log.put("method", method);
        log.put("path", path);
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

    private Map<String, List<String>> parseQueryMulti(String rawQuery) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return out;
        }
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int idx = pair.indexOf('=');
            String key = idx >= 0 ? urlDecode(pair.substring(0, idx)) : urlDecode(pair);
            String val = idx >= 0 ? urlDecode(pair.substring(idx + 1)) : "";
            out.computeIfAbsent(key, k -> new ArrayList<>()).add(val);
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

    private String previewBytes(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        int len = Math.min(bytes.length, 512);
        return new String(bytes, 0, len, StandardCharsets.UTF_8);
    }

    private String urlDecode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return s;
        }
    }

    private String safeMessage(Exception exc) {
        return exc.getMessage() != null ? exc.getMessage() : exc.getClass().getSimpleName();
    }
}
