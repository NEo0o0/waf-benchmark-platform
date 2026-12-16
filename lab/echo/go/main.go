package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/unicode"
)

const backendName = "go-gin"

var supportedCharsets = []string{"utf-8", "tis-620", "windows-874", "shift_jis", "utf-16le", "utf-16be"}

var taintKey = func() string {
	if v := os.Getenv("TAINT_KEY"); v != "" {
		return v
	}
	return "taint_key"
}()

type fileInfo struct {
	Field          string `json:"field"`
	Filename       string `json:"filename"`
	ContentType    string `json:"content_type"`
	Size           int64  `json:"size"`
	ContentPreview string `json:"content_preview"`
}

func normalizeCharset(raw string) string {
	clean := strings.ToLower(strings.Trim(strings.TrimSpace(raw), `"'`))
	switch clean {
	case "utf-8", "utf8":
		return "utf-8"
	case "tis-620", "tis620", "iso-8859-11":
		return "tis-620"
	case "windows-874", "win-874", "cp874", "ms874", "x-windows-874":
		return "windows-874"
	case "shift_jis", "shift-jis", "sjis", "x-sjis", "ms932", "cp932", "windows-31j":
		return "shift_jis"
	case "utf-16le", "utf16le":
		return "utf-16le"
	case "utf-16be", "utf16be":
		return "utf-16be"
	case "utf-16", "utf16":
		return "utf-16"
	default:
		return ""
	}
}

func extractCharsetFromCT(ct string) string {
	if ct == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(ct)
	if err == nil {
		if cs, ok := params["charset"]; ok {
			return normalizeCharset(cs)
		}
	}
	// Fallback regex-like scan in case header has non-standard params
	for _, part := range strings.Split(ct, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "charset") {
			return normalizeCharset(kv[1])
		}
	}
	return ""
}

func detectCharset(ct, xCharset string) string {
	if cs := extractCharsetFromCT(ct); cs != "" {
		return cs
	}
	if cs := normalizeCharset(xCharset); cs != "" {
		return cs
	}
	return "utf-8"
}

func decoderFor(charset string) *encoding.Decoder {
	switch charset {
	case "tis-620", "windows-874":
		return charmap.Windows874.NewDecoder()
	case "shift_jis":
		return japanese.ShiftJIS.NewDecoder()
	case "utf-16le":
		return unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder()
	case "utf-16be":
		return unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewDecoder()
	case "utf-16":
		return unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewDecoder()
	default:
		return nil
	}
}

func decodeBytes(b []byte, charset string) string {
	if len(b) == 0 {
		return ""
	}
	if charset == "" || charset == "utf-8" {
		return string(bytes.ToValidUTF8(b, []byte("\uFFFD")))
	}
	if dec := decoderFor(charset); dec != nil {
		if out, err := dec.Bytes(b); err == nil {
			return string(bytes.ToValidUTF8(out, []byte("\uFFFD")))
		}
	}
	return string(bytes.ToValidUTF8(b, []byte("\uFFFD")))
}

func previewBytes(b []byte, charset string) string {
	if len(b) > 512 {
		b = b[:512]
	}
	return decodeBytes(b, charset)
}

func percentDecodeBytes(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '+' {
			out = append(out, ' ')
		} else if s[i] == '%' && i+2 < len(s) {
			if val, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(val))
				i += 2
				continue
			}
			out = append(out, s[i])
		} else {
			out = append(out, s[i])
		}
	}
	return out
}

func parseUrlencodedCharset(raw, charset string) map[string]any {
	out := make(map[string]any)
	if raw == "" {
		return out
	}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		rawK, rawV, hasEq := strings.Cut(pair, "=")
		_ = hasEq
		key := decodeBytes(percentDecodeBytes(rawK), charset)
		val := decodeBytes(percentDecodeBytes(rawV), charset)
		if prev, exists := out[key]; exists {
			if arr, ok := prev.([]any); ok {
				out[key] = append(arr, val)
			} else {
				out[key] = []any{prev, val}
			}
		} else {
			out[key] = val
		}
	}
	return out
}

func stringifyValue(v any) string {
	switch val := v.(type) {
	case map[string]any, []any:
		raw, err := json.Marshal(val)
		if err == nil {
			return string(raw)
		}
	}
	return fmt.Sprint(v)
}

func collectTaint(node any, targetKey, prefix string, locations, values *[]string) {
	switch typed := node.(type) {
	case map[string]any:
		for k, v := range typed {
			loc := prefix + "." + k
			if k == targetKey {
				if arr, ok := v.([]any); ok {
					for _, item := range arr {
						*locations = append(*locations, loc)
						*values = append(*values, stringifyValue(item))
					}
				} else if sarr, ok := v.([]string); ok {
					for _, item := range sarr {
						*locations = append(*locations, loc)
						*values = append(*values, item)
					}
				} else {
					*locations = append(*locations, loc)
					*values = append(*values, stringifyValue(v))
				}
			} else {
				collectTaint(v, targetKey, loc, locations, values)
			}
		}
	case map[string]string:
		for k, v := range typed {
			loc := prefix + "." + k
			if k == targetKey {
				*locations = append(*locations, loc)
				*values = append(*values, v)
			}
		}
	case []any:
		for i, item := range typed {
			collectTaint(item, targetKey, fmt.Sprintf("%s.%d", prefix, i), locations, values)
		}
	}
}

func collapseValues(vals url.Values) map[string]any {
	out := make(map[string]any, len(vals))
	for k, list := range vals {
		if len(list) == 1 {
			out[k] = list[0]
		} else {
			arr := make([]any, len(list))
			for i, s := range list {
				arr[i] = s
			}
			out[k] = arr
		}
	}
	return out
}

func handleEcho(c *gin.Context) {
	headers := make(map[string]string, len(c.Request.Header))
	for k, vals := range c.Request.Header {
		headers[strings.ToLower(k)] = strings.Join(vals, ", ")
	}
	var correlationID any = nil
	if cid := headers["x-correlation-id"]; cid != "" {
		correlationID = cid
		c.Header("X-Correlation-ID", cid)
	}

	path := c.Request.URL.Path
	if path == "" {
		path = "/"
	}
	contentType := headers["content-type"]
	ctLower := strings.ToLower(contentType)
	reqCharset := detectCharset(contentType, headers["x-charset"])

	rawBytes, _ := io.ReadAll(c.Request.Body)
	c.Request.Body = io.NopCloser(bytes.NewReader(rawBytes))
	rawPreview := previewBytes(rawBytes, reqCharset)

	var bodyParsed any = nil
	files := make([]fileInfo, 0)
	var parseErr any = nil

	if strings.Contains(ctLower, "json") {
		if len(bytes.TrimSpace(rawBytes)) > 0 {
			jsonBytes := rawBytes
			if reqCharset != "utf-8" {
				jsonBytes = []byte(decodeBytes(rawBytes, reqCharset))
			}
			var parsed any
			if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
				parseErr = "json.Unmarshal: " + err.Error()
			} else {
				bodyParsed = parsed
			}
		}
	} else if strings.HasPrefix(ctLower, "multipart/form-data") {
		reader, err := c.Request.MultipartReader()
		if err != nil {
			parseErr = "MultipartReader: " + err.Error()
		} else {
			fields := make(map[string]any)
			for {
				part, perr := reader.NextPart()
				if perr == io.EOF {
					break
				}
				if perr != nil {
					parseErr = "MultipartNextPart: " + perr.Error()
					break
				}
				pBytes, _ := io.ReadAll(part)
				_ = part.Close()
				partCT := part.Header.Get("Content-Type")
				partCharset := extractCharsetFromCT(partCT)
				if partCharset == "" {
					partCharset = reqCharset
				}
				name := decodeBytes([]byte(part.FormName()), reqCharset)
				if fn := part.FileName(); fn != "" {
					files = append(files, fileInfo{
						Field:          name,
						Filename:       decodeBytes([]byte(fn), reqCharset),
						ContentType:    partCT,
						Size:           int64(len(pBytes)),
						ContentPreview: previewBytes(pBytes, partCharset),
					})
				} else if name != "" {
					val := decodeBytes(pBytes, partCharset)
					if prev, exists := fields[name]; exists {
						if arr, ok := prev.([]any); ok {
							fields[name] = append(arr, val)
						} else {
							fields[name] = []any{prev, val}
						}
					} else {
						fields[name] = val
					}
				}
			}
			if parseErr == nil && len(fields) > 0 {
				bodyParsed = fields
			}
		}
	} else if strings.Contains(ctLower, "application/x-www-form-urlencoded") {
		if reqCharset == "utf-8" {
			if err := c.Request.ParseForm(); err != nil {
				parseErr = "ParseForm: " + err.Error()
			} else if len(c.Request.PostForm) > 0 {
				bodyParsed = collapseValues(c.Request.PostForm)
			}
		} else if len(rawBytes) > 0 {
			var parsedForm map[string]any
			if strings.HasPrefix(reqCharset, "utf-16") {
				parsedForm = parseUrlencodedCharset(decodeBytes(rawBytes, reqCharset), "utf-8")
			} else {
				parsedForm = parseUrlencodedCharset(string(rawBytes), reqCharset)
			}
			if len(parsedForm) > 0 {
				bodyParsed = parsedForm
			}
		}
	}

	var queryMap map[string]any
	if reqCharset == "utf-8" {
		queryMap = collapseValues(c.Request.URL.Query())
	} else {
		queryMap = parseUrlencodedCharset(c.Request.URL.RawQuery, reqCharset)
	}

	taintLocations := make([]string, 0)
	taintValues := make([]string, 0)

	if parseErr == nil {
		rawSegments := strings.Split(path, "/")
		segments := make([]string, 0, len(rawSegments))
		for _, s := range rawSegments {
			if s != "" {
				segments = append(segments, s)
			}
		}
		for i, rawSeg := range segments {
			var seg string
			if reqCharset == "utf-8" {
				if u, err := url.PathUnescape(rawSeg); err == nil {
					seg = u
				} else {
					seg = rawSeg
				}
			} else {
				seg = decodeBytes(percentDecodeBytes(rawSeg), reqCharset)
			}
			if seg == taintKey && i+1 < len(segments) {
				var nextSeg string
				if reqCharset == "utf-8" {
					if u, err := url.PathUnescape(segments[i+1]); err == nil {
						nextSeg = u
					} else {
						nextSeg = segments[i+1]
					}
				} else {
					nextSeg = decodeBytes(percentDecodeBytes(segments[i+1]), reqCharset)
				}
				taintLocations = append(taintLocations, fmt.Sprintf("path.%d", i))
				taintValues = append(taintValues, nextSeg)
			} else if strings.HasPrefix(seg, taintKey+"=") {
				taintLocations = append(taintLocations, fmt.Sprintf("path.%d", i))
				taintValues = append(taintValues, seg[len(taintKey)+1:])
			}
		}

		collectTaint(queryMap, taintKey, "query", &taintLocations, &taintValues)
		collectTaint(headers, strings.ToLower(taintKey), "headers", &taintLocations, &taintValues)
		if bodyParsed != nil {
			collectTaint(bodyParsed, taintKey, "body_parsed", &taintLocations, &taintValues)
		}
		for idx, f := range files {
			if f.Field == taintKey {
				taintLocations = append(taintLocations, fmt.Sprintf("files.%d.content_preview", idx))
				taintValues = append(taintValues, f.ContentPreview)
			}
		}
	}

	status := http.StatusOK
	if parseErr != nil {
		status = http.StatusBadRequest
		bodyParsed = nil
	}
	taintFound := parseErr == nil && len(taintValues) > 0

	payload := map[string]any{
		"backend":          backendName,
		"correlation_id":   correlationID,
		"method":           c.Request.Method,
		"path":             path,
		"content_type":     contentType,
		"charset":          reqCharset,
		"headers":          headers,
		"query":            queryMap,
		"body_parsed":      bodyParsed,
		"files":            files,
		"parse_error":      parseErr,
		"raw_body_preview": rawPreview,
		"taint": map[string]any{
			"key":       taintKey,
			"found":     taintFound,
			"locations": taintLocations,
			"values":    taintValues,
		},
	}

	logEntry, _ := json.Marshal(map[string]any{
		"timestamp":      time.Now().UTC().Format(time.RFC3339Nano),
		"backend":        backendName,
		"correlation_id": correlationID,
		"method":         c.Request.Method,
		"path":           path,
		"charset":        reqCharset,
		"status":         status,
		"parse_error":    parseErr,
		"taint_found":    taintFound,
		"taint_values":   taintValues,
	})
	fmt.Println(string(logEntry))

	c.JSON(status, payload)
}

func main() {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())

	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":             "ok",
			"backend":            backendName,
			"supported_charsets": supportedCharsets,
		})
	})
	r.NoRoute(handleEcho)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	listenLog, _ := json.Marshal(map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"backend":   backendName,
		"event":     "listening",
		"port":      port,
	})
	fmt.Println(string(listenLog))
	if err := r.Run("0.0.0.0:" + port); err != nil {
		os.Exit(1)
	}
}
