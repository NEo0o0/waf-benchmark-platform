package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const backendName = "go-gin"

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

func previewBytes(b []byte) string {
	if len(b) > 512 {
		b = b[:512]
	}
	return string(bytes.ToValidUTF8(b, []byte("\uFFFD")))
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

	rawBytes, _ := io.ReadAll(c.Request.Body)
	c.Request.Body = io.NopCloser(bytes.NewReader(rawBytes))
	rawPreview := previewBytes(rawBytes)

	var bodyParsed any = nil
	files := make([]fileInfo, 0)
	var parseErr any = nil

	if strings.Contains(ctLower, "json") {
		if len(bytes.TrimSpace(rawBytes)) > 0 {
			var parsed any
			if err := json.Unmarshal(rawBytes, &parsed); err != nil {
				parseErr = "json.Unmarshal: " + err.Error()
			} else {
				bodyParsed = parsed
			}
		}
	} else if strings.HasPrefix(ctLower, "multipart/form-data") {
		if err := c.Request.ParseMultipartForm(10 << 20); err != nil {
			parseErr = "ParseMultipartForm: " + err.Error()
		} else if c.Request.MultipartForm != nil {
			fields := collapseValues(url.Values(c.Request.MultipartForm.Value))
			if len(fields) > 0 {
				bodyParsed = fields
			}
			for field, fhs := range c.Request.MultipartForm.File {
				for _, fh := range fhs {
					f, err := fh.Open()
					if err != nil {
						continue
					}
					buf := make([]byte, 512)
					n, _ := io.ReadFull(f, buf)
					_ = f.Close()
					files = append(files, fileInfo{
						Field:          field,
						Filename:       fh.Filename,
						ContentType:    fh.Header.Get("Content-Type"),
						Size:           fh.Size,
						ContentPreview: previewBytes(buf[:n]),
					})
				}
			}
		}
	} else if strings.Contains(ctLower, "application/x-www-form-urlencoded") {
		if err := c.Request.ParseForm(); err != nil {
			parseErr = "ParseForm: " + err.Error()
		} else if len(c.Request.PostForm) > 0 {
			bodyParsed = collapseValues(c.Request.PostForm)
		}
	}

	queryMap := collapseValues(c.Request.URL.Query())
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
			seg, err := url.PathUnescape(rawSeg)
			if err != nil {
				seg = rawSeg
			}
			if seg == taintKey && i+1 < len(segments) {
				nextSeg, err := url.PathUnescape(segments[i+1])
				if err != nil {
					nextSeg = segments[i+1]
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
		c.JSON(http.StatusOK, gin.H{"status": "ok", "backend": backendName})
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
