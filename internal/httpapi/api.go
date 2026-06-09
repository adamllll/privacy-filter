// Package httpapi 把 *filter.Filter 包成 HTTP REST 接口。
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"time"

	"privacyfilter/filter"
)

const defaultMaxBodyBytes int64 = 1 << 20 // 1 MiB

type redactRequest struct {
	Text string `json:"text"`
}

type batchRequest struct {
	Texts []string `json:"texts"`
}

// redactResponse = filter.Result + 耗时。
type redactResponse struct {
	Redacted  string         `json:"redacted"`
	Hit       bool           `json:"hit"`
	Count     int            `json:"count"`
	Entities  []publicEntity `json:"entities"`
	ElapsedMs float64        `json:"elapsed_ms"`
}

// publicEntity intentionally omits the original matched text. The service is
// meant to sit before an LLM gateway; echoing raw PII/secrets in the response
// would leak through logs, monitoring, or accidental upstream forwarding.
type publicEntity struct {
	Type  string `json:"type"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// Handler 返回一个已注册 /health、/redact、/redact/batch 的 http.Handler。
// 多个 cmd 共用，避免重复实现。
func Handler(f *filter.Filter) http.Handler {
	mux := http.NewServeMux()
	maxBodyBytes := envInt64("PF_MAX_BODY_BYTES", defaultMaxBodyBytes)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		rules, skipped := f.Stats()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":         "ok",
			"gitleaks_rules": rules,
			"skipped_rules":  skipped,
		})
	})
	mux.HandleFunc("POST /redact", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var req redactRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeDecodeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, redactOne(f, req.Text))
	})
	mux.HandleFunc("POST /redact/batch", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeDecodeError(w, err)
			return
		}
		out := make([]redactResponse, len(req.Texts))
		for i, t := range req.Texts {
			out[i] = redactOne(f, t)
		}
		writeJSON(w, http.StatusOK, out)
	})
	return mux
}

func redactOne(f *filter.Filter, text string) redactResponse {
	t0 := time.Now()
	res := f.Redact(text)
	ents := make([]publicEntity, len(res.Entities))
	for i, e := range res.Entities {
		ents[i] = publicEntity{Type: e.Type, Start: e.Start, End: e.End}
	}
	return redactResponse{
		Redacted:  res.Redacted,
		Hit:       res.Hit,
		Count:     res.Count,
		Entities:  ents,
		ElapsedMs: float64(time.Since(t0).Microseconds()) / 1000.0,
	}
}

func envInt64(key string, def int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid JSON body", http.StatusBadRequest)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}
