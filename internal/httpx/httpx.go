// Package httpx holds small JSON helpers shared by every stage module.
package httpx

import (
	"encoding/json"
	"net/http"
)

// Result is the common JSON shape returned by all stage endpoints.
type Result struct {
	OK      bool        `json:"ok"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

// JSON writes v as JSON with the given status code.
func JSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Method returns false and writes 405 when the request method is not m.
func Method(w http.ResponseWriter, r *http.Request, m string) bool {
	if r.Method != m {
		JSON(w, http.StatusMethodNotAllowed, Result{Message: "method not allowed"})
		return false
	}
	return true
}

// DecodeBody reads a small JSON body into v. It writes 400 on failure.
func DecodeBody(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	if !Method(w, r, http.MethodPost) {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		JSON(w, http.StatusBadRequest, Result{Message: "ข้อมูลไม่ถูกต้อง"})
		return false
	}
	return true
}
