package httpkit

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// SessionMaxAge is the absolute session cookie lifetime in seconds (24 hours).
const SessionMaxAge = 24 * 60 * 60

// SessionCookieName is the __Host- prefixed session cookie name.
const SessionCookieName = "__Host-marten_session"

// ErrorResponse is a standardized JSON error response.
type ErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// writeJSON writes a JSON response.
func WriteJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteJSONError writes a standardized JSON error response.
func WriteJSONError(w http.ResponseWriter, status int, message, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorResponse{Error: message, Code: code})
}

// decodeJSONBody decodes a JSON request body with a size limit and content-type check.
func DecodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB max
	ct := r.Header.Get("Content-Type")
	if ct != "application/json" {
		return errors.New("Content-Type must be application/json")
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var syntaxErr *json.SyntaxError
		var unmarshalTypeErr *json.UnmarshalTypeError
		switch {
		case errors.As(err, &syntaxErr):
			return errors.New("malformed JSON body")
		case errors.As(err, &unmarshalTypeErr):
			return errors.New("invalid field type in JSON body")
		default:
			return errors.New("failed to decode request body")
		}
	}
	return nil
}

// SetSessionCookie sets the __Host-marten_session cookie with secure attributes.
func SetSessionCookie(w http.ResponseWriter, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   SessionMaxAge,
	})
}

// ClearSessionCookie clears the session cookie using matching attributes.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}
