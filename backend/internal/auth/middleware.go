package auth

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/DocHoax/marten/backend/internal/httpkit"
)

// SessionMiddleware validates the __Host-marten_session cookie and attaches the
// authenticated identity to the request context.
type SessionMiddleware struct {
	sessionService *SessionService
	logger         *slog.Logger
}

func NewSessionMiddleware(sessionService *SessionService, logger *slog.Logger) *SessionMiddleware {
	return &SessionMiddleware{
		sessionService: sessionService,
		logger:         logger,
	}
}

// Handler returns an http.Handler that wraps the next handler with session validation.
// If no valid session is present, the request is rejected with 401 Unauthorized.
func (m *SessionMiddleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawToken, err := extractSessionToken(r)
		if err != nil {
			httpkit.WriteJSONError(w, http.StatusUnauthorized, "authentication required", "unauthenticated")
			return
		}

		identity, err := m.sessionService.ValidateToken(r.Context(), rawToken)
		if err != nil {
			m.logger.Info("session validation failed", slog.String("error", err.Error()))
			httpkit.ClearSessionCookie(w)
			httpkit.WriteJSONError(w, http.StatusUnauthorized, "invalid or expired session", "unauthenticated")
			return
		}

		ctx := withAuthenticatedIdentity(r.Context(), identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// extractSessionToken extracts and validates the session token from the __Host-marten_session cookie.
func extractSessionToken(r *http.Request) (string, error) {
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(cookie.Value)
	if token == "" {
		return "", errors.New("empty session token")
	}
	return token, nil
}

// OriginValidator validates the Origin header on state-changing authenticated requests
// as defense-in-depth alongside SameSite=Strict.
type OriginValidator struct {
	allowedOrigin string
	logger        *slog.Logger
}

func NewOriginValidator(allowedOrigin string, logger *slog.Logger) *OriginValidator {
	return &OriginValidator{allowedOrigin: allowedOrigin, logger: logger}
}

// Handler returns middleware that validates the Origin header for state-changing
// methods (POST, PUT, PATCH, DELETE). Safe methods are always allowed.
func (o *OriginValidator) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		origin := r.Header.Get("Origin")
		if origin == "" {
			o.logger.Info("missing Origin header on state-changing request", slog.String("method", r.Method), slog.String("path", r.URL.Path))
			httpkit.WriteJSONError(w, http.StatusForbidden, "Origin header required", "origin_required")
			return
		}

		if origin != o.allowedOrigin {
			o.logger.Info("Origin header mismatch", slog.String("origin", origin), slog.String("expected", o.allowedOrigin))
			httpkit.WriteJSONError(w, http.StatusForbidden, "Origin not allowed", "origin_not_allowed")
			return
		}

		next.ServeHTTP(w, r)
	})
}
