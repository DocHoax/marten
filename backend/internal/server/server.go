package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/DocHoax/marten/backend/internal/auth"
	"github.com/DocHoax/marten/backend/internal/config"
	"github.com/DocHoax/marten/backend/internal/httpkit"
	"github.com/DocHoax/marten/backend/internal/identity"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Server struct {
	router   *chi.Mux
	db       *pgxpool.Pool
	logger   *slog.Logger
	cfg      *config.Config
	identity *identity.Service
	session  *auth.SessionService
}

func New(cfg *config.Config, db *pgxpool.Pool, logger *slog.Logger) *Server {
	s := &Server{
		router: chi.NewRouter(),
		db:     db,
		logger: logger,
		cfg:    cfg,
	}

	s.identity = identity.NewService(db)
	s.session = auth.NewSessionService(db)

	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.router.Use(middleware.RequestID)
	s.router.Use(middleware.Recoverer)
	s.router.Use(middleware.Timeout(60 * time.Second))

	// Structured request logging middleware using slog (data minimization: no IP addresses or PII logged)
	s.router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)

			defer func() {
				s.logger.Info("HTTP request",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
					slog.Int("status", ww.Status()),
					slog.Int("bytes", ww.BytesWritten()),
					slog.Duration("duration", time.Since(start)),
					slog.String("request_id", middleware.GetReqID(r.Context())),
				)
			}()

			next.ServeHTTP(ww, r)
		})
	})

	s.router.Get("/health", s.handleHealth())
	s.router.Get("/ready", s.handleReady())

	// Identity and authentication routes
	identityHandlers := identity.NewIdentityHandlers(s.identity, s.db, s.logger)

	// Origin validator for state-changing requests (defense-in-depth alongside SameSite=Strict).
	originValidator := auth.NewOriginValidator(s.cfg.CORSOrigin, s.logger)

	// Public routes (registration + authentication) with Origin validation for state-changing requests.
	s.router.Group(func(r chi.Router) {
		r.Use(originValidator.Handler)
		r.Post("/api/v1/identities/nonce", identityHandlers.IssueNonceHandler())
		r.Post("/api/v1/identities", identityHandlers.RegisterHandler())
		r.Post("/api/v1/auth/challenge", identityHandlers.IssueChallengeHandler())
		r.Post("/api/v1/auth/session", identityHandlers.CreateSessionHandler())
	})

	// Session management routes (require authentication + origin validation).
	s.router.Group(func(r chi.Router) {
		r.Use(auth.NewSessionMiddleware(s.session, s.logger).Handler)
		r.Use(originValidator.Handler)
		r.Get("/api/v1/auth/session", s.handleGetSession)
		r.Delete("/api/v1/auth/session", s.handleDeleteSession)
		r.Delete("/api/v1/auth/sessions/{id}", s.handleDeleteSessionByID)
	})
}

// SessionResponse represents the response body for GET /api/v1/auth/session.
type SessionResponse struct {
	SessionID   string    `json:"session_id"`
	IdentityID  string    `json:"identity_id"`
	PublicKey   string    `json:"public_key"`
	DisplayName string    `json:"display_name"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type HealthResponse struct {
	Status    string    `json:"status"`
	Timestamp time.Time `json:"timestamp"`
}

func (s *Server) handleHealth() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(HealthResponse{
			Status:    "ok",
			Timestamp: time.Now().UTC(),
		})
	}
}

type ReadyResponse struct {
	Status    string    `json:"status"`
	Database  string    `json:"database"`
	Timestamp time.Time `json:"timestamp"`
}

func (s *Server) handleReady() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()

		dbStatus := "connected"
		statusCode := http.StatusOK

		if s.db != nil {
			if err := s.db.Ping(ctx); err != nil {
				dbStatus = "disconnected: " + err.Error()
				statusCode = http.StatusServiceUnavailable
			}
		} else {
			dbStatus = "not initialized"
			statusCode = http.StatusServiceUnavailable
		}

		statusStr := "ready"
		if statusCode != http.StatusOK {
			statusStr = "not ready"
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		json.NewEncoder(w).Encode(ReadyResponse{
			Status:    statusStr,
			Database:  dbStatus,
			Timestamp: time.Now().UTC(),
		})
	}
}

// handleGetSession handles GET /api/v1/auth/session.
// Returns the authenticated identity and safe session metadata.
func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetAuthenticatedIdentity(r)
	if ident == nil {
		httpkit.WriteJSONError(w, http.StatusUnauthorized, "authentication required", "unauthenticated")
		return
	}

	resp := SessionResponse{
		SessionID:   ident.SessionID,
		IdentityID:  ident.IdentityID,
		PublicKey:   hex.EncodeToString(ident.PublicKey),
		DisplayName: ident.DisplayName,
		ExpiresAt:   ident.ExpiresAt,
	}
	httpkit.WriteJSON(w, http.StatusOK, resp)
}

// handleDeleteSession handles DELETE /api/v1/auth/session.
// Revokes the current session and clears the cookie.
func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetAuthenticatedIdentity(r)
	if ident == nil {
		httpkit.WriteJSONError(w, http.StatusUnauthorized, "authentication required", "unauthenticated")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := s.session.RevokeSession(ctx, ident.SessionID, ident.IdentityID); err != nil {
		s.logger.Info("session revocation failed", slog.String("error", err.Error()))
		httpkit.WriteJSONError(w, http.StatusInternalServerError, "failed to revoke session", "revocation_failed")
		return
	}

	httpkit.ClearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteSessionByID handles DELETE /api/v1/auth/sessions/{id}.
// Revokes an individual session belonging to the authenticated identity.
func (s *Server) handleDeleteSessionByID(w http.ResponseWriter, r *http.Request) {
	ident := auth.GetAuthenticatedIdentity(r)
	if ident == nil {
		httpkit.WriteJSONError(w, http.StatusUnauthorized, "authentication required", "unauthenticated")
		return
	}

	sessionID := chi.URLParam(r, "id")
	if sessionID == "" {
		httpkit.WriteJSONError(w, http.StatusBadRequest, "session ID is required", "missing_session_id")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := s.session.RevokeSession(ctx, sessionID, ident.IdentityID); err != nil {
		s.logger.Info("session revocation failed", slog.String("error", err.Error()), slog.String("session_id", sessionID))
		httpkit.WriteJSONError(w, http.StatusInternalServerError, "failed to revoke session", "revocation_failed")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
