package identity

import (
	"context"
	"encoding/hex"
	"log/slog"
	"net/http"
	"time"

	"github.com/DocHoax/marten/backend/internal/httpkit"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// MaxRequestBody is the maximum allowed request body size in bytes (1 MB).
	MaxRequestBody = 1 << 20
)

// NonceRequest represents the request body for POST /api/v1/identities/nonce.
type NonceRequest struct {
	PublicKey string `json:"public_key"`
}

// NonceResponse represents the response body for POST /api/v1/identities/nonce.
type NonceResponse struct {
	Nonce     string `json:"nonce"`
	NonceID   string `json:"nonce_id"`
	ExpiresIn int    `json:"expires_in"` // seconds
}

// RegistrationRequest represents the request body for POST /api/v1/identities.
type RegistrationRequest struct {
	PublicKey   string `json:"public_key"`
	DisplayName string `json:"display_name"`
	NonceID     string `json:"nonce_id"`
	Signature   string `json:"signature"`
}

// RegistrationResponse represents the response body for POST /api/v1/identities.
type RegistrationResponse struct {
	ID          string `json:"id"`
	PublicKey   string `json:"public_key"`
	DisplayName string `json:"display_name"`
}

// ChallengeRequest represents the request body for POST /api/v1/auth/challenge.
type ChallengeRequest struct {
	PublicKey string `json:"public_key"`
}

// ChallengeResponse represents the response body for POST /api/v1/auth/challenge.
type ChallengeResponse struct {
	Challenge   string `json:"challenge"`
	ChallengeID string `json:"challenge_id"`
	ExpiresIn   int    `json:"expires_in"` // seconds
}

// SessionRequest represents the request body for POST /api/v1/auth/session.
type SessionRequest struct {
	PublicKey   string `json:"public_key"`
	ChallengeID string `json:"challenge_id"`
	Signature   string `json:"signature"`
}

// SessionResponse represents the response body for POST /api/v1/auth/session.
type SessionResponse struct {
	SessionID  string    `json:"session_id"`
	IdentityID string    `json:"identity_id"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// IdentityHandlers handles identity registration and authentication HTTP requests.
type IdentityHandlers struct {
	service *Service
	logger  *slog.Logger
	db      *pgxpool.Pool
}

func NewIdentityHandlers(service *Service, db *pgxpool.Pool, logger *slog.Logger) *IdentityHandlers {
	return &IdentityHandlers{
		service: service,
		logger:  logger,
		db:      db,
	}
}

// RegisterRoutes registers identity and authentication routes on the given Chi router.
// IssueNonceHandler returns an http.Handler for POST /api/v1/identities/nonce.
func (h *IdentityHandlers) IssueNonceHandler() http.HandlerFunc {
	return h.handleIssueNonce
}

// RegisterHandler returns an http.Handler for POST /api/v1/identities.
func (h *IdentityHandlers) RegisterHandler() http.HandlerFunc {
	return h.handleRegister
}

// IssueChallengeHandler returns an http.Handler for POST /api/v1/auth/challenge.
func (h *IdentityHandlers) IssueChallengeHandler() http.HandlerFunc {
	return h.handleIssueChallenge
}

// CreateSessionHandler returns an http.Handler for POST /api/v1/auth/session.
func (h *IdentityHandlers) CreateSessionHandler() http.HandlerFunc {
	return h.handleCreateSession
}

// handleIssueNonce handles POST /api/v1/identities/nonce.
func (h *IdentityHandlers) handleIssueNonce(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var req NonceRequest
	if err := httpkit.DecodeJSONBody(w, r, &req); err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, err.Error(), "invalid_request")
		return
	}

	publicKey, err := hex.DecodeString(req.PublicKey)
	if err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, "invalid public key encoding", "invalid_public_key")
		return
	}

	nonce, err := h.service.IssueRegistrationNonce(ctx, publicKey)
	if err != nil {
		h.logger.Info("nonce issuance failed", slog.String("error", err.Error()))
		httpkit.WriteJSONError(w, http.StatusBadRequest, "failed to issue nonce", "nonce_issuance_failed")
		return
	}

	resp := NonceResponse{
		Nonce:     hex.EncodeToString(nonce.Nonce),
		NonceID:   nonce.ID,
		ExpiresIn: int(time.Until(nonce.ExpiresAt).Seconds()),
	}
	httpkit.WriteJSON(w, http.StatusOK, resp)
}

// handleRegister handles POST /api/v1/identities.
func (h *IdentityHandlers) handleRegister(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var req RegistrationRequest
	if err := httpkit.DecodeJSONBody(w, r, &req); err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, err.Error(), "invalid_request")
		return
	}

	publicKey, err := hex.DecodeString(req.PublicKey)
	if err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, "invalid public key encoding", "invalid_public_key")
		return
	}

	signature, err := hex.DecodeString(req.Signature)
	if err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, "invalid signature encoding", "invalid_signature")
		return
	}

	ident, err := h.service.RegisterIdentity(ctx, publicKey, req.DisplayName, req.NonceID, signature)
	if err != nil {
		h.logger.Info("registration failed", slog.String("error", err.Error()))
		httpkit.WriteJSONError(w, http.StatusBadRequest, err.Error(), "registration_failed")
		return
	}

	resp := RegistrationResponse{
		ID:          ident.ID,
		PublicKey:   hex.EncodeToString(ident.PublicKey),
		DisplayName: ident.DisplayName,
	}
	httpkit.WriteJSON(w, http.StatusCreated, resp)
}

// handleIssueChallenge handles POST /api/v1/auth/challenge.
func (h *IdentityHandlers) handleIssueChallenge(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var req ChallengeRequest
	if err := httpkit.DecodeJSONBody(w, r, &req); err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, err.Error(), "invalid_request")
		return
	}

	publicKey, err := hex.DecodeString(req.PublicKey)
	if err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, "invalid public key encoding", "invalid_public_key")
		return
	}

	challenge, err := h.service.IssueAuthChallenge(ctx, publicKey)
	if err != nil {
		// Anti-enumeration: return generic error regardless of whether identity exists.
		h.logger.Info("challenge issuance failed", slog.String("error", err.Error()))
		httpkit.WriteJSONError(w, http.StatusBadRequest, "authentication failed", "auth_failed")
		return
	}

	resp := ChallengeResponse{
		Challenge:   hex.EncodeToString(challenge.ChallengeBytes),
		ChallengeID: challenge.ID,
		ExpiresIn:   int(time.Until(challenge.ExpiresAt).Seconds()),
	}
	httpkit.WriteJSON(w, http.StatusOK, resp)
}

// handleCreateSession handles POST /api/v1/auth/session.
func (h *IdentityHandlers) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	var req SessionRequest
	if err := httpkit.DecodeJSONBody(w, r, &req); err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, err.Error(), "invalid_request")
		return
	}

	publicKey, err := hex.DecodeString(req.PublicKey)
	if err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, "invalid public key encoding", "invalid_public_key")
		return
	}

	signature, err := hex.DecodeString(req.Signature)
	if err != nil {
		httpkit.WriteJSONError(w, http.StatusBadRequest, "invalid signature encoding", "invalid_signature")
		return
	}

	token, session, err := h.service.CreateSession(ctx, publicKey, req.ChallengeID, signature)
	if err != nil {
		h.logger.Info("session creation failed", slog.String("error", err.Error()))
		httpkit.WriteJSONError(w, http.StatusUnauthorized, "authentication failed", "auth_failed")
		return
	}

	// Set the session cookie.
	httpkit.SetSessionCookie(w, token)

	resp := SessionResponse{
		SessionID:  session.ID,
		IdentityID: session.IdentityID,
		ExpiresAt:  session.ExpiresAt,
	}
	httpkit.WriteJSON(w, http.StatusOK, resp)
}
