// Command chi shows how to wire any-auth into chi: magic-link login, an
// authenticated route, and an AMR-gated admin route. For the full end-to-end
// reference (password, TOTP, OTP, API keys, reset, OAuth), see examples/nethttp.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/magiclink"
	"github.com/neghi14/any-auth/store/memstore"
)

type ctxKey int

const authKey ctxKey = 0

type requestAuth struct {
	identity auth.Identity
	session  auth.Session
}

func main() {
	store := memstore.New()
	links, err := magiclink.New(magiclink.WithNotify(func(_ context.Context, target auth.Target, challenge auth.ChallengeKey, token string) error {
		log.Printf(
			"magic link for %s: http://localhost:8080/auth/magic/consume?challenge=%s&token=%s",
			target.Identifier, challenge, token,
		)
		return nil
	}))
	if err != nil {
		log.Fatal(err)
	}
	authn, err := auth.New(store,
		auth.WithIdentifier(auth.Email),
		auth.WithVerification(links),
		auth.WithSessionTTL(24*time.Hour),
	)
	if err != nil {
		log.Fatal(err)
	}

	r := chi.NewRouter()
	r.Post("/auth/magic/request", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Email string `json:"email"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if _, err := authn.StartVerification(r.Context(), auth.MethodMagicLink, auth.PurposeLogin, req.Email); err != nil {
			writeAuthError(w, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})

	r.Get("/auth/magic/consume", func(w http.ResponseWriter, r *http.Request) {
		result, err := authn.CompleteVerification(
			r.Context(),
			auth.ChallengeKey(r.URL.Query().Get("challenge")),
			r.URL.Query().Get("token"),
		)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		token, session, err := authn.IssueSession(r.Context(), result.Identity, result.AMR, 0)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "amr": session.AMR})
	})

	r.Group(func(r chi.Router) {
		r.Use(authenticate(authn))
		r.Get("/me", func(w http.ResponseWriter, r *http.Request) {
			reqAuth := r.Context().Value(authKey).(requestAuth)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    reqAuth.identity.ID,
				"email": reqAuth.identity.Identifier,
				"amr":   reqAuth.session.AMR,
			})
		})
		r.With(requireAMR(auth.MethodPassword, auth.MethodTOTP)).Get("/admin", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"role": "admin"})
		})
	})

	log.Println("listening on http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", r))
}

func authenticate(authn *auth.Auth) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || bearer == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			identity, session, err := authn.VerifySession(r.Context(), bearer)
			if err != nil {
				if errors.Is(err, auth.ErrSessionNotFound) ||
					errors.Is(err, auth.ErrSessionExpired) ||
					errors.Is(err, auth.ErrIdentitySuspended) {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				log.Printf("chi example: %v", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			ctx := context.WithValue(r.Context(), authKey, requestAuth{identity: identity, session: session})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func requireAMR(required ...auth.Method) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqAuth, ok := r.Context().Value(authKey).(requestAuth)
			if !ok || !reqAuth.session.AMR.Contains(required...) {
				http.Error(w, "additional authentication required", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrInvalidIdentifier):
		http.Error(w, "invalid identifier", http.StatusBadRequest)
	case errors.Is(err, auth.ErrRateLimited):
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrInvalidCode):
		http.Error(w, "invalid or expired code", http.StatusBadRequest)
	case errors.Is(err, auth.ErrIdentitySuspended):
		http.Error(w, "identity suspended", http.StatusForbidden)
	default:
		log.Printf("chi example: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
