// Command nethttp is the full end-to-end any-auth reference using only the
// standard library HTTP stack. It demonstrates:
//
//   - password registration, login, reset, and TOTP step-up
//   - magic-link login (email only)
//   - email or SMS OTP login
//   - API-key issuance and key-only login
//   - OAuth begin/callback with a local fake provider
//   - sessions, logout, /me, and an application-owned admin profile
//
// The identifier kind is configurable:
//
//	AUTH_IDENTIFIER=email AUTH_ADMIN=admin@example.com
//	AUTH_IDENTIFIER=phone AUTH_PHONE_REGION=US AUTH_ADMIN=+16502530000
//
// Emails and SMS codes are logged to stdout. Notifications receive the
// challenge key and proof; API responses return challenges, never proofs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/apikey"
	"github.com/neghi14/any-auth/magiclink"
	"github.com/neghi14/any-auth/otp"
	"github.com/neghi14/any-auth/password"
	"github.com/neghi14/any-auth/store/memstore"
	"github.com/neghi14/any-auth/totp"
)

const (
	baseURL       = "http://localhost:8080"
	adminPassword = "ChangeMe123"
	oauthCallback = baseURL + "/auth/oauth/callback"
)

type server struct {
	authn  *auth.Auth
	kind   auth.Kind
	admins map[string]struct{} // application-owned profile data
}

func main() {
	ctx := context.Background()

	kind := auth.Email
	if strings.EqualFold(os.Getenv("AUTH_IDENTIFIER"), "phone") {
		kind = auth.Phone
	}
	phoneRegion := os.Getenv("AUTH_PHONE_REGION")
	if phoneRegion == "" {
		phoneRegion = "US"
	}
	adminIdentifier := os.Getenv("AUTH_ADMIN")
	if adminIdentifier == "" {
		if kind == auth.Phone {
			adminIdentifier = "+16502530000"
		} else {
			adminIdentifier = "admin@example.com"
		}
	}
	oauthIdentifier := "oauth@example.com"
	if kind == auth.Phone {
		oauthIdentifier = "+14155552671"
	}

	store := memstore.New()

	passwords, err := password.New()
	if err != nil {
		log.Fatal(err)
	}
	twoFactor, err := totp.New(
		totp.WithIssuer("AnyAuth Demo"),
		totp.WithKey([]byte("0123456789abcdef0123456789abcdef")),
	)
	if err != nil {
		log.Fatal(err)
	}

	var seedCode string
	links, err := magiclink.New(magiclink.WithNotify(func(_ context.Context, target auth.Target, challenge auth.ChallengeKey, token string) error {
		log.Printf(
			"MAGIC LINK %s: %s/auth/magic/consume?challenge=%s&token=%s",
			target.Identifier, baseURL, challenge, token,
		)
		return nil
	}))
	if err != nil {
		log.Fatal(err)
	}
	codes, err := otp.New(
		otp.WithHashKey("demo", []byte("0123456789abcdef0123456789abcdef")),
		otp.WithNotify(func(_ context.Context, target auth.Target, challenge auth.ChallengeKey, code string) error {
			seedCode = code
			log.Printf("OTP %s: %s (challenge=%s)", target.Identifier, code, challenge)
			return nil
		}),
	)
	if err != nil {
		log.Fatal(err)
	}

	options := []auth.Option{
		auth.WithIdentifier(kind),
		auth.WithPhoneRegion(phoneRegion),
		auth.WithCredential(passwords),
		auth.WithCredential(twoFactor),
		auth.WithCredential(apikey.New()),
		auth.WithVerification(codes),
		auth.WithOAuth(demoOAuth{external: auth.OAuthIdentity{
			Provider:   "demo",
			Subject:    "demo-subject",
			Kind:       kind,
			Identifier: oauthIdentifier,
			Verified:   true,
		}}),
		auth.WithOAuthStateKey([]byte("0123456789abcdef0123456789abcdef")),
		auth.WithSessionTTL(24 * time.Hour),
	}
	if kind == auth.Email {
		options = append(options, auth.WithVerification(links))
	}

	authn, err := auth.New(store, options...)
	if err != nil {
		log.Fatal(err)
	}

	admin, _, err := authn.RegisterIdentity(ctx, adminIdentifier, auth.MethodPassword, adminPassword)
	if err != nil {
		log.Fatal(err)
	}
	challenge, err := authn.StartVerification(ctx, auth.MethodOTP, auth.PurposeVerifyIdentifier, adminIdentifier)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := authn.CompleteVerification(ctx, challenge, seedCode); err != nil {
		log.Fatal(err)
	}

	s := &server{
		authn:  authn,
		kind:   kind,
		admins: map[string]struct{}{admin.ID: {}},
	}
	log.Printf("identifier kind: %s", kind)
	log.Println("demo admin:", adminIdentifier, "/", adminPassword)
	log.Println("listening on", baseURL)
	if err := http.ListenAndServe(":8080", s.routes()); err != nil {
		log.Fatal(err)
	}
}

// demoOAuth is a local fake provider. A real provider replaces AuthorizeURL
// and Exchange; the auth core owns state and account linking. Its identifier is
// deliberately different from the seeded admin, so the callback creates a new
// identity by signup. An existing email is never auto-linked: an already
// registered user signs in first and uses StartOAuthLink/CompleteOAuthLink to
// attach the provider explicitly.
type demoOAuth struct {
	external auth.OAuthIdentity
}

func (demoOAuth) Provider() string { return "demo" }

func (demoOAuth) AuthorizeURL(_ context.Context, state, redirectURI string) (string, error) {
	values := url.Values{}
	values.Set("state", state)
	values.Set("redirect_uri", redirectURI)
	return baseURL + "/oauth/demo/authorize?" + values.Encode(), nil
}

func (p demoOAuth) Exchange(_ context.Context, code, _ string) (auth.OAuthIdentity, error) {
	if code != "demo-code" {
		return auth.OAuthIdentity{}, errors.New("invalid oauth code")
	}
	return p.external, nil
}

type ctxKey int

const authKey ctxKey = iota

type requestAuth struct {
	identity auth.Identity
	session  auth.Session
	token    string
}

type sessionResponse struct {
	Token     string    `json:"token"`
	AMR       auth.AMR  `json:"amr"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"service":    "any-auth net/http end-to-end example",
			"identifier": string(s.kind),
		})
	})

	mux.HandleFunc("POST /auth/password/login", s.passwordLogin)
	mux.HandleFunc("POST /auth/password/register", s.passwordRegister)
	mux.HandleFunc("POST /auth/password/verify/request", s.startVerification(auth.MethodOTP, auth.PurposeVerifyIdentifier))
	mux.HandleFunc("POST /auth/password/verify/complete", s.completeVerification)
	mux.HandleFunc("POST /auth/password/reset/request", s.startVerification(auth.MethodOTP, auth.PurposeResetPassword))
	mux.HandleFunc("POST /auth/password/reset/complete", s.completePasswordReset)

	if s.kind == auth.Email {
		mux.HandleFunc("POST /auth/magic/request", s.startVerification(auth.MethodMagicLink, auth.PurposeLogin))
		mux.HandleFunc("GET /auth/magic/consume", s.consumeMagicLink)
	}

	mux.HandleFunc("POST /auth/otp/request", s.startVerification(auth.MethodOTP, auth.PurposeLogin))
	mux.HandleFunc("POST /auth/otp/verify", s.completeVerification)

	mux.HandleFunc("POST /auth/api-key/login", s.apiKeyLogin)

	mux.HandleFunc("GET /auth/oauth/begin", s.beginOAuth)
	mux.HandleFunc("GET /auth/oauth/callback", s.oauthCallback)
	mux.HandleFunc("GET /oauth/demo/authorize", s.demoAuthorize)

	mux.Handle("GET /me", s.authenticate(http.HandlerFunc(s.me)))
	mux.Handle("POST /auth/logout", s.authenticate(http.HandlerFunc(s.logout)))
	mux.Handle("POST /auth/api-keys", s.authenticate(http.HandlerFunc(s.createAPIKey)))
	mux.Handle("POST /auth/totp/step-up", s.authenticate(http.HandlerFunc(s.stepUp)))

	mux.Handle("POST /admin/totp/enroll", s.authenticate(s.requireAdmin(
		requireAMR(auth.MethodPassword)(http.HandlerFunc(s.enrollTOTP)),
	)))
	mux.Handle("POST /admin/totp/confirm", s.authenticate(s.requireAdmin(
		requireAMR(auth.MethodPassword)(http.HandlerFunc(s.confirmTOTP)),
	)))
	mux.Handle("GET /admin", s.authenticate(s.requireAdmin(
		requireAMR(auth.MethodPassword, auth.MethodTOTP)(http.HandlerFunc(s.adminHome)),
	)))

	return mux
}

func (s *server) passwordLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	result, err := s.authn.AuthenticateCredential(r.Context(), auth.MethodPassword, req.Identifier, req.Password)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	s.issueSession(w, r, result, 15*time.Minute)
}

func (s *server) passwordRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	user, _, err := s.authn.RegisterIdentity(r.Context(), req.Identifier, auth.MethodPassword, req.Password)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	challenge, err := s.authn.StartVerification(r.Context(), auth.MethodOTP, auth.PurposeVerifyIdentifier, user.Identifier)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"challenge": string(challenge), "status": "sent"})
}

// startVerification builds a challenge request for an OTP or magic-link
// method. The identifier is JSON "identifier" so the same routes work for
// email and phone.
func (s *server) startVerification(method auth.Method, purpose auth.Purpose) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Identifier string `json:"identifier"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		challenge, err := s.authn.StartVerification(r.Context(), method, purpose, req.Identifier)
		if err != nil {
			writeAuthError(w, err)
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"challenge": string(challenge), "status": "sent"})
	}
}

func (s *server) completeVerification(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	result, ok := s.completeChallenge(w, r, req.Challenge, req.Code)
	if !ok {
		return
	}
	s.issueSession(w, r, result, 0)
}

func (s *server) consumeMagicLink(w http.ResponseWriter, r *http.Request) {
	result, ok := s.completeChallenge(
		w,
		r,
		r.URL.Query().Get("challenge"),
		r.URL.Query().Get("token"),
	)
	if !ok {
		return
	}
	s.issueSession(w, r, result, 0)
}

func (s *server) completeChallenge(w http.ResponseWriter, r *http.Request, challenge, proof string) (auth.Result, bool) {
	result, err := s.authn.CompleteVerification(r.Context(), auth.ChallengeKey(challenge), proof)
	if err != nil {
		writeAuthError(w, err)
		return auth.Result{}, false
	}
	return result, true
}

func (s *server) completePasswordReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge   string `json:"challenge"`
		Code        string `json:"code"`
		NewPassword string `json:"new_password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	result, ok := s.completeChallenge(w, r, req.Challenge, req.Code)
	if !ok {
		return
	}
	if _, err := s.authn.EnrollCredential(r.Context(), result.Identity.ID, auth.MethodPassword, req.NewPassword); err != nil {
		writeAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) createAPIKey(w http.ResponseWriter, r *http.Request) {
	reqAuth := authFrom(r.Context())
	setup, err := s.authn.EnrollCredential(r.Context(), reqAuth.identity.ID, auth.MethodAPIKey, "")
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"api_key": setup.Secret})
}

func (s *server) apiKeyLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		APIKey string `json:"api_key"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	result, err := s.authn.AuthenticateCredentialBySecret(r.Context(), auth.MethodAPIKey, req.APIKey)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	s.issueSession(w, r, result, 0)
}

func (s *server) enrollTOTP(w http.ResponseWriter, r *http.Request) {
	reqAuth := authFrom(r.Context())
	setup, err := s.authn.EnrollCredential(r.Context(), reqAuth.identity.ID, auth.MethodTOTP, "")
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": setup.Secret, "url": setup.URL})
}

func (s *server) confirmTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	reqAuth := authFrom(r.Context())
	if err := s.authn.ConfirmCredential(r.Context(), reqAuth.identity.ID, auth.MethodTOTP, req.Code); err != nil {
		writeAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) stepUp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	reqAuth := authFrom(r.Context())
	session, err := s.authn.StepUpSession(r.Context(), reqAuth.token, auth.MethodTOTP, req.Code)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"amr": session.AMR})
}

func (s *server) me(w http.ResponseWriter, r *http.Request) {
	reqAuth := authFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"identity": map[string]any{
			"id":         reqAuth.identity.ID,
			"kind":       reqAuth.identity.Kind,
			"identifier": reqAuth.identity.Identifier,
			"verified":   reqAuth.identity.Verified,
			"status":     reqAuth.identity.Status,
		},
		"amr":        reqAuth.session.AMR,
		"expires_at": reqAuth.session.ExpiresAt,
	})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	reqAuth := authFrom(r.Context())
	if err := s.authn.RevokeSession(r.Context(), reqAuth.token); err != nil {
		writeAuthError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) adminHome(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"role": "admin"})
}

func (s *server) beginOAuth(w http.ResponseWriter, r *http.Request) {
	_, target, err := s.authn.StartOAuth(r.Context(), "demo", oauthCallback)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *server) demoAuthorize(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	redirect := r.URL.Query().Get("redirect_uri")
	if state == "" || !strings.HasPrefix(redirect, baseURL+"/") {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	target, err := url.Parse(redirect)
	if err != nil {
		http.Error(w, "invalid redirect", http.StatusBadRequest)
		return
	}
	values := target.Query()
	values.Set("state", state)
	values.Set("code", "demo-code")
	target.RawQuery = values.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (s *server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	result, err := s.authn.CompleteOAuth(
		r.Context(),
		"demo",
		r.URL.Query().Get("state"),
		r.URL.Query().Get("code"),
		oauthCallback,
	)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	s.issueSession(w, r, result, 0)
}

func (s *server) issueSession(w http.ResponseWriter, r *http.Request, result auth.Result, ttl time.Duration) {
	token, session, err := s.authn.IssueSession(r.Context(), result.Identity, result.AMR, ttl)
	if err != nil {
		writeAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		Token:     token,
		AMR:       session.AMR,
		ExpiresAt: session.ExpiresAt,
	})
}

func (s *server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || bearer == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		identity, session, err := s.authn.VerifySession(r.Context(), bearer)
		if err != nil {
			if isUnauthorized(err) {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			writeAuthError(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), authKey, requestAuth{identity: identity, session: session, token: bearer})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqAuth := authFrom(r.Context())
		if _, ok := s.admins[reqAuth.identity.ID]; !ok {
			writeError(w, http.StatusForbidden, "admin profile required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireAMR(methods ...auth.Method) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqAuth := authFrom(r.Context())
			if !reqAuth.session.AMR.Contains(methods...) {
				writeError(w, http.StatusForbidden, "additional authentication required")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func authFrom(ctx context.Context) requestAuth {
	reqAuth, _ := ctx.Value(authKey).(requestAuth)
	return reqAuth
}

func isUnauthorized(err error) bool {
	return errors.Is(err, auth.ErrSessionNotFound) ||
		errors.Is(err, auth.ErrSessionExpired) ||
		errors.Is(err, auth.ErrIdentitySuspended)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrInvalidIdentifier):
		writeError(w, http.StatusBadRequest, "invalid identifier")
	case errors.Is(err, auth.ErrInvalidKind):
		writeError(w, http.StatusBadRequest, "invalid identifier kind")
	case errors.Is(err, auth.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "too many requests")
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid credentials")
	case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrInvalidCode):
		writeError(w, http.StatusBadRequest, "invalid or expired challenge")
	case errors.Is(err, auth.ErrIdentitySuspended):
		writeError(w, http.StatusForbidden, "identity suspended")
	case errors.Is(err, auth.ErrOAuthState):
		writeError(w, http.StatusBadRequest, "invalid oauth state")
	case errors.Is(err, auth.ErrAccountLinkingRequired):
		writeError(w, http.StatusConflict, "sign in and link this provider explicitly")
	case errors.Is(err, auth.ErrIdentifierTaken):
		writeError(w, http.StatusConflict, "identifier already registered")
	case errors.Is(err, auth.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, password.ErrWeakPassword):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, totp.ErrNotEnabled):
		writeError(w, http.StatusConflict, "totp is not enabled")
	default:
		log.Printf("nethttp example: %v", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
