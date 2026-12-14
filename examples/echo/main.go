// Command echo shows how to wire any-auth into echo: magic-link login, an
// authenticated route, and an AMR-gated admin route. For the full end-to-end
// reference, see examples/nethttp.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/magiclink"
	"github.com/neghi14/any-auth/store/memstore"
)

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

	e := echo.New()
	e.POST("/auth/magic/request", func(c echo.Context) error {
		var req struct {
			Email string `json:"email"`
		}
		if err := c.Bind(&req); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		if _, err := authn.StartVerification(c.Request().Context(), auth.MethodMagicLink, auth.PurposeLogin, req.Email); err != nil {
			return authError(err)
		}
		return c.NoContent(http.StatusAccepted)
	})

	e.GET("/auth/magic/consume", func(c echo.Context) error {
		result, err := authn.CompleteVerification(
			c.Request().Context(),
			auth.ChallengeKey(c.QueryParam("challenge")),
			c.QueryParam("token"),
		)
		if err != nil {
			return authError(err)
		}
		token, session, err := authn.IssueSession(c.Request().Context(), result.Identity, result.AMR, 0)
		if err != nil {
			return authError(err)
		}
		return c.JSON(http.StatusOK, map[string]any{"token": token, "amr": session.AMR})
	})

	e.GET("/me", func(c echo.Context) error {
		reqAuth := c.Get("auth").(requestAuth)
		return c.JSON(http.StatusOK, map[string]any{
			"id":    reqAuth.identity.ID,
			"email": reqAuth.identity.Identifier,
			"amr":   reqAuth.session.AMR,
		})
	}, authenticate(authn))

	e.GET("/admin", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"role": "admin"})
	}, authenticate(authn), requireAMR(auth.MethodPassword, auth.MethodTOTP))

	log.Println("listening on http://localhost:8080")
	e.Logger.Fatal(e.Start(":8080"))
}

func authenticate(authn *auth.Auth) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			bearer, ok := strings.CutPrefix(c.Request().Header.Get("Authorization"), "Bearer ")
			if !ok || bearer == "" {
				return echo.ErrUnauthorized
			}
			identity, session, err := authn.VerifySession(c.Request().Context(), bearer)
			if err != nil {
				if errors.Is(err, auth.ErrSessionNotFound) ||
					errors.Is(err, auth.ErrSessionExpired) ||
					errors.Is(err, auth.ErrIdentitySuspended) {
					return echo.ErrUnauthorized
				}
				log.Printf("echo example: %v", err)
				return echo.NewHTTPError(http.StatusInternalServerError, "internal error")
			}
			c.Set("auth", requestAuth{identity: identity, session: session})
			return next(c)
		}
	}
}

func requireAMR(required ...auth.Method) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			reqAuth, ok := c.Get("auth").(requestAuth)
			if !ok || !reqAuth.session.AMR.Contains(required...) {
				return echo.NewHTTPError(http.StatusForbidden, "additional authentication required")
			}
			return next(c)
		}
	}
}

func authError(err error) error {
	switch {
	case errors.Is(err, auth.ErrInvalidIdentifier):
		return echo.NewHTTPError(http.StatusBadRequest, "invalid identifier")
	case errors.Is(err, auth.ErrRateLimited):
		return echo.NewHTTPError(http.StatusTooManyRequests, "too many requests")
	case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrInvalidCode):
		return echo.NewHTTPError(http.StatusBadRequest, "invalid or expired code")
	case errors.Is(err, auth.ErrIdentitySuspended):
		return echo.NewHTTPError(http.StatusForbidden, "identity suspended")
	default:
		log.Printf("echo example: %v", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "internal error")
	}
}
