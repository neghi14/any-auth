// Command gin shows how to wire any-auth into gin: magic-link login, an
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

	"github.com/gin-gonic/gin"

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

	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())
	r.POST("/auth/magic/request", func(c *gin.Context) {
		var req struct {
			Email string `json:"email"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		if _, err := authn.StartVerification(c.Request.Context(), auth.MethodMagicLink, auth.PurposeLogin, req.Email); err != nil {
			c.JSON(authStatus(err), gin.H{"error": "authentication failed"})
			return
		}
		c.Status(http.StatusAccepted)
	})

	r.GET("/auth/magic/consume", func(c *gin.Context) {
		result, err := authn.CompleteVerification(
			c.Request.Context(),
			auth.ChallengeKey(c.Query("challenge")),
			c.Query("token"),
		)
		if err != nil {
			c.JSON(authStatus(err), gin.H{"error": "authentication failed"})
			return
		}
		token, session, err := authn.IssueSession(c.Request.Context(), result.Identity, result.AMR, 0)
		if err != nil {
			c.JSON(authStatus(err), gin.H{"error": "authentication failed"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"token": token, "amr": session.AMR})
	})

	r.GET("/me", authenticate(authn), func(c *gin.Context) {
		reqAuth := c.MustGet("auth").(requestAuth)
		c.JSON(http.StatusOK, gin.H{
			"id":    reqAuth.identity.ID,
			"email": reqAuth.identity.Identifier,
			"amr":   reqAuth.session.AMR,
		})
	})

	r.GET("/admin", authenticate(authn), requireAMR(auth.MethodPassword, auth.MethodTOTP), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"role": "admin"})
	})

	log.Println("listening on http://localhost:8080")
	if err := r.Run(":8080"); err != nil {
		log.Fatal(err)
	}
}

func authenticate(authn *auth.Auth) gin.HandlerFunc {
	return func(c *gin.Context) {
		bearer, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
		if !ok || bearer == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
			return
		}
		identity, session, err := authn.VerifySession(c.Request.Context(), bearer)
		if err != nil {
			if errors.Is(err, auth.ErrSessionNotFound) ||
				errors.Is(err, auth.ErrSessionExpired) ||
				errors.Is(err, auth.ErrIdentitySuspended) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthorized"})
				return
			}
			log.Printf("gin example: %v", err)
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
			return
		}
		c.Set("auth", requestAuth{identity: identity, session: session})
		c.Next()
	}
}

func requireAMR(required ...auth.Method) gin.HandlerFunc {
	return func(c *gin.Context) {
		value, exists := c.Get("auth")
		reqAuth, ok := value.(requestAuth)
		if !exists || !ok || !reqAuth.session.AMR.Contains(required...) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "additional authentication required"})
			return
		}
		c.Next()
	}
}

func authStatus(err error) int {
	switch {
	case errors.Is(err, auth.ErrInvalidIdentifier):
		return http.StatusBadRequest
	case errors.Is(err, auth.ErrRateLimited):
		return http.StatusTooManyRequests
	case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrInvalidCode):
		return http.StatusBadRequest
	case errors.Is(err, auth.ErrIdentitySuspended):
		return http.StatusForbidden
	default:
		log.Printf("gin example: %v", err)
		return http.StatusInternalServerError
	}
}
