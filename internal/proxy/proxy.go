package proxy

import (
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/utkarshkhanna2609/edge-gateway/internal/auth"
	"github.com/utkarshkhanna2609/edge-gateway/internal/middleware"
)

// New returns a reverse proxy that strips the given path prefix and signs
// the forwarded user context. Downstream services trust x-user-id/x-user-email
// only after verifying x-user-sig with the same INTERNAL_HMAC_SECRET.
func New(target *url.URL, stripPrefix string, hmacSecret []byte) http.Handler {
	rp := httputil.NewSingleHostReverseProxy(target)

	originalDirector := rp.Director
	rp.Director = func(r *http.Request) {
		originalDirector(r)
		r.Host = target.Host

		if stripPrefix != "" && len(r.URL.Path) >= len(stripPrefix) && r.URL.Path[:len(stripPrefix)] == stripPrefix {
			r.URL.Path = r.URL.Path[len(stripPrefix):]
			if r.URL.Path == "" {
				r.URL.Path = "/"
			}
		}

		// Strip any client-supplied identity headers — only the gateway is
		// allowed to set them, signed.
		r.Header.Del("X-User-Id")
		r.Header.Del("X-User-Email")
		r.Header.Del("X-User-Sig")

		if user, ok := middleware.UserFromContext(r.Context()); ok {
			reqID := middleware.RequestIDFromContext(r.Context())
			sig := auth.SignContext(hmacSecret, user.ID, user.Email, reqID)
			r.Header.Set("X-User-Id", user.ID)
			r.Header.Set("X-User-Email", user.Email)
			r.Header.Set("X-User-Sig", sig)
			r.Header.Set("X-Request-Id", reqID)
		}
	}

	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, `{"error":"upstream_unavailable"}`, http.StatusBadGateway)
	}

	return rp
}
