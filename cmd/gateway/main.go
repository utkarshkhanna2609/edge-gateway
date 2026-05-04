package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"

	"github.com/utkarshkhanna2609/edge-gateway/internal/auth"
	"github.com/utkarshkhanna2609/edge-gateway/internal/config"
	mw "github.com/utkarshkhanna2609/edge-gateway/internal/middleware"
	"github.com/utkarshkhanna2609/edge-gateway/internal/proxy"
	"github.com/utkarshkhanna2609/edge-gateway/internal/ratelimit"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}

	level, _ := zerolog.ParseLevel(cfg.LogLevel)
	zerolog.SetGlobalLevel(level)
	logger := zerolog.New(os.Stdout).With().Timestamp().Str("service", "edge-gateway").Logger()

	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		logger.Fatal().Err(err).Msg("invalid REDIS_URL")
	}
	rdb := redis.NewClient(redisOpts)
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		logger.Warn().Err(err).Msg("redis ping failed; rate limit will fail-open")
	}

	limiter := ratelimit.New(rdb, cfg.RateLimitWindow, cfg.RateLimitMaxRequests)
	verifier := auth.NewVerifier(cfg.JWTPublicKey, cfg.JWTIssuer, cfg.JWTAudience)

	r := chi.NewRouter()
	r.Use(mw.RequestID)
	r.Use(mw.AccessLog(logger))
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   cfg.CORSOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type", "X-Request-ID"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	// Public auth endpoints: no JWT required, but still rate limited.
	r.Group(func(pub chi.Router) {
		pub.Use(limiter.Middleware)
		pub.Mount("/api/auth",
			proxy.New(cfg.IdentityServiceURL, "/api/auth", cfg.InternalHMACSecret),
		)
	})

	// Protected endpoints: JWT required, then rate limited per user.
	r.Group(func(priv chi.Router) {
		priv.Use(mw.RequireJWT(verifier))
		priv.Use(limiter.Middleware)
		priv.Mount("/api/users",
			proxy.New(cfg.IdentityServiceURL, "/api/users", cfg.InternalHMACSecret),
		)
		priv.Mount("/api/billing",
			proxy.New(cfg.BillingServiceURL, "/api/billing", cfg.InternalHMACSecret),
		)
	})

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           r,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		logger.Info().Str("addr", srv.Addr).Msg("listening")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal().Err(err).Msg("server failed")
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	logger.Info().Msg("shutting down")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	_ = rdb.Close()
}
