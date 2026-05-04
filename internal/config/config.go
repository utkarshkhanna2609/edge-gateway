package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Port    string
	Env     string
	LogLevel string

	CORSOrigins []string

	JWTPublicKey *rsa.PublicKey
	JWTIssuer    string
	JWTAudience  string

	RedisURL          string
	RateLimitWindow   time.Duration
	RateLimitMaxRequests int

	IdentityServiceURL *url.URL
	BillingServiceURL  *url.URL

	InternalHMACSecret []byte
}

func Load() (*Config, error) {
	port := getenv("PORT", "4000")

	pubPath := mustGet("JWT_PUBLIC_KEY_PATH")
	pubKey, err := loadRSAPublicKey(pubPath)
	if err != nil {
		return nil, fmt.Errorf("load JWT public key: %w", err)
	}

	identityURL, err := url.Parse(mustGet("IDENTITY_SERVICE_URL"))
	if err != nil {
		return nil, fmt.Errorf("invalid IDENTITY_SERVICE_URL: %w", err)
	}
	billingURL, err := url.Parse(mustGet("BILLING_SERVICE_URL"))
	if err != nil {
		return nil, fmt.Errorf("invalid BILLING_SERVICE_URL: %w", err)
	}

	windowSec, _ := strconv.Atoi(getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
	maxReq, _ := strconv.Atoi(getenv("RATE_LIMIT_MAX_REQUESTS", "120"))

	hmacSecret := mustGet("INTERNAL_HMAC_SECRET")
	if len(hmacSecret) < 16 {
		return nil, errors.New("INTERNAL_HMAC_SECRET must be at least 16 bytes")
	}

	origins := strings.Split(getenv("CORS_ORIGINS", "*"), ",")

	return &Config{
		Port:                 port,
		Env:                  getenv("ENV", "development"),
		LogLevel:             getenv("LOG_LEVEL", "info"),
		CORSOrigins:          origins,
		JWTPublicKey:         pubKey,
		JWTIssuer:            mustGet("JWT_ISSUER"),
		JWTAudience:          mustGet("JWT_AUDIENCE"),
		RedisURL:             mustGet("REDIS_URL"),
		RateLimitWindow:      time.Duration(windowSec) * time.Second,
		RateLimitMaxRequests: maxReq,
		IdentityServiceURL:   identityURL,
		BillingServiceURL:    billingURL,
		InternalHMACSecret:   []byte(hmacSecret),
	}, nil
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func mustGet(k string) string {
	v := os.Getenv(k)
	if v == "" {
		fmt.Fprintf(os.Stderr, "missing required env var %s\n", k)
		os.Exit(1)
	}
	return v
}

func loadRSAPublicKey(path string) (*rsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return rsaPub, nil
}
