package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// SignContext produces the HMAC signature that downstream services verify
// to trust the user-context headers we forward. Canonical input:
//
//	userID + "\n" + email + "\n" + requestID
func SignContext(secret []byte, userID, email, requestID string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(userID))
	mac.Write([]byte("\n"))
	mac.Write([]byte(email))
	mac.Write([]byte("\n"))
	mac.Write([]byte(requestID))
	return hex.EncodeToString(mac.Sum(nil))
}
