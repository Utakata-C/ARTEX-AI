package auth

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
)

// BasicAuth implements HTTP Basic authentication.
type BasicAuth struct {
	Username string
	Password string
}

// NewBasicAuth creates a BasicAuth provider from a "user:password" string.
func NewBasicAuth(creds string) (*BasicAuth, error) {
	parts := strings.SplitN(creds, ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("basic auth requires 'user:password' format, got: %s", creds)
	}
	return &BasicAuth{
		Username: parts[0],
		Password: parts[1],
	}, nil
}

func (b *BasicAuth) Apply(req *http.Request) error {
	auth := base64.StdEncoding.EncodeToString([]byte(b.Username + ":" + b.Password))
	req.Header.Set("Authorization", "Basic "+auth)
	return nil
}

func (b *BasicAuth) Name() string { return "basic" }
