package auth

import (
	"fmt"
	"net/http"
)

// BearerAuth implements Bearer token authentication.
type BearerAuth struct {
	Token string
}

// NewBearerAuth creates a BearerAuth provider from a token string.
func NewBearerAuth(token string) (*BearerAuth, error) {
	if token == "" {
		return nil, fmt.Errorf("bearer token cannot be empty")
	}
	return &BearerAuth{Token: token}, nil
}

func (b *BearerAuth) Apply(req *http.Request) error {
	req.Header.Set("Authorization", "Bearer "+b.Token)
	return nil
}

func (b *BearerAuth) Name() string { return "bearer" }
