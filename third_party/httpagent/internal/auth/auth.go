package auth

import (
	"fmt"
	"net/http"

	"httpagent/pkg/model"
)

// AuthProvider is the interface for applying authentication to HTTP requests.
type AuthProvider interface {
	// Apply modifies the request to include authentication credentials.
	Apply(req *http.Request) error

	// Name returns the auth method name.
	Name() string
}

// NoAuth is a no-op auth provider.
type NoAuth struct{}

func (n *NoAuth) Apply(req *http.Request) error { return nil }
func (n *NoAuth) Name() string                  { return "none" }

// NewAuthProvider creates the appropriate AuthProvider from options.
func NewAuthProvider(opts model.Options) (AuthProvider, error) {
	methods := 0
	if opts.AuthBasic != "" {
		methods++
	}
	if opts.AuthBearer != "" {
		methods++
	}
	if len(opts.AuthAPIKey) > 0 {
		methods++
	}
	if opts.AuthDigest != "" {
		methods++
	}

	if methods > 1 {
		return nil, fmt.Errorf("conflicting auth methods: only one of --auth-basic, --auth-bearer, --auth-apikey, --auth-digest can be used")
	}

	if opts.AuthBasic != "" {
		return NewBasicAuth(opts.AuthBasic)
	}
	if opts.AuthBearer != "" {
		return NewBearerAuth(opts.AuthBearer)
	}
	if len(opts.AuthAPIKey) > 0 {
		return NewAPIKeyAuth(opts.AuthAPIKey)
	}
	if opts.AuthDigest != "" {
		return NewDigestAuth(opts.AuthDigest)
	}

	return &NoAuth{}, nil
}
