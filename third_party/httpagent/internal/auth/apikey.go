package auth

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// APIKeyProvider implements API Key authentication via header or query parameter.
type APIKeyProvider struct {
	HeaderName string
	Value      string
	IsQuery    bool
	QueryParam string
}

// NewAPIKeyAuth creates an APIKeyAuth provider from key specifications.
// Format: "HeaderName:Value" for header-based, "query:Value" for query param,
// or "query:ParamName:Value" for custom query param name.
// Only one API key is supported; additional keys are ignored with a warning.
func NewAPIKeyAuth(keys []string) (*APIKeyProvider, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("at least one API key is required")
	}
	if len(keys) > 1 {
		return nil, fmt.Errorf("only one --auth-apikey is supported; use -H for additional custom headers")
	}

	spec := keys[0]
	parts := strings.SplitN(spec, ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("API key requires 'HeaderName:Value' or 'query:Value' format, got: %s", spec)
	}

	name := strings.TrimSpace(parts[0])
	value := strings.TrimSpace(parts[1])

	if strings.EqualFold(name, "query") {
		// Support query:Value and query:ParamName:Value
		if strings.Contains(value, ":") {
			subParts := strings.SplitN(value, ":", 2)
			return &APIKeyProvider{
				IsQuery:    true,
				QueryParam: strings.TrimSpace(subParts[0]),
				Value:      strings.TrimSpace(subParts[1]),
			}, nil
		}
		return &APIKeyProvider{
			IsQuery:    true,
			QueryParam: "api_key",
			Value:      value,
		}, nil
	}

	return &APIKeyProvider{
		HeaderName: name,
		Value:      value,
	}, nil
}

func (a *APIKeyProvider) Apply(req *http.Request) error {
	if a.IsQuery {
		// Query parameter is applied in request builder
		return nil
	}
	req.Header.Set(a.HeaderName, a.Value)
	return nil
}

// ApplyToURL modifies the URL to include the API key query parameter.
func (a *APIKeyProvider) ApplyToURL(u *url.URL) *url.URL {
	if !a.IsQuery || a.QueryParam == "" {
		return u
	}
	q := u.Query()
	q.Set(a.QueryParam, a.Value)
	u.RawQuery = q.Encode()
	return u
}

func (a *APIKeyProvider) Name() string { return "apikey" }
