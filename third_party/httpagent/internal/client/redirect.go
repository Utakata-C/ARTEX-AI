package client

import (
	"fmt"
	"net/http"

	"httpagent/pkg/model"
)

// NewRedirectPolicy creates a redirect policy function from options.
func NewRedirectPolicy(opts model.Options) func(*http.Request, []*http.Request) error {
	switch opts.Redirect {
	case "none":
		return func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	case "limit":
		maxRedirects := opts.MaxRedirects
		if maxRedirects <= 0 {
			maxRedirects = 10
		}
		return func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return nil
		}
	default: // "follow"
		maxRedirects := opts.MaxRedirects
		if maxRedirects <= 0 {
			maxRedirects = 10
		}
		return func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return nil
		}
	}
}
