package session

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// PersistentCookieJar wraps http.CookieJar with disk persistence.
type PersistentCookieJar struct {
	Jar  http.CookieJar
	name string
	dir  string

	// domainSchemes records the scheme each cookie domain was first seen with,
	// so cookies can be replayed under the right URL without assuming https.
	domainSchemes map[string]string

	mu sync.Mutex
}

// CookieData is the serializable form of a cookie for persistence.
type CookieData struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain"`
	Path     string    `json:"path"`
	Expires  time.Time `json:"expires,omitempty"`
	Secure   bool      `json:"secure"`
	HTTPOnly bool      `json:"http_only"`
}

// CookiesFile is the JSON structure stored on disk.
type CookiesFile struct {
	SessionName string       `json:"session_name"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
	Cookies     []CookieData `json:"cookies"`
}

func (j *PersistentCookieJar) sessionPath() string {
	return filepath.Join(j.dir, j.name+".json")
}

// SetCookies implements http.CookieJar, remembering the scheme per domain.
func (j *PersistentCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.Jar.SetCookies(u, cookies)

	j.mu.Lock()
	if j.domainSchemes == nil {
		j.domainSchemes = make(map[string]string)
	}
	for _, c := range cookies {
		domain := c.Domain
		if domain == "" && u != nil {
			domain = u.Hostname()
		}
		if domain == "" {
			continue
		}
		if _, ok := j.domainSchemes[domain]; !ok {
			scheme := "http"
			if u != nil && u.Scheme != "" {
				scheme = u.Scheme
			}
			j.domainSchemes[domain] = scheme
		}
	}
	j.mu.Unlock()
}

// Cookies implements http.CookieJar.
func (j *PersistentCookieJar) Cookies(u *url.URL) []*http.Cookie {
	return j.Jar.Cookies(u)
}

// cookieURLs returns every host URL that cookies may have been stored under.
// A cookie jar keyed by URL cannot be enumerated, so the domains observed while
// running plus the domains already in the session file are reconstructed.
func (j *PersistentCookieJar) cookieURLs() []*url.URL {
	j.mu.Lock()
	domains := make(map[string]string, len(j.domainSchemes))
	for domain, scheme := range j.domainSchemes {
		domains[domain] = scheme
	}
	j.mu.Unlock()

	var urls []*url.URL
	for domain, scheme := range domains {
		if scheme == "" {
			scheme = "http"
		}
		urls = append(urls, &url.URL{Scheme: scheme, Host: domain})
	}
	sort.Slice(urls, func(a, b int) bool { return urls[a].Host < urls[b].Host })
	return urls
}

// snapshot returns every cookie currently held by the jar, deduplicated by
// name+domain+path so the same cookie seen through several URLs is saved once.
//
// A host-only cookie carries no Domain attribute, and net/http's jar returns it
// with an empty Domain; the domain it was served from is recovered from the URL
// it was read through, otherwise the cookie could never be replayed.
func (j *PersistentCookieJar) snapshot() []CookieData {
	seen := make(map[string]bool)
	var out []CookieData
	for _, u := range j.cookieURLs() {
		for _, c := range j.Jar.Cookies(u) {
			domain := c.Domain
			if domain == "" {
				domain = u.Hostname()
			}
			key := c.Name + "\x00" + domain + "\x00" + c.Path
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, CookieData{
				Name:     c.Name,
				Value:    c.Value,
				Domain:   domain,
				Path:     c.Path,
				Expires:  c.Expires,
				Secure:   c.Secure,
				HTTPOnly: c.HttpOnly,
			})
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Domain != out[b].Domain {
			return out[a].Domain < out[b].Domain
		}
		if out[a].Path != out[b].Path {
			return out[a].Path < out[b].Path
		}
		return out[a].Name < out[b].Name
	})
	return out
}

// save persists cookies to a JSON file.
func (j *PersistentCookieJar) save() error {
	cookies := j.snapshot()

	// Preserve the original creation time when updating an existing session.
	createdAt := time.Now()
	if data, err := os.ReadFile(j.sessionPath()); err == nil {
		var existing CookiesFile
		if json.Unmarshal(data, &existing) == nil && !existing.CreatedAt.IsZero() {
			createdAt = existing.CreatedAt
		}
	}

	file := CookiesFile{
		SessionName: j.name,
		CreatedAt:   createdAt,
		UpdatedAt:   time.Now(),
		Cookies:     cookies,
	}

	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal cookies: %w", err)
	}

	if err := os.WriteFile(j.sessionPath(), data, 0600); err != nil {
		return fmt.Errorf("failed to write session file: %w", err)
	}

	return nil
}

// load reads cookies from a JSON file and populates the jar.
func (j *PersistentCookieJar) load() error {
	data, err := os.ReadFile(j.sessionPath())
	if err != nil {
		return err
	}

	var file CookiesFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("failed to parse session file: %w", err)
	}

	if j.domainSchemes == nil {
		j.domainSchemes = make(map[string]string)
	}

	for _, c := range file.Cookies {
		cookie := &http.Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			Expires:  c.Expires,
			Secure:   c.Secure,
			HttpOnly: c.HTTPOnly,
		}
		// Cookies are replayed through the domain they belong to. The scheme only
		// matters for jar matching on secure cookies; the original request scheme
		// is not persisted, so https is assumed for secure cookies and http
		// otherwise, matching how the cookie was stored.
		scheme := "http"
		if cookie.Secure {
			scheme = "https"
		}
		domain := cookie.Domain
		if domain == "" {
			continue
		}
		u := &url.URL{
			Scheme: scheme,
			Host:   domain,
		}
		j.Jar.SetCookies(u, []*http.Cookie{cookie})
		if _, ok := j.domainSchemes[domain]; !ok {
			j.domainSchemes[domain] = scheme
		}
	}

	return nil
}
