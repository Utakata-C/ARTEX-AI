package session

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"time"

	"httpagent/pkg/model"

	"golang.org/x/net/publicsuffix"
)

// Manager handles persistent cookie sessions.
type Manager struct {
	sessionDir string
	jar        *PersistentCookieJar
}

// NewManager creates a session manager with the given storage directory.
func NewManager(sessionDir string) (*Manager, error) {
	if sessionDir == "" {
		return nil, fmt.Errorf("session directory is required")
	}

	if err := os.MkdirAll(sessionDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create session directory: %w", err)
	}

	return &Manager{
		sessionDir: sessionDir,
	}, nil
}

// Load loads a saved session and returns a cookie jar for it.
func (m *Manager) Load(name string) (http.CookieJar, error) {
	jar, err := cookiejar.New(&cookiejar.Options{
		PublicSuffixList: publicsuffix.List,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create cookie jar: %w", err)
	}

	persistentJar := &PersistentCookieJar{
		Jar:     jar,
		name:    name,
		dir:     m.sessionDir,
	}

	// Load cookies from file
	if err := persistentJar.load(); err != nil {
		// It's OK if the session file doesn't exist yet
		if !os.IsNotExist(err) {
			return nil, err
		}
	}

	m.jar = persistentJar
	return persistentJar, nil
}

// Save persists the current session's cookies to disk.
func (m *Manager) Save() error {
	if m.jar == nil {
		return nil
	}
	return m.jar.save()
}

// List returns all saved session names.
func (m *Manager) List() ([]string, error) {
	entries, err := os.ReadDir(m.sessionDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var sessions []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			name := strings.TrimSuffix(entry.Name(), ".json")
			sessions = append(sessions, name)
		}
	}
	return sessions, nil
}

// Clear removes a session file, or all sessions if name is empty.
func (m *Manager) Clear(name string) error {
	if name == "" {
		entries, err := os.ReadDir(m.sessionDir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".json") {
				os.Remove(filepath.Join(m.sessionDir, entry.Name()))
			}
		}
		return nil
	}

	sessionPath := filepath.Join(m.sessionDir, name+".json")
	return os.Remove(sessionPath)
}

// Show returns the cookies stored for a session, read from the session file.
func (m *Manager) Show(name string) ([]CookieRecord, error) {
	sessionPath := filepath.Join(m.sessionDir, name+".json")
	data, err := os.ReadFile(sessionPath)
	if err != nil {
		return nil, err
	}

	var file CookiesFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("failed to parse session file: %w", err)
	}

	cookies := make([]CookieRecord, 0, len(file.Cookies))
	for _, c := range file.Cookies {
		cookies = append(cookies, CookieRecord{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			Expires:  c.Expires,
			Secure:   c.Secure,
			HTTPOnly: c.HTTPOnly,
		})
	}
	return cookies, nil
}

// CookieRecord is a serializable cookie representation.
type CookieRecord struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain"`
	Path     string    `json:"path"`
	Expires  time.Time `json:"expires,omitempty"`
	Secure   bool      `json:"secure"`
	HTTPOnly bool      `json:"http_only"`
}

// GetJar returns the current cookie jar.
func (m *Manager) GetJar() *PersistentCookieJar {
	return m.jar
}

// ensure model package reference
var _ = model.RequestRecord{}
