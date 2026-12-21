package cli

import (
	"httpagent/internal/config"
	"httpagent/internal/history"
	"httpagent/internal/session"
)

// AppContext holds shared application state and services.
type AppContext struct {
	Version    string
	CommitHash string
	BuildDate  string
	Config     *config.Config

	// Managers
	HistoryManager *history.Manager
	SessionManager *session.Manager
	SessionDir     string
	HistoryDir     string
}

// NewAppContext creates a new AppContext with default values.
func NewAppContext(version, commitHash, buildDate string) *AppContext {
	cfg, _ := config.Load()

	return &AppContext{
		Version:    version,
		CommitHash: commitHash,
		BuildDate:  buildDate,
		Config:     cfg,
	}
}

// StatusToExitCode maps an HTTP status code to a shell exit code.
func StatusToExitCode(statusCode int) int {
	switch {
	case statusCode >= 200 && statusCode < 300:
		return 0
	case statusCode >= 400 && statusCode < 500:
		return 4
	case statusCode >= 500:
		return 5
	default:
		return 0
	}
}
