package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config holds persistent configuration loaded from a config file.
type Config struct {
	DefaultMethod  string            `yaml:"default_method,omitempty"`
	DefaultHeaders map[string]string `yaml:"default_headers,omitempty"`
	DefaultOutput  string            `yaml:"default_output,omitempty"`
	DefaultSession string            `yaml:"default_session,omitempty"`
	SessionDir     string            `yaml:"session_dir,omitempty"`
}

// Load reads the config file from the user's config directory.
// A missing or unreadable file yields the built-in defaults; a malformed file
// is reported so the user can fix it rather than silently losing settings.
func Load() (*Config, error) {
	cfg := &Config{
		DefaultMethod: "GET",
		DefaultOutput: "auto",
	}

	configPath, err := configFilePath()
	if err != nil {
		return cfg, nil // No config file is not an error
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		// A permissions problem should not stop requests from running.
		return cfg, nil
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return cfg, fmt.Errorf("invalid config file %s: %w", configPath, err)
	}

	return cfg, nil
}

// ConfigPath returns the config file location, which is useful for messages.
func ConfigPath() (string, error) {
	return configFilePath()
}

// ConfigDir returns the config directory for httpagent.
func ConfigDir() (string, error) {
	if dir := os.Getenv("HTTPAGENT_CONFIG_DIR"); dir != "" {
		return dir, nil
	}

	// Windows: %APPDATA%/httpagent
	if appData := os.Getenv("APPDATA"); appData != "" {
		return filepath.Join(appData, "httpagent"), nil
	}

	// Unix: ~/.config/httpagent
	if xdgConfig := os.Getenv("XDG_CONFIG_HOME"); xdgConfig != "" {
		return filepath.Join(xdgConfig, "httpagent"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "httpagent"), nil
}

// DataDir returns the data directory for httpagent (sessions, history).
func DataDir() (string, error) {
	if dir := os.Getenv("HTTPAGENT_DATA_DIR"); dir != "" {
		return dir, nil
	}

	// Windows: %APPDATA%/httpagent
	if appData := os.Getenv("APPDATA"); appData != "" {
		return filepath.Join(appData, "httpagent"), nil
	}

	// Unix: ~/.local/share/httpagent
	if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
		return filepath.Join(xdgData, "httpagent"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "httpagent"), nil
}

func configFilePath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.yaml"), nil
}
