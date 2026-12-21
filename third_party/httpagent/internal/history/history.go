package history

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"httpagent/pkg/model"
)

// Manager handles request history storage and retrieval.
type Manager struct {
	dir     string
	mu      sync.Mutex
}

// NewManager creates a history manager with the given storage directory.
func NewManager(dataDir string) (*Manager, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("data directory is required")
	}

	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create history directory: %w", err)
	}

	return &Manager{
		dir: dataDir,
	}, nil
}

// historyPath returns the path to the history file.
func (m *Manager) historyPath() string {
	return filepath.Join(m.dir, "history.jsonl")
}

// Add appends a request record to the history.
func (m *Manager) Add(record model.RequestRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("failed to marshal history record: %w", err)
	}

	f, err := os.OpenFile(m.historyPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("failed to open history file: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("failed to write history record: %w", err)
	}

	return nil
}

// List returns recent history records (newest first).
func (m *Manager) List(limit int) ([]model.RequestRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if limit <= 0 {
		limit = 50
	}

	records, err := m.readAll()
	if err != nil {
		return nil, err
	}

	// Return newest first
	start := len(records) - limit
	if start < 0 {
		start = 0
	}

	result := make([]model.RequestRecord, 0, limit)
	for i := len(records) - 1; i >= start; i-- {
		result = append(result, records[i])
	}
	return result, nil
}

// Get returns a single history record by ID.
func (m *Manager) Get(id string) (*model.RequestRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	records, err := m.readAll()
	if err != nil {
		return nil, err
	}

	for i := len(records) - 1; i >= 0; i-- {
		if records[i].ID == id {
			return &records[i], nil
		}
	}
	return nil, fmt.Errorf("history record %q not found", id)
}

// Clear removes all history records.
func (m *Manager) Clear() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return os.Remove(m.historyPath())
}

// readAll reads all history records from disk.
func (m *Manager) readAll() ([]model.RequestRecord, error) {
	data, err := os.ReadFile(m.historyPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	// Parse JSON lines
	var records []model.RequestRecord
	lines := splitJSONLines(data)
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		var record model.RequestRecord
		if err := json.Unmarshal(line, &record); err != nil {
			continue // Skip corrupt lines
		}
		records = append(records, record)
	}

	return records, nil
}

// splitJSONLines splits JSON Lines data into individual line blobs.
func splitJSONLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, data[start:i])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

// NewRequestRecord creates a RequestRecord from current request data.
func NewRequestRecord(id string, opts model.Options, resp model.ResponseSummary) model.RequestRecord {
	record := model.RequestRecord{
		ID:             id,
		Timestamp:      time.Now(),
		Method:         opts.Method,
		URL:            opts.URL,
		ResponseStatus: resp.StatusCode,
		DurationMs:     resp.Timing.Total.Milliseconds(),
	}

	// Truncate body if too long
	if opts.Data != "" {
		record.Body = truncateString(opts.Data, 500)
		record.BodyTruncated = len(opts.Data) > 500
	}
	if opts.JSONData != "" {
		record.Body = truncateString(opts.JSONData, 500)
		record.BodyTruncated = len(opts.JSONData) > 500
	}

	// Truncate response body
	respBody := string(resp.Body)
	record.ResponseBody = truncateString(respBody, 500)
	record.ResponseTruncated = len(respBody) > 500

	return record
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
