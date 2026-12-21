package auth

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// DigestAuth implements HTTP Digest authentication (RFC 7616).
type DigestAuth struct {
	Username string
	Password string

	// Cached challenge data from 401 response
	realm     string
	nonce     string
	opaque    string
	algorithm string
	qop       string
	nc        int
}

// NewDigestAuth creates a DigestAuth provider from a "user:password" string.
func NewDigestAuth(creds string) (*DigestAuth, error) {
	parts := strings.SplitN(creds, ":", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("digest auth requires 'user:password' format, got: %s", creds)
	}
	return &DigestAuth{
		Username: parts[0],
		Password: parts[1],
		nc:       0,
	}, nil
}

func (d *DigestAuth) Apply(req *http.Request) error {
	// Digest auth requires a preceding 401 response to get the challenge.
	// On first call, we store the request info and wait for the 401.
	if d.realm == "" {
		// First request: no auth header yet - we'll get a 401
		return nil
	}

	d.nc++
	authHeader := d.buildAuthorization(req.Method, req.URL.Path)
	req.Header.Set("Authorization", authHeader)
	return nil
}

// ProcessChallenge parses a WWW-Authenticate header from a 401 response.
func (d *DigestAuth) ProcessChallenge(header string) error {
	// Parse Digest challenge
	if !strings.HasPrefix(header, "Digest ") {
		return fmt.Errorf("not a Digest challenge: %s", header)
	}

	header = strings.TrimPrefix(header, "Digest ")
	params := parseDigestParams(header)

	d.realm = params["realm"]
	d.nonce = params["nonce"]
	d.opaque = params["opaque"]
	d.algorithm = params["algorithm"]
	d.qop = params["qop"]

	if d.algorithm == "" {
		d.algorithm = "MD5"
	}

	return nil
}

func (d *DigestAuth) buildAuthorization(method, uri string) string {
	cnonce := generateCNonce()
	ncValue := fmt.Sprintf("%08x", d.nc)

	// HA1 = MD5(username:realm:password)
	ha1 := md5Hash(fmt.Sprintf("%s:%s:%s", d.Username, d.realm, d.Password))

	// HA2 = MD5(method:uri)
	ha2 := md5Hash(fmt.Sprintf("%s:%s", method, uri))

	var response string
	if d.qop == "auth" || d.qop == "auth-int" {
		response = md5Hash(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, d.nonce, ncValue, cnonce, d.qop, ha2))
	} else {
		response = md5Hash(fmt.Sprintf("%s:%s:%s", ha1, d.nonce, ha2))
	}

	parts := []string{
		fmt.Sprintf(`Digest username="%s"`, d.Username),
		fmt.Sprintf(`realm="%s"`, d.realm),
		fmt.Sprintf(`nonce="%s"`, d.nonce),
		fmt.Sprintf(`uri="%s"`, uri),
		fmt.Sprintf(`response="%s"`, response),
	}

	if d.algorithm != "" && d.algorithm != "MD5" {
		parts = append(parts, fmt.Sprintf(`algorithm=%s`, d.algorithm))
	}
	if d.opaque != "" {
		parts = append(parts, fmt.Sprintf(`opaque="%s"`, d.opaque))
	}
	if d.qop != "" {
		parts = append(parts, fmt.Sprintf(`qop=%s`, d.qop))
		parts = append(parts, fmt.Sprintf(`nc=%s`, ncValue))
		parts = append(parts, fmt.Sprintf(`cnonce="%s"`, cnonce))
	}

	return strings.Join(parts, ", ")
}

func (d *DigestAuth) Name() string { return "digest" }

// IsInitialized returns true if the digest auth has processed a challenge.
func (d *DigestAuth) IsInitialized() bool {
	return d.realm != ""
}

// Reset clears the cached challenge data (for retry without digest).
func (d *DigestAuth) Reset() {
	d.realm = ""
	d.nonce = ""
	d.opaque = ""
	d.algorithm = ""
	d.qop = ""
	d.nc = 0
}

// Helper functions

func md5Hash(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func generateCNonce() string {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		// crypto/rand failure is fatal — fallback to timestamp-based nonce
		panic(fmt.Sprintf("crypto/rand read failed: %v", err))
	}
	return hex.EncodeToString(b)
}

func parseDigestParams(header string) map[string]string {
	params := make(map[string]string)

	// state machine for parsing key=value pairs with optional quotes
	var key, value strings.Builder
	inKey, inValue, inQuote := true, false, false
	current := &key

	for i := 0; i < len(header); i++ {
		ch := header[i]
		switch {
		case ch == '=' && inKey:
			inKey = false
			inValue = true
			current = &value
		case ch == '"' && inValue && !inQuote:
			inQuote = true
		case ch == '"' && inValue && inQuote:
			inQuote = false
		case ch == ',' && !inQuote:
			// Save pair
			params[strings.TrimSpace(key.String())] = strings.TrimSpace(value.String())
			key.Reset()
			value.Reset()
			inKey = true
			inValue = false
			current = &key
		default:
			if !(ch == ' ' && inValue && !inQuote && current.Len() == 0) {
				current.WriteByte(ch)
			}
		}
	}
	// Last pair
	if key.Len() > 0 {
		params[strings.TrimSpace(key.String())] = strings.TrimSpace(value.String())
	}

	return params
}
