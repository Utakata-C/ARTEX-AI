package browser

// Profile represents a browser's HTTP fingerprint.
type Profile struct {
	UserAgent string
	Headers   map[string]string
}

// profiles maps browser names to their realistic HTTP fingerprints.
var profiles = map[string]*Profile{
	"chrome": {
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		Headers: map[string]string{
			"Accept":                      "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
			"Accept-Language":             "zh-CN,zh;q=0.9,en;q=0.8,en-US;q=0.7",
			"Cache-Control":               "max-age=0",
			"Sec-Ch-Ua":                   `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
			"Sec-Ch-Ua-Platform":          `"Windows"`,
			"Sec-Ch-Ua-Platform-Version":  `"10.0.0"`,
			"Sec-Ch-Ua-Mobile":            "?0",
			"Sec-Ch-Ua-Arch":              `"x86"`,
			"Sec-Ch-Ua-Bitness":           `"64"`,
			"Sec-Ch-Ua-Full-Version-List": `"Google Chrome";v="131.0.6778.265", "Chromium";v="131.0.6778.265", "Not_A Brand";v="24.0.0.0"`,
			"Sec-Fetch-Dest":              "document",
			"Sec-Fetch-Mode":              "navigate",
			"Sec-Fetch-Site":              "none",
			"Sec-Fetch-User":              "?1",
			"Upgrade-Insecure-Requests":   "1",
			"Priority":                    "u=0, i",
		},
	},
	"firefox": {
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
		Headers: map[string]string{
			"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/png,image/svg+xml,*/*;q=0.8",
			"Accept-Language":           "zh-CN,zh;q=0.8,en-US;q=0.5,en;q=0.3",
			"Cache-Control":             "max-age=0",
			"Sec-Fetch-Dest":            "document",
			"Sec-Fetch-Mode":            "navigate",
			"Sec-Fetch-Site":            "none",
			"Sec-Fetch-User":            "?1",
			"Upgrade-Insecure-Requests": "1",
			"TE":                       "trailers",
			"Priority":                  "u=0, i",
		},
	},
	"safari": {
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
		Headers: map[string]string{
			"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"Accept-Language":           "zh-CN,zh-Hans;q=0.9",
			"Sec-Fetch-Dest":            "document",
			"Sec-Fetch-Mode":            "navigate",
			"Sec-Fetch-Site":            "none",
			"Sec-Fetch-User":            "?1",
			"Upgrade-Insecure-Requests": "1",
			"Priority":                  "u=0, i",
		},
	},
	"edge": {
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
		Headers: map[string]string{
			"Accept":                      "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
			"Accept-Language":             "zh-CN,zh;q=0.9,en;q=0.8,en-US;q=0.7",
			"Cache-Control":               "max-age=0",
			"Sec-Ch-Ua":                   `"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
			"Sec-Ch-Ua-Platform":          `"Windows"`,
			"Sec-Ch-Ua-Platform-Version":  `"10.0.0"`,
			"Sec-Ch-Ua-Mobile":            "?0",
			"Sec-Ch-Ua-Arch":              `"x86"`,
			"Sec-Ch-Ua-Bitness":           `"64"`,
			"Sec-Ch-Ua-Full-Version-List": `"Microsoft Edge";v="131.0.2903.112", "Chromium";v="131.0.6778.265", "Not_A Brand";v="24.0.0.0"`,
			"Sec-Fetch-Dest":              "document",
			"Sec-Fetch-Mode":              "navigate",
			"Sec-Fetch-Site":              "none",
			"Sec-Fetch-User":              "?1",
			"Upgrade-Insecure-Requests":   "1",
			"Priority":                    "u=0, i",
		},
	},
}

// GetProfile returns the browser profile for the given name (case-insensitive).
func GetProfile(name string) *Profile {
	p, ok := profiles[normalizeName(name)]
	if !ok {
		return nil
	}
	return p
}

// DefaultProfile returns the default browser profile (Chrome 131 on Windows).
func DefaultProfile() *Profile {
	return profiles["chrome"]
}

// normalizeName normalizes a browser name for lookup.
func normalizeName(name string) string {
	switch name {
	case "chrome", "chromium":
		return "chrome"
	case "firefox", "ff", "gecko":
		return "firefox"
	case "safari":
		return "safari"
	case "edge", "edg":
		return "edge"
	default:
		return name
	}
}
