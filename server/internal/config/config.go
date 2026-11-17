// Package config loads gateway settings from the environment.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	// Addr is the HTTP listen address.
	Addr string
	// DataDir holds the SQLite database and the server secret.
	DataDir string
	// AllowPrivate lets users connect to loopback, private and link-local
	// targets. Defaults to true only when Addr is a loopback address.
	AllowPrivate bool
	// OpenSignup lets anyone create an account. When false, only the first
	// account can be created (it owns this self-hosted gateway).
	OpenSignup bool
	// TrustProxy honours X-Forwarded-For / X-Forwarded-Proto from a reverse proxy.
	TrustProxy bool
	// MaxSessions caps concurrent SSH sessions on this gateway; MaxUserSessions per account.
	MaxSessions     int
	MaxUserSessions int
	// AllowedOrigins are extra origin patterns (host[:port]) for the API and
	// WebSocket. Same-origin requests are always allowed.
	AllowedOrigins []string
	SessionTTL     time.Duration
	DialTimeout    time.Duration
	// ResumeWindow is how long an SSH session waits for its browser after
	// the WebSocket drops. 0 closes it immediately.
	ResumeWindow time.Duration
	// ForwardPorts are the preview ports for HTTP port forwarding (one forward each).
	ForwardPorts []int
	// AI turns on "explain this output" (needs an Anthropic API key); AIModel
	// overrides the model it uses.
	AI      bool
	AIModel string
	// RecordingDays is how long server-side session recordings are kept; 0 keeps them.
	RecordingDays int
	// GitHub sign-in (an OAuth app's client ID and secret); off unless both are set.
	GitHubClientID, GitHubClientSecret string
	// PublicURL is how browsers reach the gateway (e.g. https://ssh.example.com),
	// for the OAuth callback. Empty: taken from each request.
	PublicURL string
}

// parsePorts reads "7100-7109,7200" style lists.
func parsePorts(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || b < a || b-a > 200 {
			return nil, fmt.Errorf("bad port range %q", part)
		}
		for p := a; p <= b; p++ {
			out = append(out, p)
		}
	}
	return out, nil
}

func FromEnv() (Config, error) {
	c := Config{
		Addr:            getenv("WEBSSH_ADDR", "127.0.0.1:7022"),
		DataDir:         getenv("WEBSSH_DATA_DIR", "data"),
		MaxSessions:     50,
		MaxUserSessions: 20,
		RecordingDays:   30,
		SessionTTL:      14 * 24 * time.Hour,
		DialTimeout:     10 * time.Second,
	}

	var err error
	c.AllowPrivate, err = envBool("WEBSSH_ALLOW_PRIVATE", IsLoopback(c.Addr))
	if err != nil {
		return c, err
	}
	if c.OpenSignup, err = envBool("WEBSSH_OPEN_SIGNUP", false); err != nil {
		return c, err
	}
	if c.TrustProxy, err = envBool("WEBSSH_TRUST_PROXY", false); err != nil {
		return c, err
	}
	if c.AI, err = envBool("WEBSSH_AI", false); err != nil {
		return c, err
	}
	c.AIModel = os.Getenv("WEBSSH_AI_MODEL")
	c.GitHubClientID = os.Getenv("WEBSSH_GITHUB_CLIENT_ID")
	c.GitHubClientSecret = os.Getenv("WEBSSH_GITHUB_CLIENT_SECRET")
	c.PublicURL = strings.TrimSuffix(os.Getenv("WEBSSH_PUBLIC_URL"), "/")
	if v := os.Getenv("WEBSSH_RECORDING_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return c, fmt.Errorf("WEBSSH_RECORDING_DAYS: want a number of days, got %q", v)
		}
		c.RecordingDays = n
	}
	for k, dst := range map[string]*int{"WEBSSH_MAX_SESSIONS": &c.MaxSessions, "WEBSSH_MAX_USER_SESSIONS": &c.MaxUserSessions} {
		if v := os.Getenv(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return c, fmt.Errorf("%s must be a positive integer", k)
			}
			*dst = n
		}
	}
	if v := os.Getenv("WEBSSH_ALLOWED_ORIGINS"); v != "" {
		for _, o := range strings.Split(v, ",") {
			if o = strings.TrimSpace(o); o != "" {
				c.AllowedOrigins = append(c.AllowedOrigins, o)
			}
		}
	}
	if c.DataDir == "" {
		return c, errors.New("WEBSSH_DATA_DIR must not be empty")
	}
	c.ResumeWindow = 5 * time.Minute
	if v := os.Getenv("WEBSSH_RESUME_MINUTES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 24*60 {
			return c, errors.New("WEBSSH_RESUME_MINUTES must be 0–1440")
		}
		c.ResumeWindow = time.Duration(n) * time.Minute
	}
	// Set but empty (or "off") turns in-browser port forwarding off, e.g.
	// behind a proxy that only routes the main port.
	ports, set := os.LookupEnv("WEBSSH_FORWARD_PORTS")
	switch strings.ToLower(strings.TrimSpace(ports)) {
	case "off", "none", "false", "0":
		ports = ""
	}
	if !set {
		ports = "7100-7109"
	}
	if c.ForwardPorts, err = parsePorts(ports); err != nil {
		return c, fmt.Errorf("WEBSSH_FORWARD_PORTS: %w", err)
	}
	return c, nil
}

// IsLoopback reports whether a listen address only accepts local connections.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) (bool, error) {
	v := os.Getenv(k)
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: %w", k, err)
	}
	return b, nil
}
