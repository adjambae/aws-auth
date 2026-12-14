package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	LatestReleaseURL = "https://api.github.com/repos/adjambae/aws-auth/releases/latest"
	checkInterval    = 24 * time.Hour
	requestTimeout   = 2 * time.Second
	maxResponseSize  = 1 << 20
)

type Checker struct {
	Enabled   bool
	Current   string
	CachePath string
	Client    *http.Client
	Now       func() time.Time
	URL       string
}

type cache struct {
	CheckedAt time.Time `json:"checked_at"`
	Latest    string    `json:"latest"`
}

func DefaultCachePath() string {
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		base = filepath.Join(os.Getenv("HOME"), ".cache")
	}
	return filepath.Join(base, "aws-auth", "latest-version.json")
}

func (c Checker) Notice(ctx context.Context) string {
	if !c.Enabled || !release(c.Current) {
		return ""
	}
	latest := c.latest(ctx)
	if !newer(latest, c.Current) {
		return ""
	}
	return fmt.Sprintf("aws-auth %s is available (you have %s): brew upgrade --cask aws-auth, or https://github.com/adjambae/aws-auth/releases/latest", latest, c.Current)
}

func (c Checker) latest(ctx context.Context) string {
	now := c.Now()
	cached, ok := c.readCache()
	if ok && now.Sub(cached.CheckedAt) < checkInterval {
		return cached.Latest
	}
	latest, err := c.fetch(ctx)
	if err != nil {
		latest = cached.Latest
	}
	c.writeCache(cache{CheckedAt: now, Latest: latest})
	return latest
}

func (c Checker) fetch(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("latest release: HTTP %s", resp.Status)
	}
	var body struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&body); err != nil {
		return "", err
	}
	return body.TagName, nil
}

func (c Checker) readCache() (cache, bool) {
	data, err := os.ReadFile(c.CachePath)
	if err != nil {
		return cache{}, false
	}
	var cached cache
	if err := json.Unmarshal(data, &cached); err != nil {
		return cache{}, false
	}
	return cached, true
}

func (c Checker) writeCache(value cache) {
	data, err := json.Marshal(value)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.CachePath), 0o700); err != nil {
		return
	}
	_ = os.WriteFile(c.CachePath, data, 0o600)
}

func release(version string) bool {
	_, ok := parse(version)
	return ok
}

func newer(latest, current string) bool {
	l, ok := parse(latest)
	if !ok {
		return false
	}
	c, ok := parse(current)
	if !ok {
		return false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func parse(version string) ([3]int, bool) {
	var parts [3]int
	fields := strings.Split(strings.TrimPrefix(version, "v"), ".")
	if !strings.HasPrefix(version, "v") || len(fields) != 3 {
		return parts, false
	}
	for i, field := range fields {
		n, err := strconv.Atoi(field)
		if err != nil || n < 0 {
			return parts, false
		}
		parts[i] = n
	}
	return parts, true
}
