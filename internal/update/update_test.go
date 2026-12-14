package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type server struct {
	calls int
	tag   string
	code  int
}

func (s *server) start(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.calls++
		if s.code != 0 {
			w.WriteHeader(s.code)
			return
		}
		_, _ = w.Write([]byte(`{"tag_name":"` + s.tag + `","draft":false}`))
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func newChecker(t *testing.T, url, current string) Checker {
	t.Helper()
	return Checker{
		Enabled:   true,
		Current:   current,
		CachePath: filepath.Join(t.TempDir(), "aws-auth", "latest-version.json"),
		Client:    &http.Client{},
		Now:       func() time.Time { return now },
		URL:       url,
	}
}

func TestNoticeWhenANewerReleaseExists(t *testing.T) {
	s := &server{tag: "v1.2.0"}
	c := newChecker(t, s.start(t), "v1.0.1")
	got := c.Notice(context.Background())
	if !strings.Contains(got, "aws-auth v1.2.0 is available (you have v1.0.1)") || !strings.Contains(got, "brew upgrade --cask aws-auth") {
		t.Fatalf("notice = %q", got)
	}
	if again := c.Notice(context.Background()); again != got || s.calls != 1 {
		t.Errorf("second call: %q, %d requests (want the cached answer)", again, s.calls)
	}
	c.Now = func() time.Time { return now.Add(25 * time.Hour) }
	s.tag = "v1.0.1"
	if got := c.Notice(context.Background()); got != "" || s.calls != 2 {
		t.Errorf("after a day: %q, %d requests", got, s.calls)
	}
}

func TestNoNotice(t *testing.T) {
	tests := []struct {
		name    string
		tag     string
		code    int
		current string
		enabled bool
		calls   int
	}{
		{name: "up to date", tag: "v1.0.1", current: "v1.0.1", enabled: true, calls: 1},
		{name: "older release", tag: "v1.0.0", current: "v1.0.1", enabled: true, calls: 1},
		{name: "prerelease ignored", tag: "v2.0.0-rc.1", current: "v1.0.1", enabled: true, calls: 1},
		{name: "server error", code: http.StatusInternalServerError, current: "v1.0.1", enabled: true, calls: 1},
		{name: "garbage tag", tag: "latest", current: "v1.0.1", enabled: true, calls: 1},
		{name: "disabled", tag: "v9.0.0", current: "v1.0.1", enabled: false, calls: 0},
		{name: "development build", tag: "v9.0.0", current: "dev", enabled: true, calls: 0},
		{name: "local build from git describe", tag: "v9.0.0", current: "v1.0.1-4-g34c716d-dirty", enabled: true, calls: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &server{tag: tt.tag, code: tt.code}
			c := newChecker(t, s.start(t), tt.current)
			c.Enabled = tt.enabled
			if got := c.Notice(context.Background()); got != "" {
				t.Errorf("notice = %q, want none", got)
			}
			if s.calls != tt.calls {
				t.Errorf("%d requests, want %d", s.calls, tt.calls)
			}
		})
	}
}

func TestFailedCheckIsNotRetriedForADay(t *testing.T) {
	s := &server{code: http.StatusInternalServerError}
	c := newChecker(t, s.start(t), "v1.0.1")
	c.Notice(context.Background())
	s.code = 0
	s.tag = "v1.5.0"
	if got := c.Notice(context.Background()); got != "" || s.calls != 1 {
		t.Errorf("notice %q after %d requests", got, s.calls)
	}
}

func TestUnreachableServerAndBrokenCache(t *testing.T) {
	c := newChecker(t, "http://127.0.0.1:1", "v1.0.1")
	if got := c.Notice(context.Background()); got != "" {
		t.Errorf("notice = %q", got)
	}
	if err := os.WriteFile(c.CachePath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &server{tag: "v1.1.0"}
	c.URL = s.start(t)
	if got := c.Notice(context.Background()); !strings.Contains(got, "v1.1.0") || s.calls != 1 {
		t.Errorf("broken cache: %q, %d requests", got, s.calls)
	}
}

func TestDefaultCachePath(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "/xdg")
	if got := DefaultCachePath(); got != "/xdg/aws-auth/latest-version.json" {
		t.Errorf("with XDG_CACHE_HOME: %q", got)
	}
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "/home/jane")
	if got := DefaultCachePath(); got != "/home/jane/.cache/aws-auth/latest-version.json" {
		t.Errorf("default: %q", got)
	}
}

func TestNewer(t *testing.T) {
	tests := []struct {
		latest, current string
		want            bool
	}{
		{"v1.0.2", "v1.0.1", true},
		{"v1.1.0", "v1.0.9", true},
		{"v2.0.0", "v1.9.9", true},
		{"v1.0.10", "v1.0.9", true},
		{"v1.0.1", "v1.0.1", false},
		{"v1.0.0", "v1.0.1", false},
		{"v1.0", "v1.0.0", false},
		{"1.2.3", "v1.0.0", false},
		{"v1.a.0", "v1.0.0", false},
	}
	for _, tt := range tests {
		if got := newer(tt.latest, tt.current); got != tt.want {
			t.Errorf("newer(%q, %q) = %v, want %v", tt.latest, tt.current, got, tt.want)
		}
	}
}
