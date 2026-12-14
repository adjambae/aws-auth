package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const teamYAML = "mfa_profile: team-mfa\nregion: eu-west-1\naccounts:\n  - profile: production\n    role_arn: arn:aws:iam::333333333333:role/OrganizationAccountAccessRole\n"

func serveTeamConfig(t *testing.T, h *harness, handler http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	h.httpClient = server.Client()
	return server.URL
}

func TestSetupFromURL(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	base := serveTeamConfig(t, h, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/team.yaml" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(teamYAML))
	})
	h.in = strings.Repeat("\n", 20)
	if code := h.run("setup", "-c", h.setupPath(), "--from", base+"/team.yaml", "--no-login"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if out := h.out.String(); !strings.Contains(out, "Config to write to "+h.setupPath()) || !strings.Contains(out, "+     role_arn: arn:aws:iam::333333333333:role/OrganizationAccountAccessRole") {
		t.Errorf("downloaded config not shown before writing:\n%s", out)
	}
	cfg := loadSetupConfig(t, h.setupPath())
	if cfg.MFAProfile != "team-mfa" || cfg.Region != "eu-west-1" || cfg.MFASerial != deviceOne || cfg.Accounts[0].Profile != "production" {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestSetupFromURLErrors(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		handler http.HandlerFunc
		source  func(base string) string
		want    string
	}{
		{
			name:   "plain http refused",
			source: func(string) string { return "http://example.com/team.yaml" },
			want:   "only https:// URLs are accepted",
		},
		{
			name:   "not found",
			source: func(base string) string { return base + "/missing.yaml?token=s3cr3t" },
			want:   "download config https://127.0.0.1",
		},
		{
			name: "control characters stripped",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("session_duration: \"\\e]0;pwned\\a\"\n"))
			},
			want: "]0;pwned",
		},
		{
			name: "credentials file refused",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("credentials_file: ~/.ssh/authorized_keys\n" + teamYAML))
			},
			want: "cannot set credentials_file",
		},
		{
			name: "too large",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("#", maxRemoteConfigSize+1)))
			},
			want: "larger than 1 MiB",
		},
		{
			name:    "invalid yaml",
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("unknown_key: 1\n")) },
			want:    "parse config",
		},
		{
			name: "redirect to http refused",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://example.com/team.yaml", http.StatusFound)
			},
			want: "redirect to http refused",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			handler := tt.handler
			if handler == nil {
				handler = http.NotFound
			}
			base := serveTeamConfig(t, h, handler)
			source := base + "/team.yaml"
			if tt.source != nil {
				source = tt.source(base)
			}
			h.in = strings.Repeat("\n", 20)
			if code := h.run("setup", "-c", h.setupPath(), "--from", source, "--no-login"); code != 1 {
				t.Fatalf("exit %d, want 1", code)
			}
			if !strings.Contains(h.err.String(), tt.want) {
				t.Errorf("stderr = %q, want %q", h.err.String(), tt.want)
			}
			if strings.ContainsAny(h.err.String(), "\x1b\x07") {
				t.Errorf("stderr carries control characters: %q", h.err.String())
			}
		})
	}
}

func TestDownloadRejectsMalformedURL(t *testing.T) {
	a := &app{deps: Deps{HTTPClient: &http.Client{}}}
	if _, err := a.download(t.Context(), "https://%zz"); err == nil || !strings.Contains(err.Error(), "only https:// URLs") {
		t.Errorf("err = %v", err)
	}
}

func TestSetupFromURLRefusesYesAndCanBeDeclined(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	base := serveTeamConfig(t, h, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(teamYAML)) })
	if code := h.run("setup", "-c", h.setupPath(), "--from", base+"/team.yaml", "--yes"); code != 1 || !strings.Contains(h.err.String(), "--yes cannot be used with a URL") {
		t.Errorf("--yes: exit %d, %s", code, h.err.String())
	}
	h.in = strings.Repeat("\n", 3) + "n\n"
	if code := h.run("setup", "-c", h.setupPath(), "--from", base+"/team.yaml", "--no-login"); code != 1 || !strings.Contains(h.err.String(), "aborted") {
		t.Errorf("declined: exit %d, %s\n%s", code, h.err.String(), h.out.String())
	}
}

func TestRemoteMessagesHideSecretsAndControlCharacters(t *testing.T) {
	if got := redact("https://user:pw@host.example/a/b.yaml?X-Amz-Signature=abc#frag"); got != "https://host.example/a/b.yaml" {
		t.Errorf("redact = %q", got)
	}
	if got := redact("::"); got != "(invalid URL)" {
		t.Errorf("redact invalid = %q", got)
	}
	if got := printable("a\x1b[31mb\x07\nc"); got != "a[31mb\nc" {
		t.Errorf("printable = %q", got)
	}
}
