package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validYAML = `
mfa_profile: mfa
mfa_serial: arn:aws:iam::123456789012:mfa/jane
credentials_file: /tmp/credentials
accounts:
  - profile: prod
    role_arn: arn:aws:iam::111111111111:role/Admin
  - profile: test
    role_arn: arn:aws:iam::222222222222:role/Admin
`

func TestParseAppliesDefaults(t *testing.T) {
	cfg, err := Parse([]byte(validYAML), "config.yaml")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.BaseProfile != DefaultBaseProfile || cfg.Region != DefaultRegion {
		t.Errorf("profile/region defaults not applied: %+v", cfg)
	}
	if cfg.SessionDuration != DefaultSessionDuration || cfg.RoleDuration != DefaultRoleDuration {
		t.Errorf("duration defaults not applied: %+v", cfg)
	}
	if cfg.Path != "config.yaml" || cfg.CredentialsFile != "/tmp/credentials" {
		t.Errorf("unexpected paths: %+v", cfg)
	}
}

func TestParseReadsDurations(t *testing.T) {
	cfg, err := Parse([]byte(validYAML+"session_duration: 8h\nrole_duration: 30m\n"), "c")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.SessionDuration != 8*time.Hour || cfg.RoleDuration != 30*time.Minute {
		t.Errorf("durations = %s / %s", cfg.SessionDuration, cfg.RoleDuration)
	}
}

func TestParseExpandsHomeInCredentialsFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	data := strings.Replace(validYAML, "/tmp/credentials", "~/creds", 1)
	cfg, err := Parse([]byte(data), "c")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.CredentialsFile != filepath.Join(home, "creds") {
		t.Errorf("CredentialsFile = %s", cfg.CredentialsFile)
	}
}

func TestParseDefaultsCredentialsFileToAWSEnv(t *testing.T) {
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/elsewhere/credentials")
	data := strings.Replace(validYAML, "credentials_file: /tmp/credentials\n", "", 1)
	cfg, err := Parse([]byte(data), "c")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.CredentialsFile != "/elsewhere/credentials" {
		t.Errorf("CredentialsFile = %s", cfg.CredentialsFile)
	}
}

func TestParseDefaultsCredentialsFileToHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	data := strings.Replace(validYAML, "credentials_file: /tmp/credentials\n", "", 1)
	cfg, err := Parse([]byte(data), "c")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.CredentialsFile != filepath.Join(home, ".aws", "credentials") {
		t.Errorf("CredentialsFile = %s", cfg.CredentialsFile)
	}
}

func TestParseRejectsUnknownField(t *testing.T) {
	_, err := Parse([]byte(validYAML+"typo_field: 1\n"), "c")
	if err == nil || !strings.Contains(err.Error(), "typo_field") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
}

func TestParseRejectsInvalidConfig(t *testing.T) {
	cases := map[string]struct {
		yaml string
		want string
	}{
		"missing serial": {strings.Replace(validYAML, "mfa_serial: arn:aws:iam::123456789012:mfa/jane", `mfa_serial: ""`, 1), "mfa_serial is not set"},
		"bad serial":     {strings.Replace(validYAML, "arn:aws:iam::123456789012:mfa/jane", "arn:aws:iam::xxxxxx:mfa/xxxxx", 1), "is not an MFA device ARN"},
		"missing mfa":    {strings.Replace(validYAML, "mfa_profile: mfa", `mfa_profile: ""`, 1), "mfa_profile is not set"},
		"mfa is base":    {strings.Replace(validYAML, "mfa_profile: mfa", "mfa_profile: default", 1), "must differ from base_profile"},
		"bad session":    {validYAML + "session_name: \"a b\"\n", "session_name"},
		"short session":  {validYAML + "session_duration: 5m\n", "session_duration must be between"},
		"long role":      {validYAML + "role_duration: 13h\n", "role_duration must be between"},
		"no accounts":    {"mfa_profile: mfa\nmfa_serial: arn:aws:iam::123456789012:mfa/jane\ncredentials_file: /c\n", "at least one account"},
		"empty profile":  {strings.Replace(validYAML, "profile: prod", `profile: ""`, 1), "accounts[0].profile is not set"},
		"collision":      {strings.Replace(validYAML, "profile: prod", "profile: mfa", 1), "collides"},
		"duplicate":      {strings.Replace(validYAML, "profile: test", "profile: prod", 1), "listed twice"},
		"bad role":       {strings.Replace(validYAML, "role/Admin\n  - profile: test", "user/Admin\n  - profile: test", 1), "is not an IAM role ARN"},
		"bad yaml":       {"accounts: [", "parse config"},
		"ini injection":  {strings.Replace(validYAML, "profile: prod", "profile: \"x]\\n[default\"", 1), "accounts[0].profile"},
		"bad mfa name":   {strings.Replace(validYAML, "mfa_profile: mfa", "mfa_profile: \"a b\"", 1), "mfa_profile \"a b\" must match"},
		"bad base name":  {validYAML + "base_profile: DEFAULT\n", "base_profile \"DEFAULT\" must match"},
		"bad region":     {validYAML + "region: mars\n", "region \"mars\""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml), "c")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestLoadReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Accounts) != 2 {
		t.Errorf("accounts = %d", len(cfg.Accounts))
	}
}

func TestLoadMissingFileReturnsErrNotFound(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestLoadUnreadableFileFails(t *testing.T) {
	_, err := Load(t.TempDir())
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("expected read error, got %v", err)
	}
}

func TestSelectAccounts(t *testing.T) {
	cfg, err := Parse([]byte(validYAML), "c")
	if err != nil {
		t.Fatal(err)
	}
	all, err := cfg.SelectAccounts(nil)
	if err != nil || len(all) != 2 {
		t.Fatalf("all = %v, %v", all, err)
	}
	one, err := cfg.SelectAccounts([]string{"test"})
	if err != nil || len(one) != 1 || one[0].Profile != "test" {
		t.Fatalf("one = %v, %v", one, err)
	}
	_, err = cfg.SelectAccounts([]string{"test", "nope"})
	if err == nil || !strings.Contains(err.Error(), "nope") || !strings.Contains(err.Error(), "prod, test") {
		t.Fatalf("expected unknown profile error, got %v", err)
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("AWS_AUTH_CONFIG", "/explicit.yaml")
	if path, _ := DefaultPath(); path != "/explicit.yaml" {
		t.Errorf("env path = %s", path)
	}
	t.Setenv("AWS_AUTH_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	if path, _ := DefaultPath(); path != "/xdg/aws-auth/config.yaml" {
		t.Errorf("xdg path = %s", path)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/home/jane")
	if path, _ := DefaultPath(); path != "/home/jane/.config/aws-auth/config.yaml" {
		t.Errorf("home path = %s", path)
	}
}

func TestHomeResolutionFailures(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("AWS_AUTH_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	if _, err := DefaultPath(); err == nil {
		t.Error("DefaultPath: expected error")
	}
	if _, err := DefaultCredentialsFile(); err == nil {
		t.Error("DefaultCredentialsFile: expected error")
	}
	if _, err := ExpandHome("~/x"); err == nil {
		t.Error("ExpandHome: expected error")
	}
	if path, err := ExpandHome("/abs"); err != nil || path != "/abs" {
		t.Errorf("ExpandHome(/abs) = %s, %v", path, err)
	}
}

func TestWriteTemplateProducesValidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.yaml")
	if err := WriteTemplate(path, "arn:aws:iam::123456789012:mfa/jane", false); err != nil {
		t.Fatalf("WriteTemplate: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load template: %v", err)
	}
	if cfg.MFAProfile != "mfa" || len(cfg.Accounts) != 2 {
		t.Errorf("unexpected template content: %+v", cfg)
	}
}

func TestWriteTemplateWithoutSerialNeedsEditing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := WriteTemplate(path, "", false); err != nil {
		t.Fatalf("WriteTemplate: %v", err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "mfa_serial is not set") {
		t.Fatalf("expected missing serial error, got %v", err)
	}
}

func TestWriteTemplateRefusesOverwriteWithoutForce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteTemplate(path, "", false); !errors.Is(err, ErrExists) {
		t.Fatalf("expected ErrExists, got %v", err)
	}
	if err := WriteTemplate(path, "", true); err != nil {
		t.Fatalf("forced WriteTemplate: %v", err)
	}
}

func TestWriteTemplateRejectsBadSerial(t *testing.T) {
	err := WriteTemplate(filepath.Join(t.TempDir(), "c.yaml"), "not-an-arn", false)
	if err == nil || !strings.Contains(err.Error(), "not an MFA device ARN") {
		t.Fatalf("expected serial error, got %v", err)
	}
}

func TestWriteTemplateFailsOnUnwritableLocation(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteTemplate(filepath.Join(blocker, "sub", "c.yaml"), "", false); err == nil {
		t.Fatal("expected mkdir error")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "c.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteTemplate(filepath.Join(dir, "c.yaml"), "", true); err == nil {
		t.Fatal("expected write error")
	}
}
