package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adjambae/aws-auth/internal/config"
)

const (
	deviceOne = "arn:aws:iam::123456789012:mfa/jane"
	deviceTwo = "arn:aws:iam::123456789012:mfa/jane-backup"
)

func (h *harness) setupPath() string {
	return filepath.Join(h.dir, "setup", "config.yaml")
}

func (h *harness) writeTeamFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(h.dir, "team.yaml")
	content := "mfa_profile: team-mfa\nregion: eu-west-1\naccounts:\n  - profile: production\n    role_arn: arn:aws:iam::333333333333:role/OrganizationAccountAccessRole\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadSetupConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("written config is invalid: %v", err)
	}
	return cfg
}

func TestSetupInteractiveFromScratch(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	h.in = strings.Join([]string{
		"", "",
		"", "bad name", "prod", "123", "", "prod", "111111111111", "", "prod",
		"test", "222222222222", "ReadOnly", "",
		"n",
	}, "\n") + "\n"
	if code := h.run("setup", "-c", h.setupPath()); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	for _, want := range []string{
		"Base profile default: arn:aws:iam::123456789012:user/jane",
		"MFA device: " + deviceOne,
		"at least one account is required",
		`invalid account: profile name "bad name"`,
		`account ID "123" must be 12 digits`,
		`profile "prod" already added`,
		"Config written to " + h.setupPath(),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output misses %q:\n%s", want, out)
		}
	}
	cfg := loadSetupConfig(t, h.setupPath())
	if cfg.MFASerial != deviceOne || cfg.MFAProfile != "mfa" || cfg.BaseProfile != "default" || len(cfg.Accounts) != 2 {
		t.Fatalf("config = %+v", cfg)
	}
	if cfg.Accounts[0].RoleARN != "arn:aws:iam::111111111111:role/OrganizationAccountAccessRole" || cfg.Accounts[1].RoleARN != "arn:aws:iam::222222222222:role/ReadOnly" {
		t.Errorf("accounts = %+v", cfg.Accounts)
	}
	if len(h.factory.codes) != 0 {
		t.Error("logged in although declined")
	}
}

func TestSetupWithTeamFileAndYes(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	if code := h.run("setup", "-c", h.setupPath(), "--from", h.writeTeamFile(t), "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "Next: run aws-auth to log in.") || h.err.String() != "" {
		t.Errorf("stdout:\n%s\nstderr:\n%s", h.out.String(), h.err.String())
	}
	cfg := loadSetupConfig(t, h.setupPath())
	if cfg.MFAProfile != "team-mfa" || cfg.Region != "eu-west-1" || cfg.MFASerial != deviceOne || cfg.Accounts[0].Profile != "production" {
		t.Fatalf("config = %+v", cfg)
	}
	if code := h.run("setup", "-c", h.setupPath(), "--yes"); code != 0 || !strings.Contains(h.out.String(), "Config unchanged") {
		t.Fatalf("rerun: exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
}

func TestSetupKeepsSerialOfExistingConfigWhenTeamFileHasNone(t *testing.T) {
	h := newHarness(t)
	h.factory.devicesErr = errors.New("AccessDenied")
	if code := h.run("setup", "-c", h.configPath, "--from", h.writeTeamFile(t), "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	if !strings.Contains(out, "Could not list your MFA devices (AccessDenied)") || !strings.Contains(out, "+   - profile: production") || !strings.Contains(out, "-   - profile: prod") {
		t.Errorf("output:\n%s", out)
	}
	if cfg := loadSetupConfig(t, h.configPath); cfg.MFASerial != deviceOne || cfg.Accounts[0].Profile != "production" {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestSetupDeclinedReplacementLeavesConfig(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	before, _ := os.ReadFile(h.configPath)
	h.in = "\n\nn\nother\n444444444444\n\n\nn\n"
	if code := h.run("setup", "-c", h.configPath); code != 1 || !strings.Contains(h.err.String(), "aborted, config unchanged") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	after, _ := os.ReadFile(h.configPath)
	if string(before) != string(after) {
		t.Error("config changed despite refusal")
	}
	h.in = "\n\nn\nother\n444444444444\n\n\noui\nn\n"
	if code := h.run("setup", "-c", h.configPath); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if cfg := loadSetupConfig(t, h.configPath); len(cfg.Accounts) != 1 || cfg.Accounts[0].Profile != "other" {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestSetupThenLogin(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	h.in = "\n\n\ny\n\n123456\n"
	if code := h.run("setup", "-c", h.configPath); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if len(h.factory.codes) != 1 || !strings.Contains(h.out.String(), "MFA session [mfa]: new") {
		t.Fatalf("login not run: %v\n%s", h.factory.codes, h.out.String())
	}
}

func TestSetupPicksAmongSeveralDevices(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne, deviceTwo}
	h.in = "\n2\n\n\ny\n"
	if code := h.run("setup", "-c", h.configPath, "--no-login"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "2) "+deviceTwo) || !strings.Contains(h.err.String(), "Device [1]") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", h.out.String(), h.err.String())
	}
	if cfg := loadSetupConfig(t, h.configPath); cfg.MFASerial != deviceTwo {
		t.Fatalf("serial = %s", cfg.MFASerial)
	}
	if code := h.run("setup", "-c", h.configPath, "--yes"); code != 0 {
		t.Fatalf("yes rerun: %s", h.err.String())
	}
	if cfg := loadSetupConfig(t, h.configPath); cfg.MFASerial != deviceTwo {
		t.Fatalf("--yes did not keep the current device: %s", cfg.MFASerial)
	}
	h.in = "\n9\n"
	if code := h.run("setup", "-c", h.configPath); code != 1 || !strings.Contains(h.err.String(), `invalid choice "9"`) {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestSetupManualSerial(t *testing.T) {
	h := newHarness(t)
	path := h.setupPath()
	h.in = "\n" + deviceTwo + "\n\nprod\n111111111111\n\n\n"
	if code := h.run("setup", "-c", path, "--no-login"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if cfg := loadSetupConfig(t, path); cfg.MFASerial != deviceTwo {
		t.Fatalf("serial = %s", cfg.MFASerial)
	}
	h.in = "\nnot-an-arn\n"
	if code := h.run("setup", "-c", filepath.Join(h.dir, "other.yaml")); code != 1 || !strings.Contains(h.err.String(), "is not an MFA device ARN") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestSetupMFASerialFlag(t *testing.T) {
	h := newHarness(t)
	h.factory.devicesErr = errors.New("must not be called")
	if code := h.run("setup", "-c", h.setupPath(), "--from", h.writeTeamFile(t), "--yes", "--mfa-serial", deviceTwo); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if strings.Contains(h.out.String(), "Could not list") {
		t.Error("detection ran despite --mfa-serial")
	}
	if code := h.run("setup", "-c", h.setupPath(), "--yes", "--mfa-serial", "nope"); code != 1 || !strings.Contains(h.err.String(), "--mfa-serial") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestSetupFailures(t *testing.T) {
	cases := map[string]struct {
		prepare func(h *harness) []string
		want    string
	}{
		"caller error": {func(h *harness) []string {
			h.factory.callerErr = errors.New("InvalidClientTokenId")
			return []string{"--yes"}
		}, `base profile "default" cannot reach AWS`},
		"profile error": {func(h *harness) []string {
			h.factory.profileErr = errors.New("no such profile")
			return []string{"--yes"}
		}, "no such profile"},
		"bad base profile": {func(h *harness) []string {
			h.in = "a b\n"
			return nil
		}, `invalid base profile "a b"`},
		"yes without device": {func(h *harness) []string {
			return []string{"--yes"}
		}, "pass --mfa-serial"},
		"yes without accounts": {func(h *harness) []string {
			return []string{"--yes", "--mfa-serial", deviceOne}
		}, "no accounts configured"},
		"mfa profile equals base": {func(h *harness) []string {
			h.in = "\ndefault\nprod\n111111111111\n\n\n"
			return []string{"--mfa-serial", deviceOne}
		}, "invalid config: mfa_profile must differ"},
		"end of input": {func(h *harness) []string {
			h.in = ""
			return nil
		}, "read answer"},
		"missing team file": {func(h *harness) []string {
			return []string{"--from", filepath.Join(h.dir, "absent.yaml")}
		}, "read config"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			args := append([]string{"setup", "-c", h.setupPath()}, tc.prepare(h)...)
			if code := h.run(args...); code != 1 || !strings.Contains(h.err.String(), tc.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, h.err.String(), tc.want)
			}
		})
	}
}

func TestSetupRejectsBrokenExistingConfig(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(h.configPath, []byte("accounts: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("setup", "-c", h.configPath, "--yes"); code != 1 || !strings.Contains(h.err.String(), "parse config") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestSetupFromPathNeedsHome(t *testing.T) {
	h := newHarness(t)
	t.Setenv("HOME", "")
	if code := h.run("setup", "-c", h.configPath, "--from", "~/team.yaml"); code != 1 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestSetupDefaultsNeedHomeForCredentialsFile(t *testing.T) {
	h := newHarness(t)
	t.Setenv("HOME", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "")
	if code := h.run("setup", "-c", h.setupPath(), "--yes"); code != 1 || !strings.Contains(h.err.String(), "home") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestSetupWriteFailure(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	blocker := filepath.Join(h.dir, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"setup", "-c", filepath.Join(blocker, "config.yaml"), "--from", h.writeTeamFile(t), "--yes"}
	if code := h.run(args...); code != 1 || !strings.Contains(h.err.String(), "config") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestSetupConfirmEndOfInput(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceOne}
	h.in = "\n\n"
	if code := h.run("setup", "-c", h.configPath); code != 1 || !strings.Contains(h.err.String(), "read answer") {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
}

func TestLineDiff(t *testing.T) {
	got := strings.Join(lineDiff([]byte("a\nb\nc\n"), []byte("a\nc\nd\n")), "|")
	if got != "  a|- b|  c|+ d" {
		t.Errorf("lineDiff = %q", got)
	}
	if got := lineDiff(nil, []byte("x\n")); len(got) != 1 || got[0] != "+ x" {
		t.Errorf("lineDiff from empty = %q", got)
	}
}
