package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go"

	"github.com/adjambae/aws-auth/internal/awsclient"
	"github.com/adjambae/aws-auth/internal/config"
	"github.com/adjambae/aws-auth/internal/credentials"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func TestMain(m *testing.M) {
	time.Local = time.UTC
	os.Exit(m.Run())
}

type fakeClient struct{ f *fakeFactory }

func (c fakeClient) GetSessionToken(_ context.Context, _, code string, d time.Duration) (awsclient.Credentials, error) {
	c.f.codes = append(c.f.codes, code)
	return awsclient.Credentials{AccessKeyID: "MFA", SecretAccessKey: "s", SessionToken: "t", Expiration: now.Add(d)}, nil
}

func (c fakeClient) AssumeRole(_ context.Context, roleARN, _ string, d time.Duration) (awsclient.Credentials, error) {
	if roleARN == c.f.failRole {
		return awsclient.Credentials{}, &smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized"}}
	}
	return awsclient.Credentials{AccessKeyID: roleARN, SecretAccessKey: "s", SessionToken: "t", Expiration: now.Add(d)}, nil
}

func (c fakeClient) CallerARN(context.Context) (string, error) {
	if c.f.callerErr != nil {
		return "", c.f.callerErr
	}
	return "arn:aws:iam::123456789012:user/jane", nil
}

func (c fakeClient) Identity(ctx context.Context) (awsclient.Identity, error) {
	arn, err := c.CallerARN(ctx)
	return awsclient.Identity{ARN: arn, ClockSkew: c.f.skew, SkewKnown: !c.f.skewUnknown}, err
}

func (c fakeClient) MFADevices(context.Context) ([]string, error) {
	return c.f.devices, c.f.devicesErr
}

type fakeFactory struct {
	failRole    string
	codes       []string
	devices     []string
	devicesErr  error
	callerErr   error
	profileErr  error
	skew        time.Duration
	skewUnknown bool
}

func (f *fakeFactory) FromProfile(context.Context, string) (awsclient.Client, error) {
	if f.profileErr != nil {
		return nil, f.profileErr
	}
	return fakeClient{f}, nil
}

func (f *fakeFactory) FromCredentials(awsclient.Credentials) awsclient.Client {
	return fakeClient{f}
}

type harness struct {
	dir         string
	configPath  string
	credentials string
	factory     *fakeFactory
	out, err    bytes.Buffer
	in          string
	httpClient  *http.Client
	notice      string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{dir: dir, configPath: filepath.Join(dir, "config.yaml"), credentials: filepath.Join(dir, "credentials"), factory: &fakeFactory{}, httpClient: &http.Client{}}
	content := "mfa_profile: mfa\nmfa_serial: arn:aws:iam::123456789012:mfa/jane\ncredentials_file: " + h.credentials + "\naccounts:\n" +
		"  - profile: prod\n    role_arn: arn:aws:iam::111111111111:role/Admin\n" +
		"  - profile: test\n    role_arn: arn:aws:iam::222222222222:role/Admin\n"
	if err := os.WriteFile(h.configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) run(args ...string) int {
	h.out.Reset()
	h.err.Reset()
	deps := Deps{
		Version:    "1.2.3",
		In:         strings.NewReader(h.in),
		Out:        &h.out,
		Err:        &h.err,
		Now:        func() time.Time { return now },
		NewFactory: func(*config.Config) awsclient.Factory { return h.factory },
		HTTPClient: h.httpClient,
		UpdateNotice: func(context.Context) string {
			return h.notice
		},
	}
	return Execute(context.Background(), deps, args)
}

func TestRootCommandLogsInWithPromptedCode(t *testing.T) {
	h := newHarness(t)
	h.in = "123456\n"
	if code := h.run("--config", h.configPath); code != 0 {
		t.Fatalf("exit %d, stderr: %s", code, h.err.String())
	}
	if !strings.Contains(h.err.String(), "Enter MFA code: ") || len(h.factory.codes) != 1 || h.factory.codes[0] != "123456" {
		t.Errorf("prompt not used: %q %v", h.err.String(), h.factory.codes)
	}
	for _, want := range []string{
		"MFA session [mfa]: new, valid until 2026-12-12 00:00 UTC (12h0m left)",
		"ok  prod  valid until 2026-12-11 13:00 UTC (1h0m left)",
		"Credentials: " + h.credentials,
	} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("output misses %q:\n%s", want, h.out.String())
		}
	}
}

func TestLoginSubcommandReusesSessionAndShowsVerboseDetails(t *testing.T) {
	h := newHarness(t)
	h.in = "123456"
	if code := h.run("-c", h.configPath); code != 0 {
		t.Fatalf("first login exit %d: %s", code, h.err.String())
	}
	h.in = ""
	if code := h.run("login", "-c", h.configPath, "-V", "-p", "test"); code != 0 {
		t.Fatalf("second login exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	for _, want := range []string{"[mfa]: reused", "Role session name: aws-auth-jane", "Config: " + h.configPath, "test"} {
		if !strings.Contains(out, want) {
			t.Errorf("output misses %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "prod") || len(h.factory.codes) != 1 {
		t.Errorf("unexpected refresh: %s %v", out, h.factory.codes)
	}
}

func TestLoginWithFlagCodeAndForce(t *testing.T) {
	h := newHarness(t)
	if code := h.run("login", "-c", h.configPath, "-m", "111111"); code != 0 {
		t.Fatal(h.err.String())
	}
	if code := h.run("-c", h.configPath, "-f", "-m", "222222"); code != 0 {
		t.Fatal(h.err.String())
	}
	if strings.Join(h.factory.codes, ",") != "111111,222222" || strings.Contains(h.err.String(), "Enter MFA code") {
		t.Errorf("codes = %v, stderr = %q", h.factory.codes, h.err.String())
	}
}

func TestLoginReportsFailedProfilesWithExitCode(t *testing.T) {
	h := newHarness(t)
	h.factory.failRole = "arn:aws:iam::111111111111:role/Admin"
	if code := h.run("-c", h.configPath, "-m", "123456"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	out := h.out.String()
	if !strings.Contains(out, "FAILED  prod  operation error STS: AssumeRole") || !strings.Contains(h.err.String(), "1 of 2 profile(s) failed") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out, h.err.String())
	}
	if !strings.Contains(out, "hint: the role refused the session") {
		t.Errorf("no hint under the failed profile:\n%s", out)
	}
}

func TestErrorsCarryAHint(t *testing.T) {
	h := newHarness(t)
	h.factory.profileErr = fmt.Errorf("load AWS profile: %w", awsconfig.SharedConfigProfileNotExistError{Profile: "default"})
	if code := h.run("-c", h.configPath, "-m", "123456"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.err.String(), "\nhint: the base profile is missing") {
		t.Errorf("stderr misses the hint:\n%s", h.err.String())
	}
}

func TestLoginErrors(t *testing.T) {
	h := newHarness(t)
	if code := h.run("-c", filepath.Join(h.dir, "absent.yaml")); code != 1 || !strings.Contains(h.err.String(), "aws-auth setup") {
		t.Errorf("missing config: exit %d, %s", code, h.err.String())
	}
	h.in = ""
	if code := h.run("-c", h.configPath); code != 1 || !strings.Contains(h.err.String(), "read MFA code") {
		t.Errorf("empty stdin: exit %d, %s", code, h.err.String())
	}
	if code := h.run("-c", h.configPath, "unexpected"); code != 1 {
		t.Errorf("extra argument accepted")
	}
}

func TestStatus(t *testing.T) {
	h := newHarness(t)
	file, err := credentials.Load(h.credentials)
	if err != nil {
		t.Fatal(err)
	}
	file.Set("mfa", credentials.Entry{AccessKeyID: "a", SecretAccessKey: "s", SessionToken: "t", Expiration: now.Add(90 * time.Minute)})
	file.Set("prod", credentials.Entry{AccessKeyID: "a", SecretAccessKey: "s", SessionToken: "t", Expiration: now.Add(-time.Hour)})
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
	if code := h.run("status", "-c", h.configPath); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	out := h.out.String()
	for _, want := range []string{
		"mfa   valid until 2026-12-11 13:30 UTC (1h30m left)",
		"prod  expired since 2026-12-11 11:00 UTC",
		"test  missing",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("status misses %q:\n%s", want, out)
		}
	}
}

func TestStatusShowsProfilesWithoutExpiration(t *testing.T) {
	h := newHarness(t)
	if err := os.WriteFile(h.credentials, []byte("[prod]\naws_access_key_id = a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("status", "-c", h.configPath); code != 0 || !strings.Contains(h.out.String(), "prod  unknown expiry") {
		t.Fatalf("exit %d:\n%s", code, h.out.String())
	}
}

func TestStatusErrors(t *testing.T) {
	h := newHarness(t)
	if code := h.run("status", "-c", filepath.Join(h.dir, "absent.yaml")); code != 1 {
		t.Error("missing config accepted")
	}
	if err := os.WriteFile(h.credentials, []byte("[broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("status", "-c", h.configPath); code != 1 || !strings.Contains(h.err.String(), "parse credentials") {
		t.Errorf("broken credentials: exit %d, %s", code, h.err.String())
	}
}

func TestConfigPathResolutionErrors(t *testing.T) {
	h := newHarness(t)
	t.Setenv("HOME", "")
	t.Setenv("AWS_AUTH_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	if code := h.run("status"); code != 1 {
		t.Error("expected failure without home for default path")
	}
	if code := h.run("setup", "-c", "~/config.yaml"); code != 1 {
		t.Error("expected failure without home for ~ path")
	}
}

func TestVersion(t *testing.T) {
	h := newHarness(t)
	if code := h.run("version"); code != 0 || h.out.String() != "aws-auth 1.2.3\n" {
		t.Errorf("version: %d %q", code, h.out.String())
	}
	if code := h.run("--version"); code != 0 || h.out.String() != "aws-auth 1.2.3\n" {
		t.Errorf("--version: %d %q", code, h.out.String())
	}
}

func TestDefaultDeps(t *testing.T) {
	d := DefaultDeps("x")
	if d.Version != "x" || d.In != os.Stdin || d.Out != os.Stdout || d.Err != os.Stderr || d.Now == nil {
		t.Fatalf("unexpected deps %+v", d)
	}
	factory := d.NewFactory(&config.Config{Region: "eu-west-1", CredentialsFile: "/c"})
	if sdk, ok := factory.(awsclient.SDKFactory); !ok || sdk.Region != "eu-west-1" || sdk.CredentialsFile != "/c" {
		t.Fatalf("factory = %#v", factory)
	}
}

func TestFormatDuration(t *testing.T) {
	cases := map[time.Duration]string{
		-time.Minute:                    "0m",
		29 * time.Second:                "0m",
		32*time.Minute + 40*time.Second: "33m",
		11*time.Hour + 32*time.Minute:   "11h32m",
	}
	for d, want := range cases {
		if got := formatDuration(d); got != want {
			t.Errorf("formatDuration(%s) = %s, want %s", d, got, want)
		}
	}
}

func TestLoginShowsUpdateNoticeOnSuccessOnly(t *testing.T) {
	h := newHarness(t)
	h.notice = "aws-auth v9.0.0 is available"
	if code := h.run("-c", h.configPath, "-m", "123456"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.err.String(), "aws-auth v9.0.0 is available\n") || strings.Contains(h.out.String(), "available") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", h.out.String(), h.err.String())
	}
	h.factory.failRole = "arn:aws:iam::111111111111:role/Admin"
	if code := h.run("-c", h.configPath, "-m", "123456"); code != 1 || strings.Contains(h.err.String(), "available") {
		t.Errorf("failed login: exit %d, stderr %q", code, h.err.String())
	}
}

func TestDefaultDepsAndTerminalDetection(t *testing.T) {
	d := DefaultDeps("v1.0.0")
	if d.UpdateNotice == nil || d.HTTPClient == nil || d.NewFactory == nil {
		t.Fatalf("deps = %+v", d)
	}
	file, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if isTerminal(file) {
		t.Error("a regular file is not a terminal")
	}
	t.Setenv("AWS_AUTH_NO_UPDATE_CHECK", "1")
	if notice := DefaultDeps("v0.0.1").UpdateNotice(t.Context()); notice != "" {
		t.Errorf("notice with the check disabled: %q", notice)
	}
}
