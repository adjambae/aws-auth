package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adjambae/aws-auth/internal/awsclient"
	"github.com/adjambae/aws-auth/internal/config"
	"github.com/adjambae/aws-auth/internal/credentials"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

type fakeClient struct {
	factory *fakeFactory
	name    string
}

func (c *fakeClient) GetSessionToken(_ context.Context, serial, code string, d time.Duration) (awsclient.Credentials, error) {
	f := c.factory
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessionCalls = append(f.sessionCalls, serial+"|"+code+"|"+d.String())
	if f.sessionErr != nil {
		return awsclient.Credentials{}, f.sessionErr
	}
	return creds("MFA", now.Add(d)), nil
}

func (c *fakeClient) AssumeRole(_ context.Context, roleARN, sessionName string, d time.Duration) (awsclient.Credentials, error) {
	f := c.factory
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assumeCalls = append(f.assumeCalls, c.name+"|"+roleARN+"|"+sessionName+"|"+d.String())
	if err, ok := f.assumeErr[roleARN]; ok {
		return awsclient.Credentials{}, err
	}
	return creds(roleARN, now.Add(d)), nil
}

func (c *fakeClient) MFADevices(context.Context) ([]string, error) {
	return nil, nil
}

func (c *fakeClient) Identity(ctx context.Context) (awsclient.Identity, error) {
	arn, err := c.CallerARN(ctx)
	return awsclient.Identity{ARN: arn}, err
}

func (c *fakeClient) CallerARN(context.Context) (string, error) {
	if c.factory.callerErr != nil {
		return "", c.factory.callerErr
	}
	return "arn:aws:iam::123456789012:user/jane.doe", nil
}

type fakeFactory struct {
	mu           sync.Mutex
	profileErr   error
	sessionErr   error
	callerErr    error
	assumeErr    map[string]error
	profiles     []string
	sessionCalls []string
	assumeCalls  []string
}

func (f *fakeFactory) FromProfile(_ context.Context, profile string) (awsclient.Client, error) {
	f.profiles = append(f.profiles, profile)
	if f.profileErr != nil {
		return nil, f.profileErr
	}
	return &fakeClient{factory: f, name: "profile:" + profile}, nil
}

func (f *fakeFactory) FromCredentials(c awsclient.Credentials) awsclient.Client {
	return &fakeClient{factory: f, name: "creds:" + c.AccessKeyID}
}

func creds(id string, expiration time.Time) awsclient.Credentials {
	return awsclient.Credentials{AccessKeyID: id, SecretAccessKey: "secret-" + id, SessionToken: "token-" + id, Expiration: expiration}
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		BaseProfile:     "default",
		MFAProfile:      "mfa",
		MFASerial:       "arn:aws:iam::123456789012:mfa/jane",
		SessionDuration: 12 * time.Hour,
		RoleDuration:    time.Hour,
		CredentialsFile: filepath.Join(t.TempDir(), "credentials"),
		Accounts: []config.Account{
			{Profile: "prod", RoleARN: "arn:aws:iam::111111111111:role/Admin"},
			{Profile: "test", RoleARN: "arn:aws:iam::222222222222:role/Admin"},
		},
	}
}

func newService(cfg *config.Config, factory *fakeFactory, code string) (*Service, *int) {
	prompts := 0
	return &Service{
		Config:  cfg,
		Factory: factory,
		Prompt: func(context.Context) (string, error) {
			prompts++
			return code, nil
		},
		Now: func() time.Time { return now },
	}, &prompts
}

func storeMFASession(t *testing.T, cfg *config.Config, expiration time.Time) {
	t.Helper()
	file, err := credentials.Load(cfg.CredentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	entry := toEntry(creds("STORED", expiration))
	entry.MFASerial = cfg.MFASerial
	file.Set(cfg.MFAProfile, entry)
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
}

func loadEntry(t *testing.T, cfg *config.Config, profile string) credentials.Entry {
	t.Helper()
	file, err := credentials.Load(cfg.CredentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := file.Get(profile)
	if !ok {
		t.Fatalf("profile %s not written", profile)
	}
	return entry
}

func TestLoginWithoutStoredSessionPromptsAndWritesAllProfiles(t *testing.T) {
	cfg := testConfig(t)
	factory := &fakeFactory{}
	service, prompts := newService(cfg, factory, " 123456\n")

	report, err := service.Login(context.Background(), Options{})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if *prompts != 1 || report.MFAReused {
		t.Errorf("prompts = %d, reused = %v", *prompts, report.MFAReused)
	}
	if len(factory.profiles) != 1 || factory.profiles[0] != "default" {
		t.Errorf("base profile calls = %v", factory.profiles)
	}
	if factory.sessionCalls[0] != "arn:aws:iam::123456789012:mfa/jane|123456|12h0m0s" {
		t.Errorf("session call = %v", factory.sessionCalls)
	}
	if report.SessionName != "aws-auth-jane.doe" || report.Failures() != 0 || len(report.Accounts) != 2 {
		t.Errorf("report = %+v", report)
	}
	if report.Credentials != cfg.CredentialsFile || !report.MFAExpiration.Equal(now.Add(12*time.Hour)) {
		t.Errorf("report = %+v", report)
	}
	if got := loadEntry(t, cfg, "mfa"); got.AccessKeyID != "MFA" {
		t.Errorf("mfa profile = %+v", got)
	}
	for _, account := range cfg.Accounts {
		if got := loadEntry(t, cfg, account.Profile); got.AccessKeyID != account.RoleARN || !got.Expiration.Equal(now.Add(time.Hour)) {
			t.Errorf("%s profile = %+v", account.Profile, got)
		}
	}
}

func TestLoginAssumesRolesWithMFASessionCredentials(t *testing.T) {
	cfg := testConfig(t)
	factory := &fakeFactory{}
	service, _ := newService(cfg, factory, "123456")
	if _, err := service.Login(context.Background(), Options{}); err != nil {
		t.Fatal(err)
	}
	if len(factory.assumeCalls) != 2 {
		t.Fatalf("assume calls = %v", factory.assumeCalls)
	}
	for _, call := range factory.assumeCalls {
		if !strings.HasPrefix(call, "creds:MFA|") || !strings.HasSuffix(call, "|aws-auth-jane.doe|1h0m0s") {
			t.Errorf("unexpected assume call %s", call)
		}
	}
}

func TestLoginReusesValidStoredSession(t *testing.T) {
	cfg := testConfig(t)
	storeMFASession(t, cfg, now.Add(2*time.Hour))
	factory := &fakeFactory{}
	service, prompts := newService(cfg, factory, "")

	report, err := service.Login(context.Background(), Options{})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if *prompts != 0 || !report.MFAReused || len(factory.sessionCalls) != 0 {
		t.Errorf("prompts = %d, reused = %v, session calls = %v", *prompts, report.MFAReused, factory.sessionCalls)
	}
	if !strings.HasPrefix(factory.assumeCalls[0], "creds:STORED|") {
		t.Errorf("roles not assumed with stored session: %v", factory.assumeCalls)
	}
	if got := loadEntry(t, cfg, "mfa"); got.AccessKeyID != "STORED" {
		t.Errorf("stored mfa session overwritten: %+v", got)
	}
}

func TestLoginRenewsSessionCloseToExpiry(t *testing.T) {
	cfg := testConfig(t)
	storeMFASession(t, cfg, now.Add(MinRemainingTime-time.Second))
	factory := &fakeFactory{}
	service, prompts := newService(cfg, factory, "123456")
	report, err := service.Login(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if *prompts != 1 || report.MFAReused {
		t.Errorf("prompts = %d, reused = %v", *prompts, report.MFAReused)
	}
}

func TestLoginForceMFAIgnoresStoredSession(t *testing.T) {
	cfg := testConfig(t)
	storeMFASession(t, cfg, now.Add(2*time.Hour))
	service, prompts := newService(cfg, &fakeFactory{}, "123456")
	report, err := service.Login(context.Background(), Options{ForceMFA: true})
	if err != nil {
		t.Fatal(err)
	}
	if *prompts != 1 || report.MFAReused {
		t.Errorf("prompts = %d, reused = %v", *prompts, report.MFAReused)
	}
}

func TestLoginWithCodeSkipsPromptAndStoredSession(t *testing.T) {
	cfg := testConfig(t)
	storeMFASession(t, cfg, now.Add(2*time.Hour))
	factory := &fakeFactory{}
	service, prompts := newService(cfg, factory, "")
	report, err := service.Login(context.Background(), Options{MFACode: "654321"})
	if err != nil {
		t.Fatal(err)
	}
	if *prompts != 0 || report.MFAReused || !strings.Contains(factory.sessionCalls[0], "|654321|") {
		t.Errorf("prompts = %d, reused = %v, calls = %v", *prompts, report.MFAReused, factory.sessionCalls)
	}
}

func TestLoginRestrictedToSelectedProfiles(t *testing.T) {
	cfg := testConfig(t)
	factory := &fakeFactory{}
	service, _ := newService(cfg, factory, "123456")
	report, err := service.Login(context.Background(), Options{Profiles: []string{"test"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Accounts) != 1 || report.Accounts[0].Profile != "test" || len(factory.assumeCalls) != 1 {
		t.Errorf("report = %+v, calls = %v", report, factory.assumeCalls)
	}
}

func TestLoginRejectsUnknownProfileBeforeAnyCall(t *testing.T) {
	factory := &fakeFactory{}
	service, prompts := newService(testConfig(t), factory, "123456")
	if _, err := service.Login(context.Background(), Options{Profiles: []string{"nope"}}); err == nil {
		t.Fatal("expected error")
	}
	if *prompts != 0 || len(factory.profiles) != 0 {
		t.Error("calls made despite unknown profile")
	}
}

func TestLoginKeepsGoingWhenOneRoleFails(t *testing.T) {
	cfg := testConfig(t)
	denied := errors.New("AccessDenied")
	factory := &fakeFactory{assumeErr: map[string]error{cfg.Accounts[0].RoleARN: denied}}
	service, _ := newService(cfg, factory, "123456")

	report, err := service.Login(context.Background(), Options{})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if report.Failures() != 1 || !errors.Is(report.Accounts[0].Err, denied) || report.Accounts[1].Err != nil {
		t.Errorf("report = %+v", report)
	}
	file, _ := credentials.Load(cfg.CredentialsFile)
	if _, ok := file.Get("prod"); ok {
		t.Error("failed profile must not be written")
	}
	if got := loadEntry(t, cfg, "test"); got.AccessKeyID != cfg.Accounts[1].RoleARN {
		t.Errorf("test profile = %+v", got)
	}
}

func TestLoginUsesConfiguredSessionName(t *testing.T) {
	cfg := testConfig(t)
	cfg.SessionName = "custom-name"
	factory := &fakeFactory{callerErr: errors.New("must not be called")}
	service, _ := newService(cfg, factory, "123456")
	report, err := service.Login(context.Background(), Options{})
	if err != nil || report.SessionName != "custom-name" {
		t.Fatalf("report = %+v, err = %v", report, err)
	}
}

func TestLoginCallerFailureKeepsNewMFASession(t *testing.T) {
	cfg := testConfig(t)
	factory := &fakeFactory{callerErr: errors.New("expired")}
	service, _ := newService(cfg, factory, "123456")
	_, err := service.Login(context.Background(), Options{})
	if err == nil || strings.Contains(err.Error(), "--force-mfa") {
		t.Fatalf("err = %v", err)
	}
	if got := loadEntry(t, cfg, "mfa"); got.AccessKeyID != "MFA" {
		t.Errorf("new mfa session not saved: %+v", got)
	}
}

func TestLoginCallerFailureOnReusedSessionSuggestsForceMFA(t *testing.T) {
	cfg := testConfig(t)
	storeMFASession(t, cfg, now.Add(2*time.Hour))
	service, _ := newService(cfg, &fakeFactory{callerErr: errors.New("revoked")}, "")
	_, err := service.Login(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "--force-mfa") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoginFailsWhenCredentialsCannotBeLoaded(t *testing.T) {
	cfg := testConfig(t)
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.CredentialsFile = filepath.Join(blocker, "credentials")
	service, _ := newService(cfg, &fakeFactory{}, "123456")
	if _, err := service.Login(context.Background(), Options{}); err == nil {
		t.Fatal("expected load error")
	}
}

func TestLoginFailures(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		factory *fakeFactory
		code    string
		prompt  error
		want    error
	}{
		"bad code":      {&fakeFactory{}, "12ab56", nil, ErrInvalidMFACode},
		"prompt error":  {&fakeFactory{}, "", boom, boom},
		"profile error": {&fakeFactory{profileErr: boom}, "123456", nil, boom},
		"session error": {&fakeFactory{sessionErr: boom}, "123456", nil, boom},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t)
			service, _ := newService(cfg, tc.factory, tc.code)
			if tc.prompt != nil {
				service.Prompt = func(context.Context) (string, error) { return "", tc.prompt }
			}
			if _, err := service.Login(context.Background(), Options{}); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if _, err := os.Stat(cfg.CredentialsFile); !os.IsNotExist(err) {
				t.Errorf("credentials written despite failure: %v", err)
			}
		})
	}
}

func TestLoginSaveFailureIsReturned(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	cfg := testConfig(t)
	dir := filepath.Dir(cfg.CredentialsFile)
	service, _ := newService(cfg, &fakeFactory{}, "123456")
	if err := os.WriteFile(cfg.CredentialsFile+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := service.Login(context.Background(), Options{}); err == nil {
		t.Fatal("expected save error")
	}
	service.Factory = &fakeFactory{callerErr: errors.New("caller")}
	_, err := service.Login(context.Background(), Options{})
	if err == nil || !strings.Contains(err.Error(), "caller") || !strings.Contains(err.Error(), "temporary file") {
		t.Fatalf("expected joined caller and save errors, got %v", err)
	}
}

func TestSessionNameFromARN(t *testing.T) {
	cases := map[string]string{
		"arn:aws:iam::123456789012:user/jane.doe":              "aws-auth-jane.doe",
		"arn:aws:iam::123456789012:user/team/jane+ops@example": "aws-auth-jane+ops@example",
		"arn:aws:iam::123456789012:user/jane doe#1":            "aws-auth-jane-doe-1",
		"arn:aws:iam::123456789012:root":                       "aws-auth-arn-aws-iam--123456789012-root",
		"arn:aws:iam::1:user/" + strings.Repeat("x", 80):       "aws-auth-" + strings.Repeat("x", 55),
	}
	for arn, want := range cases {
		if got := SessionNameFromARN(arn); got != want {
			t.Errorf("SessionNameFromARN(%q) = %q, want %q", arn, got, want)
		}
	}
}

func TestLoginIgnoresSessionOpenedWithAnotherMFADevice(t *testing.T) {
	cfg := testConfig(t)
	storeMFASession(t, cfg, now.Add(2*time.Hour))
	cfg.MFASerial = "arn:aws:iam::123456789012:mfa/someone-else"
	factory := &fakeFactory{}
	service, prompts := newService(cfg, factory, "123456")
	report, err := service.Login(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if *prompts != 1 || report.MFAReused {
		t.Errorf("prompts = %d, reused = %v", *prompts, report.MFAReused)
	}
	if got := loadEntry(t, cfg, "mfa"); got.MFASerial != cfg.MFASerial || got.AccessKeyID != "MFA" {
		t.Errorf("mfa profile = %+v", got)
	}
}

func TestLoginLockFailure(t *testing.T) {
	cfg := testConfig(t)
	if err := os.Mkdir(cfg.CredentialsFile+".lock", 0o700); err != nil {
		t.Fatal(err)
	}
	service, prompts := newService(cfg, &fakeFactory{}, "123456")
	if _, err := service.Login(context.Background(), Options{}); err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("err = %v", err)
	}
	if *prompts != 0 {
		t.Error("prompted despite lock failure")
	}
}

func storeProfile(t *testing.T, cfg *config.Config, profile string, c awsclient.Credentials) {
	t.Helper()
	file, err := credentials.Load(cfg.CredentialsFile)
	if err != nil {
		t.Fatal(err)
	}
	file.Set(profile, toEntry(c))
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialsReturnsStoredRoleWhileValid(t *testing.T) {
	cfg := testConfig(t)
	factory := &fakeFactory{}
	service, prompts := newService(cfg, factory, "")
	storeProfile(t, cfg, "prod", creds("ROLE", now.Add(30*time.Minute)))
	got, err := service.Credentials(context.Background(), "prod")
	if err != nil || got.AccessKeyID != "ROLE" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if len(factory.assumeCalls) != 0 || *prompts != 0 {
		t.Errorf("unexpected calls: %v, prompts %d", factory.assumeCalls, *prompts)
	}
}

func TestCredentialsAssumesRoleWithStoredMFASession(t *testing.T) {
	cfg := testConfig(t)
	factory := &fakeFactory{}
	service, prompts := newService(cfg, factory, "")
	storeMFASession(t, cfg, now.Add(time.Hour))
	storeProfile(t, cfg, "prod", creds("OLD", now.Add(2*time.Minute)))
	got, err := service.Credentials(context.Background(), "prod")
	if err != nil || got.AccessKeyID != cfg.Accounts[0].RoleARN {
		t.Fatalf("got %+v, %v", got, err)
	}
	if want := "creds:STORED|" + cfg.Accounts[0].RoleARN + "|aws-auth-jane.doe|1h0m0s"; len(factory.assumeCalls) != 1 || factory.assumeCalls[0] != want {
		t.Errorf("assume calls = %v, want %q", factory.assumeCalls, want)
	}
	if entry := loadEntry(t, cfg, "prod"); entry.AccessKeyID != cfg.Accounts[0].RoleARN {
		t.Errorf("stored entry = %+v", entry)
	}
	if *prompts != 0 || len(factory.sessionCalls) != 0 {
		t.Errorf("prompted %d times, session calls %v", *prompts, factory.sessionCalls)
	}
}

func TestCredentialsErrors(t *testing.T) {
	assumeErr := errors.New("AccessDenied")
	callerErr := errors.New("caller failed")
	tests := []struct {
		name    string
		profile string
		prepare func(t *testing.T, cfg *config.Config, f *fakeFactory)
		want    error
		wantMsg string
	}{
		{name: "unknown profile", profile: "nope", wantMsg: "nope"},
		{name: "no MFA session", profile: "prod", want: ErrMFASessionExpired},
		{
			name:    "expired MFA session",
			profile: "prod",
			prepare: func(t *testing.T, cfg *config.Config, _ *fakeFactory) { storeMFASession(t, cfg, now.Add(time.Minute)) },
			want:    ErrMFASessionExpired,
		},
		{
			name:    "session from another device",
			profile: "prod",
			prepare: func(t *testing.T, cfg *config.Config, _ *fakeFactory) {
				storeMFASession(t, cfg, now.Add(time.Hour))
				cfg.MFASerial = "arn:aws:iam::123456789012:mfa/other"
			},
			want: ErrMFASessionExpired,
		},
		{
			name:    "role refused",
			profile: "prod",
			prepare: func(t *testing.T, cfg *config.Config, f *fakeFactory) {
				storeMFASession(t, cfg, now.Add(time.Hour))
				f.assumeErr = map[string]error{cfg.Accounts[0].RoleARN: assumeErr}
			},
			want: assumeErr,
		},
		{
			name:    "session name lookup fails",
			profile: "prod",
			prepare: func(t *testing.T, cfg *config.Config, f *fakeFactory) {
				storeMFASession(t, cfg, now.Add(time.Hour))
				f.callerErr = callerErr
			},
			want: callerErr,
		},
		{
			name:    "credentials file unreadable",
			profile: "prod",
			prepare: func(t *testing.T, cfg *config.Config, _ *fakeFactory) {
				if err := os.WriteFile(cfg.CredentialsFile, []byte("[broken\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantMsg: "credentials",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t)
			factory := &fakeFactory{}
			if tt.prepare != nil {
				tt.prepare(t, cfg, factory)
			}
			service, prompts := newService(cfg, factory, "123456")
			_, err := service.Credentials(context.Background(), tt.profile)
			if err == nil {
				t.Fatal("no error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
				t.Errorf("err = %v, want it to mention %q", err, tt.wantMsg)
			}
			if *prompts != 0 {
				t.Error("prompted for an MFA code")
			}
		})
	}
}

func storePermanentKeys(t *testing.T, cfg *config.Config, profile string) {
	t.Helper()
	content := "[" + profile + "]\naws_access_key_id = AKIA\naws_secret_access_key = secret\n"
	if err := os.WriteFile(cfg.CredentialsFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPermanentKeysAreNeverOverwritten(t *testing.T) {
	for _, profile := range []string{"mfa", "prod"} {
		t.Run("login over "+profile, func(t *testing.T) {
			cfg := testConfig(t)
			storePermanentKeys(t, cfg, profile)
			factory := &fakeFactory{}
			service, prompts := newService(cfg, factory, "123456")
			_, err := service.Login(context.Background(), Options{})
			if !errors.Is(err, ErrPermanentKeys) || !strings.Contains(err.Error(), `"`+profile+`"`) {
				t.Fatalf("err = %v", err)
			}
			if *prompts != 0 || len(factory.sessionCalls) != 0 {
				t.Error("asked for an MFA code before refusing")
			}
			if entry := loadEntry(t, cfg, profile); entry.AccessKeyID != "AKIA" || entry.SessionToken != "" {
				t.Errorf("permanent keys changed: %+v", entry)
			}
		})
	}
	t.Run("credential process", func(t *testing.T) {
		cfg := testConfig(t)
		storePermanentKeys(t, cfg, "prod")
		service, _ := newService(cfg, &fakeFactory{}, "")
		if _, err := service.Credentials(context.Background(), "prod"); !errors.Is(err, ErrPermanentKeys) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("profiles outside the selection are not checked", func(t *testing.T) {
		cfg := testConfig(t)
		storePermanentKeys(t, cfg, "prod")
		service, _ := newService(cfg, &fakeFactory{}, "123456")
		if _, err := service.Login(context.Background(), Options{Profiles: []string{"test"}}); err != nil {
			t.Fatalf("err = %v", err)
		}
	})
}
