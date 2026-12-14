package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

func (h *harness) writeCredentials(t *testing.T, mode os.FileMode, mfaSerial string, mfaExpiry time.Time) {
	t.Helper()
	content := "[default]\naws_access_key_id = AKIA\naws_secret_access_key = secret\n"
	if !mfaExpiry.IsZero() {
		content += fmt.Sprintf("[mfa]\naws_access_key_id = ASIA\naws_secret_access_key = s\naws_session_token = t\naws_session_expiration = %s\naws_mfa_serial = %s\n",
			mfaExpiry.UTC().Format(time.RFC3339), mfaSerial)
	}
	if err := os.WriteFile(h.credentials, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.credentials, mode); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorAllGood(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceTwo, deviceOne}
	h.factory.skew = 3 * time.Second
	h.writeCredentials(t, 0o600, deviceOne, now.Add(time.Hour))
	if code := h.run("doctor", "-c", h.configPath); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	for _, want := range []string{
		"✓ config: " + h.configPath,
		"✓ credentials file: " + h.credentials,
		"✓ base profile [default]: works as arn:aws:iam::123456789012:user/jane",
		"✓ clock: in sync with AWS (3s)",
		"✓ MFA device: " + deviceOne,
		"✓ MFA session [mfa]: valid until",
	} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("output misses %q:\n%s", want, h.out.String())
		}
	}
	if strings.ContainsAny(h.out.String(), "!✗") {
		t.Errorf("unexpected warning:\n%s", h.out.String())
	}
}

func TestDoctorReportsProblems(t *testing.T) {
	h := newHarness(t)
	h.factory.devices = []string{deviceTwo}
	h.factory.skew = -10 * time.Minute
	h.writeCredentials(t, 0o644, deviceOne, now.Add(-time.Hour))
	if code := h.run("doctor", "-c", h.configPath); code != 1 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{
		"! credentials file: " + h.credentials + " is readable by other users (0644)",
		"hint: chmod 600 " + h.credentials,
		"✗ clock: off by 10m0s compared with AWS",
		"✗ MFA device: " + deviceOne + " is not one of your devices (" + deviceTwo + ")",
		"! MFA session [mfa]: expired",
	} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("output misses %q:\n%s", want, h.out.String())
		}
	}
	if !strings.Contains(h.err.String(), "2 check(s) failed") {
		t.Errorf("stderr = %q", h.err.String())
	}
}

func TestDoctorWarnings(t *testing.T) {
	h := newHarness(t)
	h.factory.devicesErr = errors.New("AccessDenied")
	h.factory.skewUnknown = true
	h.writeCredentials(t, 0o600, deviceTwo, now.Add(time.Hour))
	if code := h.run("doctor", "-c", h.configPath); code != 0 {
		t.Fatalf("exit %d\n%s", code, h.out.String())
	}
	for _, want := range []string{
		"! clock: could not compare with AWS",
		"! MFA device: could not list your devices: AccessDenied",
		"! MFA session [mfa]: opened with another MFA device",
	} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("output misses %q:\n%s", want, h.out.String())
		}
	}
}

func TestDoctorWithoutMFASessionOrDevice(t *testing.T) {
	h := newHarness(t)
	h.writeCredentials(t, 0o600, "", time.Time{})
	if code := h.run("doctor", "-c", h.configPath); code != 1 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"✗ MFA device: your IAM user has no MFA device", "! MFA session [mfa]: none yet"} {
		if !strings.Contains(h.out.String(), want) {
			t.Errorf("output misses %q:\n%s", want, h.out.String())
		}
	}
}

func TestDoctorFailures(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, h *harness) []string
		want    []string
	}{
		{
			name: "missing config",
			prepare: func(_ *testing.T, h *harness) []string {
				return []string{"doctor", "-c", filepath.Join(h.dir, "absent.yaml")}
			},
			want: []string{"✗ config: ", "aws-auth setup"},
		},
		{
			name: "missing credentials file and profile",
			prepare: func(_ *testing.T, h *harness) []string {
				h.factory.profileErr = fmt.Errorf("load AWS profile: %w", awsconfig.SharedConfigProfileNotExistError{Profile: "default"})
				return []string{"doctor", "-c", h.configPath}
			},
			want: []string{"✗ credentials file: ", "✗ base profile [default]: load AWS profile", "hint: the base profile is missing"},
		},
		{
			name: "base profile without keys and rejected",
			prepare: func(t *testing.T, h *harness) []string {
				if err := os.WriteFile(h.credentials, []byte("[other]\nx = y\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				h.factory.callerErr = errors.New("InvalidClientTokenId")
				return []string{"doctor", "-c", h.configPath}
			},
			want: []string{"! base profile [default]: no access key in", "✗ base profile [default]: InvalidClientTokenId"},
		},
		{
			name: "unreadable credentials file",
			prepare: func(t *testing.T, h *harness) []string {
				if err := os.WriteFile(h.credentials, []byte("[broken\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"doctor", "-c", h.configPath}
			},
			want: []string{"✗ credentials file: "},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.factory.devices = []string{deviceOne}
			args := tt.prepare(t, h)
			if code := h.run(args...); code != 1 {
				t.Fatalf("exit %d\n%s", code, h.out.String())
			}
			for _, want := range tt.want {
				if !strings.Contains(h.out.String(), want) {
					t.Errorf("output misses %q:\n%s", want, h.out.String())
				}
			}
		})
	}
}
