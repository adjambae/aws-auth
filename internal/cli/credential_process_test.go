package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCredentialProcessPrintsJSON(t *testing.T) {
	h := newHarness(t)
	h.writeCredentials(t, 0o600, deviceOne, now.Add(time.Hour))
	if code := h.run("credential-process", "-c", h.configPath, "prod"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	var got processCredentials
	if err := json.Unmarshal(h.out.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, h.out.String())
	}
	want := processCredentials{
		Version:         1,
		AccessKeyID:     "arn:aws:iam::111111111111:role/Admin",
		SecretAccessKey: "s",
		SessionToken:    "t",
		Expiration:      "2026-12-11T13:00:00Z",
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if h.err.String() != "" {
		t.Errorf("stderr = %q", h.err.String())
	}
}

func TestCredentialProcessErrors(t *testing.T) {
	h := newHarness(t)
	h.writeCredentials(t, 0o600, deviceOne, now.Add(-time.Hour))
	if code := h.run("credential-process", "-c", h.configPath, "prod"); code != 1 || !strings.Contains(h.err.String(), "run aws-auth in a terminal") || h.out.Len() != 0 {
		t.Errorf("expired session: exit %d, stdout %q, stderr %q", code, h.out.String(), h.err.String())
	}
	if code := h.run("credential-process", "-c", h.configPath); code != 1 {
		t.Errorf("missing profile argument: exit %d", code)
	}
	if code := h.run("credential-process", "-c", h.configPath+".absent", "prod"); code != 1 || !strings.Contains(h.err.String(), "aws-auth setup") {
		t.Errorf("missing config: exit %d, %s", code, h.err.String())
	}
}
