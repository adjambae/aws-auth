package awserr

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go"
)

func apiError(operation, code, message string) error {
	return fmt.Errorf("wrapped: %w", &smithy.OperationError{
		ServiceID:     "STS",
		OperationName: operation,
		Err:           &smithy.GenericAPIError{Code: code, Message: message},
	})
}

func TestHint(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"unrelated error", errors.New("boom"), ""},
		{"unknown API code", apiError("AssumeRole", "Throttling", "slow down"), ""},
		{"MFA code refused", apiError("GetSessionToken", "AccessDenied", "MultiFactorAuthentication failed with invalid MFA one time pass code."), "MFA code was refused"},
		{"other GetSessionToken denial", apiError("GetSessionToken", "AccessDenied", "not allowed"), "sts:GetSessionToken"},
		{"role refused", apiError("AssumeRole", "AccessDenied", "not authorized to perform: sts:AssumeRole"), "trust policy"},
		{"access denied elsewhere", apiError("ListMFADevices", "AccessDenied", "not authorized"), ""},
		{"unknown access key", apiError("GetSessionToken", "InvalidClientTokenId", "The security token included in the request is invalid."), "access key"},
		{"wrong secret or clock", apiError("GetCallerIdentity", "SignatureDoesNotMatch", "signature mismatch"), "secret key"},
		{"expired session", apiError("AssumeRole", "ExpiredToken", "The security token included in the request is expired"), "--force-mfa"},
		{"clock skew", apiError("GetSessionToken", "RequestExpired", "Request has expired."), "clock"},
		{"role duration too long", apiError("AssumeRole", "ValidationError", "The requested DurationSeconds exceeds the MaxSessionDuration set for this role."), "role_duration"},
		{"other validation error", apiError("AssumeRole", "ValidationError", "bad session name"), ""},
		{"missing base profile", fmt.Errorf("load: %w", awsconfig.SharedConfigProfileNotExistError{Profile: "default"}), "permanent keys"},
		{"network failure", fmt.Errorf("send: %w", &net.DNSError{Err: "no such host", Name: "sts.amazonaws.com"}), "internet connection"},
		{"connection refused", fmt.Errorf("send: %w", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), "internet connection"},
		{"file error is not a network error", fmt.Errorf("open lock file: %w", &os.PathError{Op: "open", Path: "/dev/null.lock", Err: syscall.EPERM}), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Hint(tt.err)
			if tt.want == "" {
				if got != "" {
					t.Fatalf("Hint() = %q, want no hint", got)
				}
				return
			}
			if !strings.Contains(got, tt.want) {
				t.Fatalf("Hint() = %q, want it to mention %q", got, tt.want)
			}
		})
	}
}
