package stsclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
)

var expiry = time.Date(2026, 12, 11, 23, 0, 0, 0, time.UTC)

type fakeAPI struct {
	sessionIn *sts.GetSessionTokenInput
	assumeIn  *sts.AssumeRoleInput
	creds     *types.Credentials
	callerARN *string
	err       error
}

func (f *fakeAPI) GetSessionToken(_ context.Context, in *sts.GetSessionTokenInput, _ ...func(*sts.Options)) (*sts.GetSessionTokenOutput, error) {
	f.sessionIn = in
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetSessionTokenOutput{Credentials: f.creds}, nil
}

func (f *fakeAPI) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.assumeIn = in
	if f.err != nil {
		return nil, f.err
	}
	return &sts.AssumeRoleOutput{Credentials: f.creds}, nil
}

func (f *fakeAPI) GetCallerIdentity(_ context.Context, _ *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetCallerIdentityOutput{Arn: f.callerARN}, nil
}

func fullCreds() *types.Credentials {
	return &types.Credentials{
		AccessKeyId:     aws.String("ASIA"),
		SecretAccessKey: aws.String("secret"),
		SessionToken:    aws.String("token"),
		Expiration:      aws.Time(expiry),
	}
}

var want = Credentials{AccessKeyID: "ASIA", SecretAccessKey: "secret", SessionToken: "token", Expiration: expiry}

func TestGetSessionTokenSendsMFAAndDuration(t *testing.T) {
	api := &fakeAPI{creds: fullCreds()}
	got, err := New(api).GetSessionToken(context.Background(), "arn:mfa", "123456", 12*time.Hour)
	if err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}
	if *api.sessionIn.SerialNumber != "arn:mfa" || *api.sessionIn.TokenCode != "123456" || *api.sessionIn.DurationSeconds != 43200 {
		t.Errorf("unexpected input %+v", api.sessionIn)
	}
}

func TestAssumeRoleSendsRoleSessionAndDuration(t *testing.T) {
	api := &fakeAPI{creds: fullCreds()}
	got, err := New(api).AssumeRole(context.Background(), "arn:role", "aws-auth-jane", time.Hour)
	if err != nil || got != want {
		t.Fatalf("got %+v, %v", got, err)
	}
	if *api.assumeIn.RoleArn != "arn:role" || *api.assumeIn.RoleSessionName != "aws-auth-jane" || *api.assumeIn.DurationSeconds != 3600 {
		t.Errorf("unexpected input %+v", api.assumeIn)
	}
}

func TestErrorsAreWrapped(t *testing.T) {
	boom := errors.New("boom")
	c := New(&fakeAPI{err: boom})
	if _, err := c.GetSessionToken(context.Background(), "s", "c", time.Hour); !errors.Is(err, boom) {
		t.Errorf("GetSessionToken err = %v", err)
	}
	if _, err := c.AssumeRole(context.Background(), "r", "s", time.Hour); !errors.Is(err, boom) {
		t.Errorf("AssumeRole err = %v", err)
	}
	if _, err := c.CallerARN(context.Background()); !errors.Is(err, boom) {
		t.Errorf("CallerARN err = %v", err)
	}
}

func TestIncompleteCredentialsAreRejected(t *testing.T) {
	partial := fullCreds()
	partial.SessionToken = nil
	for name, creds := range map[string]*types.Credentials{"nil": nil, "partial": partial} {
		c := New(&fakeAPI{creds: creds})
		if _, err := c.AssumeRole(context.Background(), "r", "s", time.Hour); !errors.Is(err, ErrIncompleteResponse) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestCallerARN(t *testing.T) {
	arn, err := New(&fakeAPI{callerARN: aws.String("arn:aws:iam::1:user/jane")}).CallerARN(context.Background())
	if err != nil || arn != "arn:aws:iam::1:user/jane" {
		t.Fatalf("got %s, %v", arn, err)
	}
	if _, err := New(&fakeAPI{}).CallerARN(context.Background()); err == nil {
		t.Fatal("expected empty ARN error")
	}
}

func TestSDKFactoryFromProfileLoadsSharedCredentials(t *testing.T) {
	dir := t.TempDir()
	credentialsFile := filepath.Join(dir, "credentials")
	if err := os.WriteFile(credentialsFile, []byte("[base]\naws_access_key_id = AKIA\naws_secret_access_key = s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	factory := SDKFactory{Region: "us-east-1", CredentialsFile: credentialsFile}
	c, err := factory.FromProfile(context.Background(), "base")
	if err != nil || c == nil {
		t.Fatalf("FromProfile: %v", err)
	}
	if _, err := factory.FromProfile(context.Background(), "missing"); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestSDKFactoryFromCredentials(t *testing.T) {
	if c := (SDKFactory{Region: "us-east-1"}).FromCredentials(want); c == nil {
		t.Fatal("nil client")
	}
}
