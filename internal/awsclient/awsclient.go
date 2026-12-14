package awsclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awscredentials "github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go/middleware"
)

var ErrIncompleteResponse = errors.New("STS returned no credentials")

type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

type Identity struct {
	ARN       string
	ClockSkew time.Duration
	SkewKnown bool
}

type Client interface {
	GetSessionToken(ctx context.Context, serial, code string, duration time.Duration) (Credentials, error)
	AssumeRole(ctx context.Context, roleARN, sessionName string, duration time.Duration) (Credentials, error)
	CallerARN(ctx context.Context) (string, error)
	Identity(ctx context.Context) (Identity, error)
	MFADevices(ctx context.Context) ([]string, error)
}

type Factory interface {
	FromProfile(ctx context.Context, profile string) (Client, error)
	FromCredentials(creds Credentials) Client
}

type API interface {
	GetSessionToken(ctx context.Context, in *sts.GetSessionTokenInput, opts ...func(*sts.Options)) (*sts.GetSessionTokenOutput, error)
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, opts ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
	GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, opts ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

type IAMAPI interface {
	ListMFADevices(ctx context.Context, in *iam.ListMFADevicesInput, opts ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error)
}

type client struct {
	api    API
	iamAPI IAMAPI
}

func New(api API, iamAPI IAMAPI) Client {
	return &client{api: api, iamAPI: iamAPI}
}

func (c *client) GetSessionToken(ctx context.Context, serial, code string, duration time.Duration) (Credentials, error) {
	out, err := c.api.GetSessionToken(ctx, &sts.GetSessionTokenInput{
		SerialNumber:    aws.String(serial),
		TokenCode:       aws.String(code),
		DurationSeconds: aws.Int32(int32(duration / time.Second)),
	})
	if err != nil {
		return Credentials{}, fmt.Errorf("get session token: %w", err)
	}
	return convert(out.Credentials)
}

func (c *client) AssumeRole(ctx context.Context, roleARN, sessionName string, duration time.Duration) (Credentials, error) {
	out, err := c.api.AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(roleARN),
		RoleSessionName: aws.String(sessionName),
		DurationSeconds: aws.Int32(int32(duration / time.Second)),
	})
	if err != nil {
		return Credentials{}, fmt.Errorf("assume role %s: %w", roleARN, err)
	}
	return convert(out.Credentials)
}

func (c *client) CallerARN(ctx context.Context) (string, error) {
	identity, err := c.Identity(ctx)
	return identity.ARN, err
}

func (c *client) Identity(ctx context.Context) (Identity, error) {
	out, err := c.api.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return Identity{}, fmt.Errorf("get caller identity: %w", err)
	}
	if out.Arn == nil {
		return Identity{}, errors.New("get caller identity: empty ARN")
	}
	skew, known := clockSkew(out.ResultMetadata)
	return Identity{ARN: *out.Arn, ClockSkew: skew, SkewKnown: known}, nil
}

func clockSkew(metadata middleware.Metadata) (time.Duration, bool) {
	serverTime, ok := awsmiddleware.GetServerTime(metadata)
	if !ok {
		return 0, false
	}
	responseAt, ok := awsmiddleware.GetResponseAt(metadata)
	if !ok {
		return 0, false
	}
	return serverTime.Sub(responseAt), true
}

func (c *client) MFADevices(ctx context.Context) ([]string, error) {
	var serials []string
	var marker *string
	for {
		out, err := c.iamAPI.ListMFADevices(ctx, &iam.ListMFADevicesInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("list MFA devices: %w", err)
		}
		for _, device := range out.MFADevices {
			if device.SerialNumber != nil {
				serials = append(serials, *device.SerialNumber)
			}
		}
		if !out.IsTruncated || out.Marker == nil {
			return serials, nil
		}
		marker = out.Marker
	}
}

func convert(creds *types.Credentials) (Credentials, error) {
	if creds == nil || creds.AccessKeyId == nil || creds.SecretAccessKey == nil || creds.SessionToken == nil || creds.Expiration == nil {
		return Credentials{}, ErrIncompleteResponse
	}
	return Credentials{
		AccessKeyID:     *creds.AccessKeyId,
		SecretAccessKey: *creds.SecretAccessKey,
		SessionToken:    *creds.SessionToken,
		Expiration:      *creds.Expiration,
	}, nil
}

type SDKFactory struct {
	Region          string
	CredentialsFile string
}

func (f SDKFactory) FromProfile(ctx context.Context, profile string) (Client, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithSharedConfigProfile(profile),
		awsconfig.WithSharedCredentialsFiles([]string{f.CredentialsFile}),
		awsconfig.WithRegion(f.Region),
	)
	if err != nil {
		return nil, fmt.Errorf("load AWS profile %q: %w", profile, err)
	}
	return New(sts.NewFromConfig(cfg), iam.NewFromConfig(cfg)), nil
}

func (f SDKFactory) FromCredentials(creds Credentials) Client {
	cfg := aws.Config{
		Region:      f.Region,
		Credentials: awscredentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken),
	}
	return New(sts.NewFromConfig(cfg), iam.NewFromConfig(cfg))
}
