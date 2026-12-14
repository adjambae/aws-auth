package awserr

import (
	"errors"
	"net"
	"strings"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go"
)

func Hint(err error) string {
	if err == nil {
		return ""
	}
	var missingProfile awsconfig.SharedConfigProfileNotExistError
	if errors.As(err, &missingProfile) {
		return "the base profile is missing from ~/.aws/credentials: add the permanent keys of your IAM user under [" + missingProfile.Profile + "]"
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiHint(operationName(err), apiErr)
	}
	var dnsErr *net.DNSError
	var opErr *net.OpError
	if errors.As(err, &dnsErr) || errors.As(err, &opErr) {
		return "AWS could not be reached: check your internet connection, VPN or proxy"
	}
	return ""
}

func operationName(err error) string {
	var opErr *smithy.OperationError
	if errors.As(err, &opErr) {
		return opErr.OperationName
	}
	return ""
}

func apiHint(operation string, apiErr smithy.APIError) string {
	message := apiErr.ErrorMessage()
	switch apiErr.ErrorCode() {
	case "AccessDenied":
		return accessDeniedHint(operation, message)
	case "InvalidClientTokenId":
		return "AWS does not know this access key: check the keys of the base profile in ~/.aws/credentials, or run aws-auth --force-mfa if the MFA session was revoked"
	case "SignatureDoesNotMatch":
		return "the secret key does not match the access key, or the computer clock is wrong: check aws_secret_access_key of the base profile and the system time"
	case "ExpiredToken":
		return "the MFA session has expired: run aws-auth --force-mfa"
	case "RequestExpired":
		return "the computer clock is more than 5 minutes off: synchronise the system time"
	case "ValidationError":
		if strings.Contains(message, "DurationSeconds") {
			return "the requested duration is longer than the role allows: lower role_duration in the config, or raise the role's maximum session duration"
		}
	}
	return ""
}

func accessDeniedHint(operation, message string) string {
	switch operation {
	case "GetSessionToken":
		if strings.Contains(message, "MultiFactorAuthentication") {
			return "the MFA code was refused: wait for the next code (each code works once), and check that mfa_serial is your device"
		}
		return "the base profile is not allowed to call sts:GetSessionToken: ask your AWS administrator"
	case "AssumeRole":
		return "the role refused the session: check role_arn, and that the role's trust policy allows your IAM user with MFA"
	}
	return ""
}
