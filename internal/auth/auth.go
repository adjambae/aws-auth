package auth

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/adjambae/aws-auth/internal/awsclient"
	"github.com/adjambae/aws-auth/internal/config"
	"github.com/adjambae/aws-auth/internal/credentials"
)

const (
	sessionNamePrefix  = "aws-auth-"
	maxSessionNameSize = 64
	MinRemainingTime   = 5 * time.Minute
)

var (
	mfaCodePattern         = regexp.MustCompile(`^\d{6}$`)
	invalidSessionNameChar = regexp.MustCompile(`[^\w+=,.@-]`)

	ErrInvalidMFACode    = errors.New("the MFA code must be 6 digits")
	ErrMFASessionExpired = errors.New("the MFA session has expired: run aws-auth in a terminal to enter a new MFA code")
	ErrPermanentKeys     = errors.New("holds permanent keys (no aws_session_token), refusing to overwrite it: pick another profile name in the config")
)

type Prompter func(ctx context.Context) (string, error)

type Service struct {
	Config  *config.Config
	Factory awsclient.Factory
	Prompt  Prompter
	Now     func() time.Time
}

type Options struct {
	MFACode  string
	ForceMFA bool
	Profiles []string
}

type AccountResult struct {
	Profile    string
	Expiration time.Time
	Err        error
}

type Report struct {
	MFAProfile    string
	MFAReused     bool
	MFAExpiration time.Time
	SessionName   string
	Credentials   string
	Accounts      []AccountResult
}

func (r Report) Failures() int {
	failures := 0
	for _, account := range r.Accounts {
		if account.Err != nil {
			failures++
		}
	}
	return failures
}

func (s *Service) Login(ctx context.Context, opts Options) (Report, error) {
	accounts, err := s.Config.SelectAccounts(opts.Profiles)
	if err != nil {
		return Report{}, err
	}
	unlock, err := credentials.Lock(s.Config.CredentialsFile)
	if err != nil {
		return Report{}, err
	}
	defer unlock()
	file, err := credentials.Load(s.Config.CredentialsFile)
	if err != nil {
		return Report{}, err
	}
	targets := []string{s.Config.MFAProfile}
	for _, account := range accounts {
		targets = append(targets, account.Profile)
	}
	if err := guardPermanentKeys(file, targets...); err != nil {
		return Report{}, err
	}
	report := Report{MFAProfile: s.Config.MFAProfile, Credentials: file.Path()}

	session, reused, err := s.mfaSession(ctx, file, opts)
	if err != nil {
		return report, err
	}
	report.MFAReused = reused
	report.MFAExpiration = session.Expiration
	if !reused {
		entry := toEntry(session)
		entry.MFASerial = s.Config.MFASerial
		file.Set(s.Config.MFAProfile, entry)
	}

	sessionClient := s.Factory.FromCredentials(session)
	report.SessionName, err = s.sessionName(ctx, sessionClient)
	if err != nil {
		return report, s.saveAndWrap(file, err, reused)
	}

	for _, result := range s.assumeAll(ctx, sessionClient, accounts, report.SessionName) {
		report.Accounts = append(report.Accounts, result.AccountResult)
		if result.Err == nil {
			file.Set(result.Profile, toEntry(result.credentials))
		}
	}
	if file.Dirty() {
		if err := file.Save(); err != nil {
			return report, err
		}
	}
	return report, nil
}

func (s *Service) saveAndWrap(file *credentials.File, cause error, reused bool) error {
	if reused {
		cause = fmt.Errorf("%w (the stored MFA session may be revoked, retry with --force-mfa)", cause)
	}
	if file.Dirty() {
		if err := file.Save(); err != nil {
			return errors.Join(cause, err)
		}
	}
	return cause
}

func (s *Service) Credentials(ctx context.Context, profile string) (awsclient.Credentials, error) {
	accounts, err := s.Config.SelectAccounts([]string{profile})
	if err != nil {
		return awsclient.Credentials{}, err
	}
	unlock, err := credentials.Lock(s.Config.CredentialsFile)
	if err != nil {
		return awsclient.Credentials{}, err
	}
	defer unlock()
	file, err := credentials.Load(s.Config.CredentialsFile)
	if err != nil {
		return awsclient.Credentials{}, err
	}
	if err := guardPermanentKeys(file, profile); err != nil {
		return awsclient.Credentials{}, err
	}
	if entry, ok := file.Get(profile); ok && entry.ValidAt(s.Now().Add(MinRemainingTime)) {
		return fromEntry(entry), nil
	}
	session, ok := s.storedSession(file)
	if !ok {
		return awsclient.Credentials{}, ErrMFASessionExpired
	}
	client := s.Factory.FromCredentials(session)
	sessionName, err := s.sessionName(ctx, client)
	if err != nil {
		return awsclient.Credentials{}, err
	}
	creds, err := client.AssumeRole(ctx, accounts[0].RoleARN, sessionName, s.Config.RoleDuration)
	if err != nil {
		return awsclient.Credentials{}, err
	}
	file.Set(profile, toEntry(creds))
	if err := file.Save(); err != nil {
		return awsclient.Credentials{}, err
	}
	return creds, nil
}

func guardPermanentKeys(file *credentials.File, profiles ...string) error {
	for _, profile := range profiles {
		if entry, ok := file.Get(profile); ok && entry.AccessKeyID != "" && entry.SessionToken == "" {
			return fmt.Errorf("profile %q in %s %w", profile, file.Path(), ErrPermanentKeys)
		}
	}
	return nil
}

func (s *Service) storedSession(file *credentials.File) (awsclient.Credentials, bool) {
	entry, ok := file.Get(s.Config.MFAProfile)
	if !ok || entry.MFASerial != s.Config.MFASerial || !entry.ValidAt(s.Now().Add(MinRemainingTime)) {
		return awsclient.Credentials{}, false
	}
	return fromEntry(entry), true
}

func (s *Service) mfaSession(ctx context.Context, file *credentials.File, opts Options) (awsclient.Credentials, bool, error) {
	if !opts.ForceMFA && opts.MFACode == "" {
		if session, ok := s.storedSession(file); ok {
			return session, true, nil
		}
	}
	code := opts.MFACode
	if code == "" {
		var err error
		if code, err = s.Prompt(ctx); err != nil {
			return awsclient.Credentials{}, false, fmt.Errorf("read MFA code: %w", err)
		}
	}
	code = strings.TrimSpace(code)
	if !mfaCodePattern.MatchString(code) {
		return awsclient.Credentials{}, false, ErrInvalidMFACode
	}
	base, err := s.Factory.FromProfile(ctx, s.Config.BaseProfile)
	if err != nil {
		return awsclient.Credentials{}, false, err
	}
	session, err := base.GetSessionToken(ctx, s.Config.MFASerial, code, s.Config.SessionDuration)
	if err != nil {
		return awsclient.Credentials{}, false, err
	}
	return session, false, nil
}

func (s *Service) sessionName(ctx context.Context, client awsclient.Client) (string, error) {
	if s.Config.SessionName != "" {
		return s.Config.SessionName, nil
	}
	arn, err := client.CallerARN(ctx)
	if err != nil {
		return "", err
	}
	return SessionNameFromARN(arn), nil
}

func SessionNameFromARN(arn string) string {
	identity := arn[strings.LastIndex(arn, "/")+1:]
	name := sessionNamePrefix + invalidSessionNameChar.ReplaceAllString(identity, "-")
	if len(name) > maxSessionNameSize {
		name = name[:maxSessionNameSize]
	}
	return name
}

type assumeResult struct {
	AccountResult
	credentials awsclient.Credentials
}

func (s *Service) assumeAll(ctx context.Context, client awsclient.Client, accounts []config.Account, sessionName string) []assumeResult {
	results := make([]assumeResult, len(accounts))
	var wg sync.WaitGroup
	for i, account := range accounts {
		wg.Go(func() {
			creds, err := client.AssumeRole(ctx, account.RoleARN, sessionName, s.Config.RoleDuration)
			results[i] = assumeResult{
				AccountResult: AccountResult{Profile: account.Profile, Expiration: creds.Expiration, Err: err},
				credentials:   creds,
			}
		})
	}
	wg.Wait()
	return results
}

func toEntry(creds awsclient.Credentials) credentials.Entry {
	return credentials.Entry{
		AccessKeyID:     creds.AccessKeyID,
		SecretAccessKey: creds.SecretAccessKey,
		SessionToken:    creds.SessionToken,
		Expiration:      creds.Expiration,
	}
}

func fromEntry(entry credentials.Entry) awsclient.Credentials {
	return awsclient.Credentials{
		AccessKeyID:     entry.AccessKeyID,
		SecretAccessKey: entry.SecretAccessKey,
		SessionToken:    entry.SessionToken,
		Expiration:      entry.Expiration,
	}
}
