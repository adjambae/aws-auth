package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultBaseProfile     = "default"
	DefaultRegion          = "us-east-1"
	DefaultSessionDuration = 12 * time.Hour
	DefaultRoleDuration    = time.Hour
	minDuration            = 15 * time.Minute
	maxSessionDuration     = 36 * time.Hour
	maxRoleDuration        = 12 * time.Hour
)

var (
	mfaSerialPattern   = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:mfa/[\w+=,.@/-]+$`)
	roleARNPattern     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+$`)
	sessionNamePattern = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
	profilePattern     = regexp.MustCompile(`^[A-Za-z0-9_.+@-]{1,64}$`)
	regionPattern      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)

	ErrNotFound = errors.New("config file not found")
	ErrExists   = errors.New("config file already exists")

	//go:embed template.yaml
	template string
)

type Account struct {
	Profile string `yaml:"profile"`
	RoleARN string `yaml:"role_arn"`
}

type Config struct {
	BaseProfile     string        `yaml:"base_profile"`
	MFAProfile      string        `yaml:"mfa_profile"`
	MFASerial       string        `yaml:"mfa_serial"`
	Region          string        `yaml:"region"`
	SessionName     string        `yaml:"session_name"`
	SessionDuration time.Duration `yaml:"session_duration"`
	RoleDuration    time.Duration `yaml:"role_duration"`
	CredentialsFile string        `yaml:"credentials_file"`
	Accounts        []Account     `yaml:"accounts"`
	Path            string        `yaml:"-"`
}

func DefaultPath() (string, error) {
	if path := os.Getenv("AWS_AUTH_CONFIG"); path != "" {
		return path, nil
	}
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "aws-auth", "config.yaml"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "aws-auth", "config.yaml"), nil
}

func DefaultCredentialsFile() (string, error) {
	if path := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"); path != "" {
		return ExpandHome(path)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".aws", "credentials"), nil
}

func ExpandHome(path string) (string, error) {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, strings.TrimPrefix(path, "~")), nil
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s (run `aws-auth init --mfa-serial <arn>`)", ErrNotFound, path)
	}
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(data, path)
}

func Parse(data []byte, path string) (*Config, error) {
	var cfg Config
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Path = path
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() error {
	if c.BaseProfile == "" {
		c.BaseProfile = DefaultBaseProfile
	}
	if c.Region == "" {
		c.Region = DefaultRegion
	}
	if c.SessionDuration == 0 {
		c.SessionDuration = DefaultSessionDuration
	}
	if c.RoleDuration == 0 {
		c.RoleDuration = DefaultRoleDuration
	}
	var err error
	if c.CredentialsFile == "" {
		c.CredentialsFile, err = DefaultCredentialsFile()
	} else {
		c.CredentialsFile, err = ExpandHome(c.CredentialsFile)
	}
	return err
}

func (c *Config) Validate() error {
	var problems []string
	if c.MFASerial == "" {
		problems = append(problems, "mfa_serial is not set (ARN of your MFA device, see `aws iam list-mfa-devices`)")
	} else if !mfaSerialPattern.MatchString(c.MFASerial) {
		problems = append(problems, fmt.Sprintf("mfa_serial %q is not an MFA device ARN", c.MFASerial))
	}
	if c.MFAProfile == "" {
		problems = append(problems, "mfa_profile is not set")
	}
	problems = append(problems, profileProblems("base_profile", c.BaseProfile)...)
	problems = append(problems, profileProblems("mfa_profile", c.MFAProfile)...)
	if !regionPattern.MatchString(c.Region) {
		problems = append(problems, fmt.Sprintf("region %q is not an AWS region", c.Region))
	}
	if c.MFAProfile != "" && c.MFAProfile == c.BaseProfile {
		problems = append(problems, "mfa_profile must differ from base_profile, it would overwrite your permanent keys")
	}
	if c.SessionName != "" && !sessionNamePattern.MatchString(c.SessionName) {
		problems = append(problems, fmt.Sprintf("session_name %q must match %s", c.SessionName, sessionNamePattern))
	}
	if c.SessionDuration < minDuration || c.SessionDuration > maxSessionDuration {
		problems = append(problems, fmt.Sprintf("session_duration must be between %s and %s", minDuration, maxSessionDuration))
	}
	if c.RoleDuration < minDuration || c.RoleDuration > maxRoleDuration {
		problems = append(problems, fmt.Sprintf("role_duration must be between %s and %s", minDuration, maxRoleDuration))
	}
	problems = append(problems, c.validateAccounts()...)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func (c *Config) validateAccounts() []string {
	if len(c.Accounts) == 0 {
		return []string{"accounts must list at least one account"}
	}
	var problems []string
	seen := map[string]bool{}
	for i, account := range c.Accounts {
		switch {
		case account.Profile == "":
			problems = append(problems, fmt.Sprintf("accounts[%d].profile is not set", i))
		case account.Profile == c.BaseProfile || account.Profile == c.MFAProfile:
			problems = append(problems, fmt.Sprintf("accounts[%d].profile %q collides with base_profile or mfa_profile", i, account.Profile))
		case seen[account.Profile]:
			problems = append(problems, fmt.Sprintf("accounts[%d].profile %q is listed twice", i, account.Profile))
		}
		seen[account.Profile] = true
		problems = append(problems, profileProblems(fmt.Sprintf("accounts[%d].profile", i), account.Profile)...)
		if !roleARNPattern.MatchString(account.RoleARN) {
			problems = append(problems, fmt.Sprintf("accounts[%d].role_arn %q is not an IAM role ARN", i, account.RoleARN))
		}
	}
	return problems
}

func profileProblems(field, profile string) []string {
	if profile == "" {
		return nil
	}
	if !profilePattern.MatchString(profile) || profile == "DEFAULT" {
		return []string{fmt.Sprintf("%s %q must match %s and not be DEFAULT", field, profile, profilePattern)}
	}
	return nil
}

func (c *Config) SelectAccounts(profiles []string) ([]Account, error) {
	if len(profiles) == 0 {
		return c.Accounts, nil
	}
	byProfile := make(map[string]Account, len(c.Accounts))
	for _, account := range c.Accounts {
		byProfile[account.Profile] = account
	}
	selected := make([]Account, 0, len(profiles))
	var unknown []string
	for _, profile := range profiles {
		account, ok := byProfile[profile]
		if !ok {
			unknown = append(unknown, profile)
			continue
		}
		selected = append(selected, account)
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown profile(s) %s, configured: %s", strings.Join(unknown, ", "), strings.Join(c.profileNames(), ", "))
	}
	return selected, nil
}

func (c *Config) profileNames() []string {
	names := make([]string, len(c.Accounts))
	for i, account := range c.Accounts {
		names[i] = account.Profile
	}
	return names
}

func WriteTemplate(path, mfaSerial string, force bool) error {
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("%w: %s (use --force to overwrite)", ErrExists, path)
	}
	if mfaSerial != "" && !mfaSerialPattern.MatchString(mfaSerial) {
		return fmt.Errorf("%q is not an MFA device ARN", mfaSerial)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	content := strings.Replace(template, "{{MFA_SERIAL}}", fmt.Sprintf("%q", mfaSerial), 1)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return nil
}
