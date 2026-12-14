package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adjambae/aws-auth/internal/awsclient"
	"github.com/adjambae/aws-auth/internal/config"
)

const (
	defaultMFAProfile = "mfa"
	defaultRoleName   = "OrganizationAccountAccessRole"
)

var (
	errAborted    = errors.New("aborted, config unchanged")
	errYesWithURL = errors.New("--yes cannot be used with a URL: review the downloaded accounts before they are written")
)

type setupFlags struct {
	from      string
	mfaSerial string
	yes       bool
	noLogin   bool
}

func (a *app) setupCommand() *cobra.Command {
	var flags setupFlags
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Create or update the config interactively (detects your MFA device)",
		Long: "Checks the base profile, detects your MFA device, asks for the accounts to assume and writes the config.\n" +
			"Safe to run again: the current config is the starting point and changes are shown before replacing it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.setup(cmd.Context(), flags)
		},
	}
	cmd.Flags().StringVar(&flags.from, "from", "", "start from this config file or https:// URL (for example a team config shared outside the repository)")
	cmd.Flags().StringVar(&flags.mfaSerial, "mfa-serial", "", "ARN of your MFA device, skips the detection")
	cmd.Flags().BoolVarP(&flags.yes, "yes", "y", false, "accept every default without asking")
	cmd.Flags().BoolVar(&flags.noLogin, "no-login", false, "do not offer to log in once the config is written")
	return cmd
}

type asker struct {
	app *app
	yes bool
}

func (q asker) text(label, fallback string) (string, error) {
	if q.yes {
		return fallback, nil
	}
	if fallback != "" {
		fmt.Fprintf(q.app.deps.Err, "%s [%s]: ", label, fallback)
	} else {
		fmt.Fprintf(q.app.deps.Err, "%s: ", label)
	}
	answer, err := q.app.readLine()
	if err != nil {
		return "", fmt.Errorf("read answer: %w", err)
	}
	if answer == "" {
		return fallback, nil
	}
	return answer, nil
}

func (q asker) confirm(label string, fallback bool) (bool, error) {
	if q.yes {
		return true, nil
	}
	choices := "y/N"
	if fallback {
		choices = "Y/n"
	}
	answer, err := q.text(fmt.Sprintf("%s [%s]", label, choices), "")
	if err != nil {
		return false, err
	}
	switch strings.ToLower(answer) {
	case "":
		return fallback, nil
	case "y", "yes", "o", "oui":
		return true, nil
	default:
		return false, nil
	}
}

func (a *app) setup(ctx context.Context, flags setupFlags) error {
	path, err := a.resolveConfigPath()
	if err != nil {
		return err
	}
	if flags.yes && isURL(flags.from) {
		return errYesWithURL
	}
	draft, existing, err := a.startingDraft(ctx, path, flags.from)
	if err != nil {
		return err
	}
	ask := asker{app: a, yes: flags.yes}

	if draft.BaseProfile, err = ask.text("Base profile (permanent IAM keys)", fallback(draft.BaseProfile, config.DefaultBaseProfile)); err != nil {
		return err
	}
	if !config.ValidProfile(draft.BaseProfile) {
		return fmt.Errorf("invalid base profile %q", draft.BaseProfile)
	}
	settings, err := draft.WithDefaults()
	if err != nil {
		return err
	}
	client, err := a.deps.NewFactory(settings).FromProfile(ctx, draft.BaseProfile)
	if err != nil {
		return err
	}
	identity, err := client.CallerARN(ctx)
	if err != nil {
		return fmt.Errorf("base profile %q cannot reach AWS: %w", draft.BaseProfile, err)
	}
	fmt.Fprintf(a.deps.Out, "Base profile %s: %s\n", draft.BaseProfile, identity)

	if draft.MFASerial, err = a.chooseMFASerial(ctx, client, draft.MFASerial, flags, ask); err != nil {
		return err
	}
	if draft.MFAProfile, err = ask.text("Profile receiving the MFA session", fallback(draft.MFAProfile, defaultMFAProfile)); err != nil {
		return err
	}
	if draft.Accounts, err = a.chooseAccounts(draft.Accounts, ask); err != nil {
		return err
	}
	fillDefaults(draft)
	if _, err := draft.Resolve(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	content, err := draft.Render()
	if err != nil {
		return err
	}
	written, err := a.writeConfig(path, existing, content, flags.from != "", ask)
	if err != nil || !written {
		return err
	}
	if flags.noLogin || flags.yes {
		fmt.Fprintln(a.deps.Out, "Next: run aws-auth to log in.")
		return nil
	}
	login, err := ask.confirm("Log in now?", true)
	if err != nil || !login {
		return err
	}
	a.configPath = path
	return a.login(ctx, loginFlags{})
}

func (a *app) startingDraft(ctx context.Context, path, from string) (*config.Config, []byte, error) {
	current, existing, err := config.LoadDraft(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if from == "" {
		if current == nil {
			return &config.Config{Path: path}, nil, nil
		}
		return current, existing, nil
	}
	draft, err := a.sourceDraft(ctx, from)
	if err != nil {
		return nil, nil, err
	}
	if draft.MFASerial == "" && current != nil {
		draft.MFASerial = current.MFASerial
	}
	draft.Path = path
	return draft, existing, nil
}

func (a *app) sourceDraft(ctx context.Context, from string) (*config.Config, error) {
	if isURL(from) {
		return a.fetchDraft(ctx, from)
	}
	fromPath, err := config.ExpandHome(from)
	if err != nil {
		return nil, err
	}
	draft, _, err := config.LoadDraft(fromPath)
	return draft, err
}

func (a *app) chooseMFASerial(ctx context.Context, client awsclient.Client, current string, flags setupFlags, ask asker) (string, error) {
	if flags.mfaSerial != "" {
		if !config.ValidMFASerial(flags.mfaSerial) {
			return "", fmt.Errorf("--mfa-serial %q is not an MFA device ARN", flags.mfaSerial)
		}
		return flags.mfaSerial, nil
	}
	devices, err := client.MFADevices(ctx)
	if err != nil {
		fmt.Fprintf(a.deps.Out, "Could not list your MFA devices (%v).\n", err)
	}
	switch {
	case len(devices) == 1:
		fmt.Fprintf(a.deps.Out, "MFA device: %s\n", devices[0])
		return devices[0], nil
	case len(devices) > 1:
		return a.pickDevice(devices, current, ask)
	}
	if flags.yes && !config.ValidMFASerial(current) {
		return "", errors.New("no MFA device found, pass --mfa-serial")
	}
	serial, err := ask.text("MFA device ARN (arn:aws:iam::<account>:mfa/<name>)", current)
	if err != nil {
		return "", err
	}
	if !config.ValidMFASerial(serial) {
		return "", fmt.Errorf("%q is not an MFA device ARN", serial)
	}
	return serial, nil
}

func (a *app) pickDevice(devices []string, current string, ask asker) (string, error) {
	choice := max(slices.Index(devices, current), 0) + 1
	if ask.yes {
		return devices[choice-1], nil
	}
	fmt.Fprintln(a.deps.Out, "MFA devices:")
	for i, device := range devices {
		fmt.Fprintf(a.deps.Out, "  %d) %s\n", i+1, device)
	}
	answer, err := ask.text("Device", strconv.Itoa(choice))
	if err != nil {
		return "", err
	}
	index, err := strconv.Atoi(answer)
	if err != nil || index < 1 || index > len(devices) {
		return "", fmt.Errorf("invalid choice %q", answer)
	}
	return devices[index-1], nil
}

func (a *app) chooseAccounts(current []config.Account, ask asker) ([]config.Account, error) {
	if len(current) > 0 {
		fmt.Fprintln(a.deps.Out, "Accounts:")
		for _, account := range current {
			fmt.Fprintf(a.deps.Out, "  %s  %s\n", account.Profile, account.RoleARN)
		}
		keep, err := ask.confirm("Keep these accounts?", true)
		if err != nil || keep {
			return current, err
		}
	} else if ask.yes {
		return nil, errors.New("no accounts configured, pass --from <file> or run setup without --yes")
	}
	fmt.Fprintln(a.deps.Out, "Add the accounts to assume (empty profile name to finish).")
	var accounts []config.Account
	for {
		profile, err := ask.text("  Profile name", "")
		if err != nil {
			return nil, err
		}
		if profile == "" {
			if len(accounts) == 0 {
				fmt.Fprintln(a.deps.Out, "  at least one account is required")
				continue
			}
			return accounts, nil
		}
		account, err := askAccount(profile, accounts, ask)
		if err != nil {
			if errors.Is(err, errInvalidAccount) {
				fmt.Fprintf(a.deps.Out, "  %v\n", err)
				continue
			}
			return nil, err
		}
		accounts = append(accounts, account)
	}
}

var errInvalidAccount = errors.New("invalid account")

func askAccount(profile string, existing []config.Account, ask asker) (config.Account, error) {
	if !config.ValidProfile(profile) {
		return config.Account{}, fmt.Errorf("%w: profile name %q", errInvalidAccount, profile)
	}
	if slices.ContainsFunc(existing, func(account config.Account) bool { return account.Profile == profile }) {
		return config.Account{}, fmt.Errorf("%w: profile %q already added", errInvalidAccount, profile)
	}
	accountID, err := ask.text("  Account ID", "")
	if err != nil {
		return config.Account{}, err
	}
	roleName, err := ask.text("  Role name", defaultRoleName)
	if err != nil {
		return config.Account{}, err
	}
	roleARN, err := config.RoleARN(accountID, roleName)
	if err != nil {
		return config.Account{}, fmt.Errorf("%w: %v", errInvalidAccount, err)
	}
	return config.Account{Profile: profile, RoleARN: roleARN}, nil
}

func fillDefaults(draft *config.Config) {
	draft.Region = fallback(draft.Region, config.DefaultRegion)
	if draft.SessionDuration == 0 {
		draft.SessionDuration = config.DefaultSessionDuration
	}
	if draft.RoleDuration == 0 {
		draft.RoleDuration = config.DefaultRoleDuration
	}
}

func (a *app) writeConfig(path string, existing, content []byte, fromSource bool, ask asker) (bool, error) {
	if existing == nil && fromSource {
		fmt.Fprintf(a.deps.Out, "Config to write to %s:\n", path)
		for _, line := range lineDiff(nil, content) {
			fmt.Fprintln(a.deps.Out, line)
		}
		write, err := ask.confirm("Write this config?", true)
		if err != nil {
			return false, err
		}
		if !write {
			return false, errAborted
		}
	}
	if existing != nil {
		if bytes.Equal(existing, content) {
			fmt.Fprintf(a.deps.Out, "Config unchanged: %s\n", path)
			return true, nil
		}
		fmt.Fprintf(a.deps.Out, "Changes to %s:\n", path)
		for _, line := range lineDiff(existing, content) {
			fmt.Fprintln(a.deps.Out, line)
		}
		replace, err := ask.confirm("Replace the config?", false)
		if err != nil {
			return false, err
		}
		if !replace {
			return false, errAborted
		}
	}
	if err := config.Write(path, content); err != nil {
		return false, err
	}
	fmt.Fprintf(a.deps.Out, "Config written to %s\n", path)
	return true, nil
}

func fallback(value, def string) string {
	if value == "" {
		return def
	}
	return value
}

func lineDiff(before, after []byte) []string {
	oldLines := splitLines(before)
	newLines := splitLines(after)
	common := make([][]int, len(oldLines)+1)
	for i := range common {
		common[i] = make([]int, len(newLines)+1)
	}
	for i := len(oldLines) - 1; i >= 0; i-- {
		for j := len(newLines) - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	var diff []string
	i, j := 0, 0
	for i < len(oldLines) || j < len(newLines) {
		switch {
		case i < len(oldLines) && j < len(newLines) && oldLines[i] == newLines[j]:
			diff = append(diff, "  "+oldLines[i])
			i++
			j++
		case j < len(newLines) && (i == len(oldLines) || common[i][j+1] >= common[i+1][j]):
			diff = append(diff, "+ "+newLines[j])
			j++
		default:
			diff = append(diff, "- "+oldLines[i])
			i++
		}
	}
	return diff
}

func splitLines(content []byte) []string {
	text := strings.TrimSuffix(string(content), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}
