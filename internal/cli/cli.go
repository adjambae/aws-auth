package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/adjambae/aws-auth/internal/auth"
	"github.com/adjambae/aws-auth/internal/config"
	"github.com/adjambae/aws-auth/internal/credentials"
	"github.com/adjambae/aws-auth/internal/stsclient"
)

const timeLayout = "2006-01-02 15:04 MST"

type Deps struct {
	Version    string
	In         io.Reader
	Out        io.Writer
	Err        io.Writer
	Now        func() time.Time
	NewFactory func(cfg *config.Config) stsclient.Factory
}

func DefaultDeps(version string) Deps {
	return Deps{
		Version: version,
		In:      os.Stdin,
		Out:     os.Stdout,
		Err:     os.Stderr,
		Now:     time.Now,
		NewFactory: func(cfg *config.Config) stsclient.Factory {
			return stsclient.SDKFactory{Region: cfg.Region, CredentialsFile: cfg.CredentialsFile}
		},
	}
}

func Execute(ctx context.Context, d Deps, args []string) int {
	cmd := NewRootCommand(d)
	cmd.SetArgs(args)
	if err := cmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(d.Err, "aws-auth: %v\n", err)
		return 1
	}
	return 0
}

type app struct {
	deps       Deps
	configPath string
}

type loginFlags struct {
	mfaCode  string
	forceMFA bool
	profiles []string
	verbose  bool
}

func NewRootCommand(d Deps) *cobra.Command {
	a := &app{deps: d}
	var flags loginFlags
	root := &cobra.Command{
		Use:           "aws-auth",
		Short:         "Refresh AWS credentials with MFA and assume the configured roles",
		Long:          "Opens (or reuses) an MFA session on the base profile, then assumes the role of every configured account\nand writes all temporary credentials to the shared credentials file in a single atomic write.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       d.Version,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.login(cmd.Context(), flags)
		},
	}
	root.SetIn(d.In)
	root.SetOut(d.Out)
	root.SetErr(d.Err)
	root.SetVersionTemplate("aws-auth {{.Version}}\n")
	root.PersistentFlags().StringVarP(&a.configPath, "config", "c", "", "config file (default $AWS_AUTH_CONFIG or ~/.config/aws-auth/config.yaml)")
	addLoginFlags(root, &flags)
	root.AddCommand(a.loginCommand(), a.statusCommand(), a.initCommand(), a.versionCommand())
	return root
}

func addLoginFlags(cmd *cobra.Command, flags *loginFlags) {
	cmd.Flags().StringVarP(&flags.mfaCode, "mfa-token", "m", "", "MFA code (prompted when a new MFA session is needed)")
	cmd.Flags().BoolVarP(&flags.forceMFA, "force-mfa", "f", false, "open a new MFA session even if the stored one is still valid")
	cmd.Flags().StringSliceVarP(&flags.profiles, "profile", "p", nil, "only refresh these account profiles (repeatable or comma separated)")
	cmd.Flags().BoolVarP(&flags.verbose, "verbose", "V", false, "show session details")
}

func (a *app) loginCommand() *cobra.Command {
	var flags loginFlags
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Refresh the MFA session and the account profiles (default command)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.login(cmd.Context(), flags)
		},
	}
	addLoginFlags(cmd, &flags)
	return cmd
}

func (a *app) statusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show when each managed profile expires",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return a.status()
		},
	}
}

func (a *app) initCommand() *cobra.Command {
	var serial string
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create a config file from an example to edit",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return a.init(serial, force)
		},
	}
	cmd.Flags().StringVar(&serial, "mfa-serial", "", "ARN of your MFA device (aws iam list-mfa-devices --profile default)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing config file")
	return cmd
}

func (a *app) versionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run: func(*cobra.Command, []string) {
			fmt.Fprintf(a.deps.Out, "aws-auth %s\n", a.deps.Version)
		},
	}
}

func (a *app) resolveConfigPath() (string, error) {
	if a.configPath != "" {
		return config.ExpandHome(a.configPath)
	}
	return config.DefaultPath()
}

func (a *app) loadConfig() (*config.Config, error) {
	path, err := a.resolveConfigPath()
	if err != nil {
		return nil, err
	}
	return config.Load(path)
}

func (a *app) login(ctx context.Context, flags loginFlags) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	service := &auth.Service{
		Config:  cfg,
		Factory: a.deps.NewFactory(cfg),
		Prompt:  a.prompt,
		Now:     a.deps.Now,
	}
	report, err := service.Login(ctx, auth.Options{MFACode: flags.mfaCode, ForceMFA: flags.forceMFA, Profiles: flags.profiles})
	if err != nil {
		return err
	}
	a.printReport(cfg, report, flags.verbose)
	if failures := report.Failures(); failures > 0 {
		return fmt.Errorf("%d of %d profile(s) failed", failures, len(report.Accounts))
	}
	return nil
}

func (a *app) prompt(context.Context) (string, error) {
	fmt.Fprint(a.deps.Err, "Enter MFA code: ")
	line, err := bufio.NewReader(a.deps.In).ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *app) printReport(cfg *config.Config, report auth.Report, verbose bool) {
	out := a.deps.Out
	state := "new"
	if report.MFAReused {
		state = "reused"
	}
	fmt.Fprintf(out, "MFA session [%s]: %s, %s\n", report.MFAProfile, state, a.validity(report.MFAExpiration))
	if verbose {
		fmt.Fprintf(out, "Config: %s\nRole session name: %s\n", cfg.Path, report.SessionName)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, account := range report.Accounts {
		if account.Err != nil {
			fmt.Fprintf(w, "  FAILED\t%s\t%v\n", account.Profile, account.Err)
			continue
		}
		fmt.Fprintf(w, "  ok\t%s\t%s\n", account.Profile, a.validity(account.Expiration))
	}
	_ = w.Flush()
	fmt.Fprintf(out, "Credentials: %s\n", report.Credentials)
}

func (a *app) status() error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	file, err := credentials.Load(cfg.CredentialsFile)
	if err != nil {
		return err
	}
	profiles := []string{cfg.MFAProfile}
	for _, account := range cfg.Accounts {
		profiles = append(profiles, account.Profile)
	}
	w := tabwriter.NewWriter(a.deps.Out, 0, 0, 2, ' ', 0)
	for _, profile := range profiles {
		fmt.Fprintf(w, "%s\t%s\n", profile, a.describe(file, profile))
	}
	return w.Flush()
}

func (a *app) describe(file *credentials.File, profile string) string {
	entry, ok := file.Get(profile)
	switch {
	case !ok:
		return "missing"
	case entry.Expiration.IsZero():
		return "unknown expiry (written by another tool)"
	case !entry.Expiration.After(a.deps.Now()):
		return "expired since " + entry.Expiration.Local().Format(timeLayout)
	default:
		return a.validity(entry.Expiration)
	}
}

func (a *app) validity(expiration time.Time) string {
	return fmt.Sprintf("valid until %s (%s left)", expiration.Local().Format(timeLayout), formatDuration(expiration.Sub(a.deps.Now())))
}

func formatDuration(d time.Duration) string {
	d = d.Round(time.Minute)
	if d <= 0 {
		return "0m"
	}
	text := d.String()
	return strings.TrimSuffix(text, "0s")
}

func (a *app) init(serial string, force bool) error {
	path, err := a.resolveConfigPath()
	if err != nil {
		return err
	}
	if err := config.WriteTemplate(path, serial, force); err != nil {
		return err
	}
	fmt.Fprintf(a.deps.Out, "Config written to %s\n", path)
	if serial == "" {
		fmt.Fprintln(a.deps.Out, "Set mfa_serial in it before logging in (list your devices: aws iam list-mfa-devices --profile default).")
	}
	return nil
}
