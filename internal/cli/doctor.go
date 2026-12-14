package cli

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adjambae/aws-auth/internal/awserr"
	"github.com/adjambae/aws-auth/internal/config"
	"github.com/adjambae/aws-auth/internal/credentials"
)

const maxClockSkew = 2 * time.Minute

type checkLevel int

const (
	checkOK checkLevel = iota
	checkWarn
	checkFail
)

type doctor struct {
	app      *app
	failures int
}

func (a *app) doctorCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check the config, the base profile, the MFA device and the system clock",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.doctor(cmd.Context())
		},
	}
}

func (a *app) doctor(ctx context.Context) error {
	d := &doctor{app: a}
	cfg, err := a.loadConfig()
	if err != nil {
		d.report(checkFail, "config", err.Error(), "")
		return d.result()
	}
	d.report(checkOK, "config", cfg.Path, "")
	file := d.checkCredentialsFile(cfg)
	d.checkAWS(ctx, cfg, file)
	if file != nil {
		d.checkMFASession(cfg, file)
	}
	return d.result()
}

func (d *doctor) checkCredentialsFile(cfg *config.Config) *credentials.File {
	info, err := os.Stat(cfg.CredentialsFile)
	if err != nil {
		d.report(checkFail, "credentials file", err.Error(), "add the permanent keys of your IAM user to "+cfg.CredentialsFile)
		return nil
	}
	if info.Mode().Perm()&0o077 != 0 {
		d.report(checkWarn, "credentials file", fmt.Sprintf("%s is readable by other users (%04o)", cfg.CredentialsFile, info.Mode().Perm()), "chmod 600 "+cfg.CredentialsFile)
	} else {
		d.report(checkOK, "credentials file", cfg.CredentialsFile, "")
	}
	file, err := credentials.Load(cfg.CredentialsFile)
	if err != nil {
		d.report(checkFail, "credentials file", err.Error(), "")
		return nil
	}
	return file
}

func (d *doctor) checkAWS(ctx context.Context, cfg *config.Config, file *credentials.File) {
	label := "base profile [" + cfg.BaseProfile + "]"
	if file != nil {
		if entry, ok := file.Get(cfg.BaseProfile); !ok || entry.AccessKeyID == "" {
			d.report(checkWarn, label, "no access key in "+cfg.CredentialsFile, "the keys may come from elsewhere (~/.aws/config, environment); otherwise add them")
		}
	}
	client, err := d.app.deps.NewFactory(cfg).FromProfile(ctx, cfg.BaseProfile)
	if err != nil {
		d.report(checkFail, label, err.Error(), awserr.Hint(err))
		return
	}
	identity, err := client.Identity(ctx)
	if err != nil {
		d.report(checkFail, label, err.Error(), awserr.Hint(err))
		return
	}
	d.report(checkOK, label, "works as "+identity.ARN, "")
	d.checkClock(identity.SkewKnown, identity.ClockSkew)

	devices, err := client.MFADevices(ctx)
	switch {
	case err != nil:
		d.report(checkWarn, "MFA device", "could not list your devices: "+err.Error(), "the base profile needs iam:ListMFADevices for this check only")
	case slices.Contains(devices, cfg.MFASerial):
		d.report(checkOK, "MFA device", cfg.MFASerial, "")
	case len(devices) == 0:
		d.report(checkFail, "MFA device", "your IAM user has no MFA device", "assign one in the IAM console, then run aws-auth setup")
	default:
		d.report(checkFail, "MFA device", cfg.MFASerial+" is not one of your devices ("+strings.Join(devices, ", ")+")", "run aws-auth setup to pick the right one")
	}
}

func (d *doctor) checkClock(known bool, skew time.Duration) {
	switch {
	case !known:
		d.report(checkWarn, "clock", "could not compare with AWS", "")
	case skew.Abs() > maxClockSkew:
		d.report(checkFail, "clock", fmt.Sprintf("off by %s compared with AWS", skew.Abs().Round(time.Second)), "synchronise the system time (AWS rejects requests more than 5 minutes off)")
	default:
		d.report(checkOK, "clock", fmt.Sprintf("in sync with AWS (%s)", skew.Abs().Round(time.Second)), "")
	}
}

func (d *doctor) checkMFASession(cfg *config.Config, file *credentials.File) {
	label := "MFA session [" + cfg.MFAProfile + "]"
	entry, ok := file.Get(cfg.MFAProfile)
	now := d.app.deps.Now()
	switch {
	case !ok:
		d.report(checkWarn, label, "none yet", "run aws-auth")
	case entry.MFASerial != cfg.MFASerial:
		d.report(checkWarn, label, "opened with another MFA device", "run aws-auth --force-mfa")
	case !entry.ValidAt(now):
		d.report(checkWarn, label, "expired", "run aws-auth")
	default:
		d.report(checkOK, label, d.app.validity(entry.Expiration), "")
	}
}

func (d *doctor) report(level checkLevel, label, detail, hint string) {
	symbol := map[checkLevel]string{checkOK: "✓", checkWarn: "!", checkFail: "✗"}[level]
	if level == checkFail {
		d.failures++
	}
	out := d.app.deps.Out
	fmt.Fprintf(out, "%s %s: %s\n", symbol, label, detail)
	if hint != "" {
		fmt.Fprintf(out, "    hint: %s\n", hint)
	}
}

func (d *doctor) result() error {
	if d.failures > 0 {
		return fmt.Errorf("%d check(s) failed", d.failures)
	}
	return nil
}
