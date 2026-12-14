package cli

import (
	"context"
	"encoding/json"
	"time"

	"github.com/spf13/cobra"

	"github.com/adjambae/aws-auth/internal/auth"
)

type processCredentials struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

func (a *app) credentialProcessCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "credential-process <profile>",
		Short: "Print the credentials of an account profile for credential_process in ~/.aws/config",
		Long: "Prints the credentials of an account profile as JSON, for the credential_process setting of ~/.aws/config.\n" +
			"Returns the stored role credentials while they have more than 5 minutes left, otherwise assumes the role again\n" +
			"with the stored MFA session. Never asks for an MFA code: when the MFA session has expired, run aws-auth.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.credentialProcess(cmd.Context(), args[0])
		},
	}
}

func (a *app) credentialProcess(ctx context.Context, profile string) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	service := &auth.Service{Config: cfg, Factory: a.deps.NewFactory(cfg), Now: a.deps.Now}
	creds, err := service.Credentials(ctx, profile)
	if err != nil {
		return err
	}
	return json.NewEncoder(a.deps.Out).Encode(processCredentials{
		Version:         1,
		AccessKeyID:     creds.AccessKeyID,
		SecretAccessKey: creds.SecretAccessKey,
		SessionToken:    creds.SessionToken,
		Expiration:      creds.Expiration.UTC().Format(time.RFC3339),
	})
}
