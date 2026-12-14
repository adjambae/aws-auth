package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/adjambae/aws-auth/internal/config"
)

const maxRemoteConfigSize = 1 << 20

var errRemoteCredentialsFile = errors.New("a config downloaded from a URL cannot set credentials_file")

func isURL(source string) bool {
	return strings.HasPrefix(source, "https://") || strings.HasPrefix(source, "http://")
}

func (a *app) fetchDraft(ctx context.Context, source string) (*config.Config, error) {
	data, err := a.download(ctx, source)
	if err != nil {
		return nil, err
	}
	draft, err := config.Decode(data, source)
	if err != nil {
		return nil, err
	}
	if draft.CredentialsFile != "" {
		return nil, errRemoteCredentialsFile
	}
	return draft, nil
}

func (a *app) download(ctx context.Context, source string) ([]byte, error) {
	parsed, err := url.Parse(source)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("--from %q: only https:// URLs are accepted", source)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("--from %q: %w", source, err)
	}
	client := *a.deps.HTTPClient
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("redirect to %s refused: only https is accepted", req.URL.Scheme)
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download config: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download config %s: HTTP %s", source, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("download config: %w", err)
	}
	if len(data) > maxRemoteConfigSize {
		return nil, fmt.Errorf("download config %s: larger than 1 MiB", source)
	}
	return data, nil
}
