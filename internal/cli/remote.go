package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"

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
	draft, err := config.Decode(data, redact(source))
	if err != nil {
		return nil, errors.New(printable(err.Error()))
	}
	if draft.CredentialsFile != "" {
		return nil, errRemoteCredentialsFile
	}
	return draft, nil
}

func redact(source string) string {
	parsed, err := url.Parse(source)
	if err != nil || parsed.Host == "" {
		return "(invalid URL)"
	}
	return parsed.Scheme + "://" + parsed.Host + parsed.EscapedPath()
}

func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
}

func (a *app) download(ctx context.Context, source string) ([]byte, error) {
	parsed, err := url.Parse(source)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("--from %s: only https:// URLs are accepted", redact(source))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("--from %s: %w", redact(source), err)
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
		return nil, fmt.Errorf("download config %s: %w", redact(source), errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download config %s: HTTP %d", redact(source), resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("download config: %w", err)
	}
	if len(data) > maxRemoteConfigSize {
		return nil, fmt.Errorf("download config %s: larger than 1 MiB", redact(source))
	}
	return data, nil
}
