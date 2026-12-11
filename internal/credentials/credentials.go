package credentials

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"gopkg.in/ini.v1"
)

const (
	keyAccessKeyID     = "aws_access_key_id"
	keySecretAccessKey = "aws_secret_access_key"
	keySessionToken    = "aws_session_token"
	keyExpiration      = "aws_session_expiration"
	keyMFASerial       = "aws_mfa_serial"
	filePerm           = 0o600
	dirPerm            = 0o700
)

type Entry struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
	MFASerial       string
}

func (e Entry) Complete() bool {
	return e.AccessKeyID != "" && e.SecretAccessKey != "" && e.SessionToken != "" && !e.Expiration.IsZero()
}

func (e Entry) ValidAt(t time.Time) bool {
	return e.Complete() && e.Expiration.After(t)
}

type File struct {
	path   string
	target string
	data   *ini.File
	dirty  bool
}

func loadOptions() ini.LoadOptions {
	return ini.LoadOptions{IgnoreInlineComment: true, PreserveSurroundedQuote: true}
}

func Load(path string) (*File, error) {
	target, err := resolve(path)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(target)
	if errors.Is(err, os.ErrNotExist) {
		raw = nil
	} else if err != nil {
		return nil, fmt.Errorf("read credentials: %w", err)
	}
	data, err := ini.LoadSources(loadOptions(), raw)
	if err != nil {
		return nil, fmt.Errorf("parse credentials %s: invalid INI syntax", path)
	}
	return &File{path: path, target: target, data: data}, nil
}

func (f *File) Path() string {
	return f.path
}

func (f *File) Get(profile string) (Entry, bool) {
	section, err := f.data.GetSection(profile)
	if err != nil {
		return Entry{}, false
	}
	entry := Entry{
		AccessKeyID:     section.Key(keyAccessKeyID).String(),
		SecretAccessKey: section.Key(keySecretAccessKey).String(),
		SessionToken:    section.Key(keySessionToken).String(),
		MFASerial:       section.Key(keyMFASerial).String(),
	}
	if expiration, err := time.Parse(time.RFC3339, section.Key(keyExpiration).String()); err == nil {
		entry.Expiration = expiration
	}
	return entry, true
}

func (f *File) Set(profile string, entry Entry) {
	section := f.data.Section(profile)
	section.Key(keyAccessKeyID).SetValue(entry.AccessKeyID)
	section.Key(keySecretAccessKey).SetValue(entry.SecretAccessKey)
	section.Key(keySessionToken).SetValue(entry.SessionToken)
	section.Key(keyExpiration).SetValue(entry.Expiration.UTC().Format(time.RFC3339))
	if entry.MFASerial != "" {
		section.Key(keyMFASerial).SetValue(entry.MFASerial)
	} else {
		section.DeleteKey(keyMFASerial)
	}
	f.dirty = true
}

func (f *File) Dirty() bool {
	return f.dirty
}

func (f *File) Save() error {
	ini.PrettyFormat = false
	var buf bytes.Buffer
	if _, err := f.data.WriteTo(&buf); err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	dir := filepath.Dir(f.target)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create credentials directory: %w", err)
	}
	if err := f.backup(); err != nil {
		return err
	}
	if err := writeAtomic(dir, f.target, buf.Bytes()); err != nil {
		return err
	}
	f.dirty = false
	return nil
}

func (f *File) backup() error {
	if _, err := os.Lstat(f.target + ".bak"); err == nil {
		return nil
	}
	current, err := os.ReadFile(f.target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read credentials for backup: %w", err)
	}
	if err := writeAtomic(filepath.Dir(f.target), f.target+".bak", current); err != nil {
		return fmt.Errorf("backup credentials: %w", err)
	}
	return nil
}

func writeAtomic(dir, path string, content []byte) error {
	tmp, err := os.CreateTemp(dir, ".aws-auth-*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

func resolve(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, lerr := os.Lstat(path); lerr == nil {
			return "", fmt.Errorf("credentials file %s is a dangling symlink", path)
		}
		return path, nil
	}
	if err != nil {
		return "", fmt.Errorf("resolve credentials path: %w", err)
	}
	return resolved, nil
}

func Lock(path string) (func(), error) {
	path, err := resolve(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return nil, fmt.Errorf("create credentials directory: %w", err)
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, filePerm)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock credentials: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
	}, nil
}
