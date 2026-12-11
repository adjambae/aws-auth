package credentials

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const existing = `# my permanent keys
[default]
aws_access_key_id = AKIAPERMANENT
aws_secret_access_key = permanent/secret+key

# keep me
[other]
region = eu-west-1
`

var expiry = time.Date(2026, 12, 11, 23, 0, 0, 0, time.UTC)

func sampleEntry(suffix string) Entry {
	return Entry{
		AccessKeyID:     "ASIA" + suffix,
		SecretAccessKey: "secret/" + suffix + "+x=",
		SessionToken:    "token" + suffix + "//+==",
		Expiration:      expiry,
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func emptyFileAt(t *testing.T, path string) *File {
	t.Helper()
	file, err := Load(filepath.Join(t.TempDir(), "absent"))
	if err != nil {
		t.Fatal(err)
	}
	file.path = path
	file.target = path
	return file
}

func TestSaveKeepsCommentsAndOtherProfiles(t *testing.T) {
	path := writeFile(t, existing)
	file, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	file.Set("mfa", sampleEntry("MFA"))
	file.Set("prod", sampleEntry("PROD"))
	if err := file.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	for _, want := range []string{"# my permanent keys", "# keep me", "aws_access_key_id=AKIAPERMANENT", "region=eu-west-1", "[mfa]", "[prod]"} {
		if !strings.Contains(content, want) {
			t.Errorf("saved file misses %q:\n%s", want, content)
		}
	}
}

func TestSetThenGetRoundTrips(t *testing.T) {
	path := writeFile(t, existing)
	file, _ := Load(path)
	file.Set("prod", sampleEntry("PROD"))
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reloaded.Get("prod")
	if !ok || got != sampleEntry("PROD") {
		t.Fatalf("Get = %+v, %v", got, ok)
	}
}

func TestSetOverwritesExistingProfile(t *testing.T) {
	path := writeFile(t, existing)
	file, _ := Load(path)
	file.Set("default", sampleEntry("NEW"))
	got, _ := file.Get("default")
	if got.AccessKeyID != "ASIANEW" {
		t.Fatalf("AccessKeyID = %s", got.AccessKeyID)
	}
}

func TestSaveWritesPrivateFileAndBackup(t *testing.T) {
	path := writeFile(t, existing)
	file, _ := Load(path)
	file.Set("mfa", sampleEntry("MFA"))
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + ".bak"} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", p, info.Mode().Perm())
		}
	}
	backup, _ := os.ReadFile(path + ".bak")
	if string(backup) != existing {
		t.Errorf("backup differs from original:\n%s", backup)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".aws-auth-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary files left: %v", leftovers)
	}
	if file.Dirty() {
		t.Error("file still dirty after Save")
	}
}

func TestLoadMissingFileStartsEmptyAndCreatesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aws", "credentials")
	file, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if file.Path() != path {
		t.Errorf("Path = %s", file.Path())
	}
	if _, ok := file.Get("mfa"); ok {
		t.Error("unexpected profile in empty file")
	}
	if file.Dirty() {
		t.Error("new file is dirty")
	}
	file.Set("mfa", sampleEntry("MFA"))
	if !file.Dirty() {
		t.Error("file not dirty after Set")
	}
	if err := file.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Errorf("backup created for a new file: %v", err)
	}
}

func TestGetWithoutExpirationIsIncomplete(t *testing.T) {
	file, _ := Load(writeFile(t, existing))
	entry, ok := file.Get("default")
	if !ok {
		t.Fatal("default profile not found")
	}
	if entry.Complete() || entry.ValidAt(time.Time{}) {
		t.Errorf("entry without session token/expiration must be incomplete: %+v", entry)
	}
}

func TestValidAt(t *testing.T) {
	entry := sampleEntry("X")
	if !entry.ValidAt(expiry.Add(-time.Minute)) {
		t.Error("expected valid before expiry")
	}
	if entry.ValidAt(expiry) {
		t.Error("expected invalid at expiry")
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("expected read error on directory")
	}
	if _, err := Load(writeFile(t, "[broken")); err == nil {
		t.Error("expected parse error")
	}
}

func TestSaveFailsWhenDirectoryCannotBeCreated(t *testing.T) {
	blocker := writeFile(t, "")
	if _, err := Load(filepath.Join(blocker, "credentials")); err == nil {
		t.Fatal("expected Load error below a regular file")
	}
	file := emptyFileAt(t, filepath.Join(blocker, "sub", "credentials"))
	file.Set("mfa", sampleEntry("MFA"))
	if err := file.Save(); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected mkdir error, got %v", err)
	}
}

func TestSaveFailsWhenTargetIsUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	file := emptyFileAt(t, path)
	file.Set("mfa", sampleEntry("MFA"))
	if err := file.Save(); err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("expected backup read error, got %v", err)
	}
}

func TestSaveFailsInReadOnlyDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials")
	file, _ := Load(path)
	file.Set("mfa", sampleEntry("MFA"))
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := file.Save(); err == nil || !strings.Contains(err.Error(), "temporary file") {
		t.Fatalf("expected temporary file error, got %v", err)
	}
}

func TestSaveFailsWhenBackupCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	path := writeFile(t, existing)
	file, _ := Load(path)
	file.Set("mfa", sampleEntry("MFA"))
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := file.Save(); err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("expected backup error, got %v", err)
	}
}

func TestWriteAtomicFailsWhenTargetIsDirectory(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "child"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(dir, target, []byte("x")); err == nil || !strings.Contains(err.Error(), "replace") {
		t.Fatalf("expected rename error, got %v", err)
	}
}

func TestSaveWritesThroughSymlink(t *testing.T) {
	realPath := writeFile(t, existing)
	link := filepath.Join(t.TempDir(), "credentials")
	if err := os.Symlink(realPath, link); err != nil {
		t.Fatal(err)
	}
	file, err := Load(link)
	if err != nil {
		t.Fatal(err)
	}
	if file.Path() != link {
		t.Errorf("Path = %s, want the requested path", file.Path())
	}
	file.Set("mfa", sampleEntry("MFA"))
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced: %v %v", info, err)
	}
	content, _ := os.ReadFile(realPath)
	if !strings.Contains(string(content), "[mfa]") {
		t.Errorf("target not updated:\n%s", content)
	}
}

func TestDanglingSymlinkIsRejected(t *testing.T) {
	link := filepath.Join(t.TempDir(), "credentials")
	if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil || !strings.Contains(err.Error(), "dangling symlink") {
		t.Fatalf("Load err = %v", err)
	}
	if _, err := Lock(link); err == nil || !strings.Contains(err.Error(), "dangling symlink") {
		t.Fatalf("Lock err = %v", err)
	}
}

func TestBackupKeepsFirstOriginal(t *testing.T) {
	path := writeFile(t, existing)
	for _, suffix := range []string{"ONE", "TWO"} {
		file, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		file.Set("mfa", sampleEntry(suffix))
		if err := file.Save(); err != nil {
			t.Fatal(err)
		}
	}
	backup, _ := os.ReadFile(path + ".bak")
	if string(backup) != existing {
		t.Errorf("backup overwritten:\n%s", backup)
	}
}

func TestMFASerialRoundTripsAndIsRemovedWhenEmpty(t *testing.T) {
	file, _ := Load(writeFile(t, existing))
	entry := sampleEntry("MFA")
	entry.MFASerial = "arn:aws:iam::123456789012:mfa/jane"
	file.Set("mfa", entry)
	if got, _ := file.Get("mfa"); got != entry {
		t.Fatalf("Get = %+v", got)
	}
	file.Set("mfa", sampleEntry("MFA"))
	if got, _ := file.Get("mfa"); got.MFASerial != "" {
		t.Fatalf("serial kept: %+v", got)
	}
}

func TestParseErrorDoesNotEchoContent(t *testing.T) {
	_, err := Load(writeFile(t, "[default]\nSECRETVALUEWITHOUTDELIMITER\n"))
	if err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
		t.Fatalf("err = %v", err)
	}
}

func TestLockSerializesHolders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aws", "credentials")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan struct{})
	go func() {
		second, err := Lock(path)
		if err == nil {
			second()
		}
		close(acquired)
	}()
	select {
	case <-acquired:
		t.Fatal("second lock acquired while the first is held")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("second lock never acquired")
	}
}

func TestLockErrors(t *testing.T) {
	blocker := writeFile(t, "")
	if _, err := Lock(filepath.Join(blocker, "credentials")); err == nil || !strings.Contains(err.Error(), "resolve") {
		t.Errorf("below a file: %v", err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "credentials.lock"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(filepath.Join(dir, "credentials")); err == nil || !strings.Contains(err.Error(), "lock file") {
		t.Errorf("lock is a directory: %v", err)
	}
	if os.Geteuid() != 0 {
		parent := t.TempDir()
		if err := os.Chmod(parent, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
		if _, err := Lock(filepath.Join(parent, "sub", "credentials")); err == nil || !strings.Contains(err.Error(), "directory") {
			t.Errorf("unwritable parent: %v", err)
		}
	}
}
