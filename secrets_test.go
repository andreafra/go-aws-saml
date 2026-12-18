package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

const oldSecretSettings = "# existing settings\ncredentials:\n  username: test\n  password: fake-test-password\n  totp: JBSWY3DPEHPK3PXP\nregion: eu-west-1\n"

func TestMigrateLegacySecrets(t *testing.T) {
	var savedID, savedValue string
	originalGet, originalSet := getKeychainEntry, setKeychainEntry
	t.Cleanup(func() { getKeychainEntry, setKeychainEntry = originalGet, originalSet })
	setKeychainEntry = func(service, id, value string) error {
		savedID, savedValue = id, value
		return nil
	}
	getKeychainEntry = func(service, id string) (string, error) {
		if id != savedID {
			return "", keyring.ErrNotFound
		}
		return savedValue, nil
	}
	path := writeSecretFixture(t)
	var notices bytes.Buffer
	if err := storeIdPSecrets(path, nil, &notices, false); err != nil {
		t.Fatal(err)
	}
	config, err := readConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if hasPlaintext(config.Credentials) || config.Credentials.Username != "test" || config.Region != "eu-west-1" {
		t.Fatal("migration altered unrelated config or left plaintext")
	}
	secret, err := resolveIdPSecrets(config.Credentials)
	if err != nil || secret.Password != "fake-test-password" || secret.TOTP != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("keychain round trip failed: %v", err)
	}
	yaml, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(yaml, []byte("# existing settings")) || strings.Contains(string(yaml)+notices.String(), "fake-test-password") ||
		strings.Contains(string(yaml)+notices.String(), "JBSWY3DPEHPK3PXP") {
		t.Fatal("migration leaked a secret or lost a comment")
	}
}

func TestMigrationPreservesConfigOnVaultFailure(t *testing.T) {
	originalSet := setKeychainEntry
	t.Cleanup(func() { setKeychainEntry = originalSet })
	setKeychainEntry = func(_, _, _ string) error { return errors.New("test keychain is locked") }
	path := writeSecretFixture(t)
	if err := storeIdPSecrets(path, nil, io.Discard, false); err == nil {
		t.Fatal("migration accepted a locked keychain")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != oldSecretSettings {
		t.Fatal("migration changed existing config on failure")
	}
}

func TestPipedStartupDoesNotMigrateSecrets(t *testing.T) {
	path := writeSecretFixture(t)
	config, err := readConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var notice bytes.Buffer
	offerSecretMigration(path, &config, strings.NewReader("yes\n"), &notice, false)
	if !hasPlaintext(config.Credentials) || !strings.Contains(notice.String(), "--migrate-secrets") {
		t.Fatal("piped startup must leave plaintext and provide migration instructions")
	}
}

func TestNativeKeychainMigration(t *testing.T) {
	if os.Getenv("GO_AWS_SAML_NATIVE_KEYCHAIN_TEST") != "1" {
		t.Skip("requires a real user keychain")
	}
	path := writeSecretFixture(t)
	originalSet := setKeychainEntry
	t.Cleanup(func() { setKeychainEntry = originalSet })
	setKeychainEntry = func(service, id, value string) error {
		t.Cleanup(func() {
			if err := keyring.Delete(service, id); err != nil && !errors.Is(err, keyring.ErrNotFound) {
				t.Errorf("remove disposable keychain entry: %v", err)
			}
		})
		return originalSet(service, id, value)
	}
	if err := storeIdPSecrets(path, nil, io.Discard, false); err != nil {
		t.Fatal(err)
	}
	config, err := readConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := resolveIdPSecrets(config.Credentials)
	if err != nil || secret.Password != "fake-test-password" || secret.TOTP != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("native keychain round trip failed: %v", err)
	}
}

func writeSecretFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(oldSecretSettings), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
