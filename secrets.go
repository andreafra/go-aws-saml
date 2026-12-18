package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
	"go.yaml.in/yaml/v3"
	"golang.org/x/term"
)

const keychainService = "go-aws-saml"

type idpSecrets struct {
	Password string
	TOTP     string
}

var getKeychainEntry = keyring.Get
var setKeychainEntry = keyring.Set

func hasPlaintext(credentials CredentialsConfig) bool {
	return credentials.Password != "" || credentials.TOTP != ""
}

func terminalInput(stdin io.Reader) (*os.File, bool) {
	file, ok := stdin.(*os.File)
	return file, ok && term.IsTerminal(int(file.Fd()))
}

func offerSecretMigration(path string, config *Config, stdin io.Reader, notices io.Writer, background bool) {
	if !hasPlaintext(config.Credentials) {
		return
	}
	if _, interactive := terminalInput(stdin); !interactive || background {
		fmt.Fprintln(notices, "IdP secrets are stored in plaintext. Run go-aws-saml --migrate-secrets from a terminal to move them to the system keychain.")
		return
	}
	fmt.Fprint(notices, "IdP secrets are stored in plaintext. Move them to the system keychain? [y/N] ")
	var reply string
	if _, err := fmt.Fscanln(stdin, &reply); err != nil {
		return
	}
	if !strings.EqualFold(reply, "y") && !strings.EqualFold(reply, "yes") {
		return
	}
	if err := storeIdPSecrets(path, stdin, notices, false); err != nil {
		fmt.Fprintf(notices, "Keychain migration could not complete: %v\n", err)
		return
	}
	latest, err := readConfigFile(path)
	if err != nil {
		fmt.Fprintf(notices, "Could not reload the updated configuration: %v\n", err)
		return
	}
	*config = latest
}

func storeIdPSecrets(path string, stdin io.Reader, notices io.Writer, replace bool) error {
	lock, err := openFileLock(path+".lock", true)
	if err != nil {
		return err
	}
	defer lock.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	var config Config
	if yaml.Unmarshal(data, &document) != nil || document.Decode(&config) != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("invalid configuration in %s", path)
	}
	credentials := config.Credentials
	if !replace && !hasPlaintext(credentials) {
		fmt.Fprintln(notices, "No plaintext IdP secrets to migrate.")
		return nil
	}
	secrets := idpSecrets{Password: credentials.Password, TOTP: credentials.TOTP}
	if replace {
		secrets = idpSecrets{}
	}
	if secrets.Password == "" {
		if secrets.Password, err = readMaskedSecret(stdin, notices, "IdP password"); err != nil {
			return err
		}
	}
	if secrets.TOTP == "" {
		if secrets.TOTP, err = readMaskedSecret(stdin, notices, "TOTP seed"); err != nil {
			return err
		}
	}
	id := credentials.KeychainID
	if !validLocalID(id) {
		id = newLocalID()
	}
	if !hasPlaintext(credentials) && credentials.KeychainID == id {
		if err := writeVerifiedKeychainEntry(id, secrets); err != nil {
			return err
		}
		fmt.Fprintln(notices, "Updated the IdP secrets in the system keychain.")
		return nil
	}
	root := document.Content[0]
	section := mappingValue(root, "credentials")
	if section == nil {
		if hasPlaintext(credentials) {
			return fmt.Errorf("expand inherited YAML credentials before migration")
		}
		section = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMappingValue(root, "credentials", section)
	}
	if section.Kind != yaml.MappingNode {
		return fmt.Errorf("credentials must be a YAML mapping")
	}
	// Reject credentials aliases whose plaintext might survive removal of these fields.
	for i := 0; i < len(section.Content); i += 2 {
		if section.Content[i].Value == "<<" || section.Content[i+1].Kind == yaml.AliasNode {
			return fmt.Errorf("expand YAML aliases inside credentials before migration")
		}
	}
	for i := len(section.Content) - 2; i >= 0; i -= 2 {
		switch section.Content[i].Value {
		case "password", "totp":
			section.Content = append(section.Content[:i], section.Content[i+2:]...)
		}
	}
	if len(section.Content) == 0 {
		section.Style = 0
	}
	setMappingValue(section, "keychain-id", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: id})
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("could not serialize migrated settings")
	}
	var check Config
	if yaml.Unmarshal(updated, &check) != nil || hasPlaintext(check.Credentials) || check.Credentials.KeychainID != id {
		return fmt.Errorf("could not verify migrated settings")
	}
	if err := writeVerifiedKeychainEntry(id, secrets); err != nil {
		return err
	}
	if err := replacePrivateFile(path, updated); err != nil {
		return fmt.Errorf("save migrated settings: %w", err)
	}
	fmt.Fprintln(notices, "Moved the IdP secrets to the system keychain.")
	return nil
}

func writeVerifiedKeychainEntry(id string, secrets idpSecrets) error {
	payload, err := json.Marshal(secrets)
	if err != nil {
		return err
	}
	if err := setKeychainEntry(keychainService, id, string(payload)); err != nil {
		return keychainError("store")
	}
	saved, err := getKeychainEntry(keychainService, id)
	if err != nil || saved != string(payload) {
		return keychainError("verify")
	}
	return nil
}

func newLocalID() string {
	var key [16]byte
	_, _ = rand.Read(key[:])
	return hex.EncodeToString(key[:])
}

func validLocalID(id string) bool {
	_, err := hex.DecodeString(id)
	return len(id) == 32 && err == nil
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func setMappingValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func readMaskedSecret(stdin io.Reader, notices io.Writer, label string) (string, error) {
	file, ok := terminalInput(stdin)
	if !ok {
		return "", fmt.Errorf("a terminal is required to enter the %s", label)
	}
	fmt.Fprintf(notices, "%s: ", label)
	data, err := term.ReadPassword(int(file.Fd()))
	fmt.Fprintln(notices)
	if err != nil || len(data) == 0 {
		return "", fmt.Errorf("could not read a nonempty %s", label)
	}
	return string(data), nil
}

// A native unlock dialog can outlive a refresh. Keep at most one lookup
// pending and let worker shutdown cancel the wait for it.
var keychainLookupSlot = make(chan struct{}, 1)

func resolveRefreshSecrets(parent context.Context, credentials CredentialsConfig) (idpSecrets, error) {
	if credentials.KeychainID == "" {
		return resolveIdPSecrets(credentials)
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	select {
	case keychainLookupSlot <- struct{}{}:
	case <-ctx.Done():
		return idpSecrets{}, fmt.Errorf("wait for system keychain: %w", ctx.Err())
	}
	type result struct {
		secrets idpSecrets
		err     error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-keychainLookupSlot }()
		secrets, err := resolveIdPSecrets(credentials)
		done <- result{secrets: secrets, err: err}
	}()
	select {
	case resolved := <-done:
		return resolved.secrets, resolved.err
	case <-ctx.Done():
		return idpSecrets{}, fmt.Errorf("wait for system keychain: %w", ctx.Err())
	}
}

func resolveIdPSecrets(credentials CredentialsConfig) (idpSecrets, error) {
	if credentials.KeychainID == "" {
		if credentials.Password != "" && credentials.TOTP != "" {
			return idpSecrets{Password: credentials.Password, TOTP: credentials.TOTP}, nil
		}
		return idpSecrets{}, fmt.Errorf("IdP password and TOTP seed are required; run go-aws-saml --set-secrets")
	}
	if !validLocalID(credentials.KeychainID) {
		return idpSecrets{}, fmt.Errorf("invalid keychain entry identifier; run go-aws-saml --set-secrets")
	}
	payload, err := getKeychainEntry(keychainService, credentials.KeychainID)
	if errors.Is(err, keyring.ErrNotFound) {
		return idpSecrets{}, fmt.Errorf("IdP keychain entry is missing; run go-aws-saml --set-secrets")
	}
	if err != nil {
		return idpSecrets{}, keychainError("read")
	}
	var secrets idpSecrets
	if json.Unmarshal([]byte(payload), &secrets) != nil || secrets.Password == "" || secrets.TOTP == "" {
		return idpSecrets{}, fmt.Errorf("invalid IdP keychain entry; run go-aws-saml --set-secrets")
	}
	return secrets, nil
}

func keychainError(action string) error {
	return fmt.Errorf("could not %s IdP secrets in the system keychain; unlock it or start a Secret Service session on Linux", action)
}
