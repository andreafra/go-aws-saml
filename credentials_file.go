package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
)

var awsCredentialKeys = [...]string{"aws_access_key_id", "aws_secret_access_key", "aws_session_token"}

func defaultAWSCredentialsPath() (string, error) {
	if path := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"); path != "" {
		return filepath.Abs(path)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".aws", "credentials"), nil
}

func writeRolesToAWSCredentialsFile(roles []RoleWithAccount, defaultProfile string) error {
	path, err := defaultAWSCredentialsPath()
	if err != nil {
		return err
	}
	return writeRolesToCredentialsFile(path, roles, defaultProfile)
}

func writeRolesToCredentialsFile(path string, roles []RoleWithAccount, defaultProfile string) error {
	if len(roles) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	lock, err := openFileLock(path+".go-aws-saml.lock", true)
	if err != nil {
		return err
	}
	defer lock.Close()
	previous, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read AWS credentials: %w", err)
	}
	updated, err := mergeCredentialProfiles(string(previous), roles, defaultProfile)
	if err != nil {
		return err
	}
	if err := replacePrivateFile(path, []byte(updated)); err != nil {
		return fmt.Errorf("replace AWS credentials: %w", err)
	}
	return nil
}

func completeCredentials(credentials *types.Credentials) bool {
	if credentials == nil || credentials.Expiration == nil || !credentials.Expiration.After(time.Now()) {
		return false
	}
	for _, value := range []string{aws.ToString(credentials.AccessKeyId), aws.ToString(credentials.SecretAccessKey), aws.ToString(credentials.SessionToken)} {
		if value == "" || strings.ContainsAny(value, "\r\n\x00") {
			return false
		}
	}
	return true
}

func mergeCredentialProfiles(previous string, roles []RoleWithAccount, defaultProfile string) (string, error) {
	if len(roles) == 0 {
		return previous, nil
	}
	updates := make(map[string]*types.Credentials, len(roles)+1)
	names := make([]string, 0, len(roles)+1)
	for _, role := range roles {
		name := role.Account.Label
		if !validProfileLabel(name) {
			return "", fmt.Errorf("invalid AWS profile label %q", name)
		}
		if role.Role == nil || !completeCredentials(role.Role.Credentials) {
			return "", fmt.Errorf("AWS credentials for profile %q are incomplete", name)
		}
		updates[name] = role.Role.Credentials
		names = append(names, name)
		if name == defaultProfile {
			updates["default"] = role.Role.Credentials
		}
	}
	if updates["default"] != nil {
		names = append([]string{"default"}, names...)
	}

	newline := "\n"
	if strings.Contains(previous, "\r\n") {
		newline = "\r\n"
	}
	var result strings.Builder
	seen := make(map[string]bool)
	var current *types.Credentials
	writeKeys := func(credentials *types.Credentials) {
		values := []string{aws.ToString(credentials.AccessKeyId), aws.ToString(credentials.SecretAccessKey), aws.ToString(credentials.SessionToken)}
		for i, key := range awsCredentialKeys {
			fmt.Fprintf(&result, "%s = %s%s", key, values[i], newline)
		}
	}
	for line := range strings.SplitAfterSeq(previous, "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
		if strings.HasPrefix(trimmed, "[") {
			end := strings.IndexByte(trimmed, ']')
			if end < 0 {
				return "", fmt.Errorf("AWS credentials contain an invalid profile header")
			}
			name := strings.TrimSpace(trimmed[1:end])
			current = updates[name]
			result.WriteString(line)
			if current != nil {
				if seen[name] {
					return "", fmt.Errorf("AWS credentials contain duplicate sections for %q", name)
				}
				seen[name] = true
				if !strings.HasSuffix(line, "\n") {
					result.WriteString(newline)
				}
				writeKeys(current)
			}
			continue
		}
		if current != nil {
			key, _, found := strings.Cut(trimmed, "=")
			if !found {
				key, _, found = strings.Cut(trimmed, ":")
			}
			if found {
				switch strings.ToLower(strings.TrimSpace(key)) {
				case "aws_access_key_id", "aws_secret_access_key", "aws_session_token", "aws_security_token":
					continue
				}
			}
		}
		result.WriteString(line)
	}
	for _, name := range names {
		if seen[name] {
			continue
		}
		if result.Len() > 0 {
			if !strings.HasSuffix(result.String(), "\n") {
				result.WriteString(newline)
			}
			result.WriteString(newline)
		}
		fmt.Fprintf(&result, "[%s]%s", name, newline)
		writeKeys(updates[name])
	}
	return result.String(), nil
}

func validProfileLabel(label string) bool {
	return label != "" && label == strings.TrimSpace(label) && !strings.EqualFold(label, "default") &&
		!strings.ContainsAny(label, "[]") && strings.IndexFunc(label, unicode.IsControl) < 0
}
