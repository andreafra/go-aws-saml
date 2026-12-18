package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
)

func TestWriteCredentialProfilesWritesDefaultAlias(t *testing.T) {
	roles := []RoleWithAccount{
		testRole("dev", "development", "111111111111", "Developer", "DEVKEY"),
		testRole("prod", "production", "222222222222", "Admin", "PRODKEY"),
	}

	output, err := mergeCredentialProfiles("", roles, "prod")
	if err != nil {
		t.Fatal(err)
	}

	want := strings.Join([]string{
		"[default]",
		"aws_access_key_id = PRODKEY",
		"aws_secret_access_key = PRODKEYSECRET",
		"aws_session_token = PRODKEYTOKEN",
		"",
		"[dev]",
		"aws_access_key_id = DEVKEY",
		"aws_secret_access_key = DEVKEYSECRET",
		"aws_session_token = DEVKEYTOKEN",
		"",
		"[prod]",
		"aws_access_key_id = PRODKEY",
		"aws_secret_access_key = PRODKEYSECRET",
		"aws_session_token = PRODKEYTOKEN",
		"",
	}, "\n")

	if got := output; got != want {
		t.Fatalf("credentials file mismatch\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func TestMergeCredentialProfilesRetainsFailedDefaultAndUnrelatedProfiles(t *testing.T) {
	old := "# existing file\r\n[default]\r\naws_access_key_id = OLDDEFAULT\r\n[prod]\r\naws_access_key_id = OLDPROD\r\n[dev]\r\naws_access_key_id = OLDDEV\r\ncustom = keep\r\n[external]\r\naws_access_key_id = EXTERNAL\r\n"
	path := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	roles := []RoleWithAccount{testRole("dev", "", "", "", "NEWDEV")}
	if err := writeRolesToCredentialsFile(path, roles, "prod"); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(old, "aws_access_key_id = OLDDEV\r\n", "aws_access_key_id = NEWDEV\r\naws_secret_access_key = NEWDEVSECRET\r\naws_session_token = NEWDEVTOKEN\r\n", 1)
	if string(content) != want {
		t.Fatalf("unexpected merged credentials %q", content)
	}
	if err := writeRolesToCredentialsFile(path, nil, "prod"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); string(after) != want {
		t.Fatal("all-failed refresh changed credentials")
	}
}

func TestWriteCredentialProfilesRejectsMissingCredentials(t *testing.T) {
	roles := []RoleWithAccount{
		{Account: Account{Label: "dev"}},
	}

	_, err := mergeCredentialProfiles("", roles, "")
	if err == nil {
		t.Fatal("writeCredentialProfiles() error = nil, want error")
	}
	if !strings.Contains(err.Error(), `profile "dev"`) {
		t.Fatalf("error = %q, want profile context", err)
	}
}

func testRole(label, env, accountNumber, iamRole, accessKey string) RoleWithAccount {
	expiration := time.Now().Add(time.Hour)

	return RoleWithAccount{
		Account: Account{
			Label:         label,
			Env:           env,
			AccountNumber: accountNumber,
			IAMRole:       iamRole,
		},
		Role: &sts.AssumeRoleWithSAMLOutput{
			Credentials: &types.Credentials{
				AccessKeyId:     aws.String(accessKey),
				SecretAccessKey: aws.String(accessKey + "SECRET"),
				SessionToken:    aws.String(accessKey + "TOKEN"),
				Expiration:      aws.Time(expiration),
			},
		},
	}
}

func TestConcurrentCredentialUpdatesPreserveProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials")
	var writers sync.WaitGroup
	for _, name := range []string{"one", "two"} {
		writers.Go(func() {
			if err := writeRolesToCredentialsFile(path, []RoleWithAccount{testRole(name, "", "", "", "KEY")}, ""); err != nil {
				t.Error(err)
			}
		})
	}
	writers.Wait()
	written, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(written), "[one]") || !strings.Contains(string(written), "[two]") {
		t.Fatalf("concurrent merge lost a profile: %v", err)
	}
}

func TestRejectedCredentialMergeKeepsOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials")
	original := "[dev]\naws_access_key_id = OLD\n[dev]\ncustom = keep\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeRolesToCredentialsFile(path, []RoleWithAccount{testRole("dev", "", "", "", "NEW")}, ""); err == nil {
		t.Fatal("duplicate profile merge should fail")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != original {
		t.Fatal("rejected merge changed the existing credentials file")
	}
}
