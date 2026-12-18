package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type stubSTS struct{ accounts []string }

func (client *stubSTS) AssumeRoleWithSAML(ctx context.Context, input *sts.AssumeRoleWithSAMLInput, _ ...func(*sts.Options)) (*sts.AssumeRoleWithSAMLOutput, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("missing deadline")
	}
	token := strings.Split(*input.RoleArn, ":")[4]
	client.accounts = append(client.accounts, token)
	if token == "222222222222" {
		return nil, errors.New("raw upstream response contained sensitive data")
	}
	return testRole("demo", "", token, "role", "KEY").Role, nil
}

func TestAssumeRolesContinuesAfterAccountFailure(t *testing.T) {
	client := &stubSTS{}
	roles, err := assumeConfiguredRoles(context.Background(), client, []Account{
		{Label: "first", AccountNumber: "111111111111"},
		{Label: "failed", AccountNumber: "222222222222"},
		{Label: "last", AccountNumber: "333333333333"},
	}, "fake SAML")
	if err == nil || !strings.Contains(err.Error(), "failed") || strings.Contains(err.Error(), "sensitive data") {
		t.Fatalf("expected a safe account failure, got %v", err)
	}
	if len(client.accounts) != 3 || len(roles) != 2 || roles[0].Account.Label != "first" || roles[1].Account.Label != "last" {
		t.Fatal("failed role prevented remaining role attempts")
	}
}
