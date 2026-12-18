package main

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestAWSProbeChecksConfiguredIdentity(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "ambient-test-key")
	original := executeProbe
	t.Cleanup(func() { executeProbe = original })
	executeProbe = func(_ context.Context, exe string, args, env []string) ([]byte, string) {
		if exe != "aws-test" || !slices.Contains(args, "--profile=prod") || !slices.Contains(args, "--region=eu-west-1") {
			t.Fatalf("unexpected probe %q %v", exe, args)
		}
		for _, entry := range env {
			if strings.HasPrefix(entry, "AWS_ACCESS_KEY_ID=") {
				t.Fatal("probe received ambient credentials")
			}
		}
		return []byte("{\"Account\":\"222222222222\"}"), ""
	}
	status := checkAWSConnection(context.Background(), "aws-test", "eu-west-1", Account{Label: "prod", AccountNumber: "111111111111"})
	if status != "account mismatch" {
		t.Fatalf("got %q", status)
	}
}

func TestKubernetesProbeSeparatesStatus(t *testing.T) {
	original := executeProbe
	t.Cleanup(func() { executeProbe = original })
	for failure, expected := range map[string]string{
		"":                                  "Ready",
		"error from server (forbidden)":     "Access denied",
		"unable to connect to the server":   "Unreachable",
		"error from server (internalerror)": "Not ready",
	} {
		executeProbe = func(_ context.Context, exe string, args, env []string) ([]byte, string) {
			if exe != "kubectl-test" || !slices.Contains(args, "--context=test ctx") || !slices.Contains(args, "--raw=/readyz") || !slices.Contains(env, "AWS_PROFILE=test") {
				t.Fatalf("unexpected probe %q %v", exe, args)
			}
			return nil, failure
		}
		if status := checkKubernetesConnection(context.Background(), "kubectl-test", "test", "test ctx"); status != expected {
			t.Fatalf("probe result for %q = %q, want %q", failure, status, expected)
		}
	}
}

func TestConnectivityChecksUseEachAccountsKubernetesContexts(t *testing.T) {
	t.Setenv("AWS_PROFILE", "ambient")
	t.Setenv("AWS_DEFAULT_PROFILE", "other")
	t.Setenv("AWS_SESSION_TOKEN", "ambient-session")
	t.Setenv("KUBECONFIG", "custom-kubeconfig")
	originalFind, originalExecute := findProbeExecutable, executeProbe
	t.Cleanup(func() { findProbeExecutable, executeProbe = originalFind, originalExecute })
	findProbeExecutable = func(name string) (string, error) { return name, nil }
	executeProbe = func(_ context.Context, exe string, args, env []string) ([]byte, string) {
		if exe == "aws" {
			if slices.Contains(args, "--profile=prod") {
				return []byte("{\"Account\":\"111111111111\"}"), ""
			}
			return []byte("{\"Account\":\"222222222222\"}"), ""
		}
		if slices.Contains(env, "AWS_SESSION_TOKEN=ambient-session") || !slices.Contains(env, "KUBECONFIG=custom-kubeconfig") {
			t.Errorf("kubectl did not receive an isolated AWS environment and the original kubeconfig")
		}
		if slices.Contains(args, "--context=prod-eks") {
			if !slices.Contains(env, "AWS_PROFILE=prod") || !slices.Contains(env, "AWS_DEFAULT_PROFILE=prod") {
				t.Error("prod context did not use the prod AWS profile")
			}
			return nil, ""
		}
		if !slices.Contains(args, "--context=test-eks") || !slices.Contains(env, "AWS_PROFILE=test") || !slices.Contains(env, "AWS_DEFAULT_PROFILE=test") {
			t.Error("test context did not use the test AWS profile")
		}
		return nil, "error from server (forbidden)"
	}
	config := Config{Accounts: []Account{
		{Label: "prod", AccountNumber: "111111111111", KubernetesContexts: []string{"prod-eks"}},
		{Label: "test", AccountNumber: "222222222222", KubernetesContexts: []string{"test-eks"}},
	}}
	status := newBackgroundStatus(config.Accounts)
	runConnectivityChecks(context.Background(), config, status)
	_, lines := status.lines()
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "prod ") || !strings.Contains(lines[1], "prod-eks · Ready") ||
		!strings.HasPrefix(lines[2], "test ") || !strings.Contains(lines[3], "test-eks · Access denied") {
		t.Fatalf("unexpected tray grouping: %v", lines)
	}
}
