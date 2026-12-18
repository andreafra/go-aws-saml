package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

type awsProfileStatus struct {
	Label      string
	Expiration time.Time
	Refresh    string
	Connection string
	Contexts   []kubernetesContextStatus
}

type kubernetesContextStatus struct {
	Name   string
	Result string
}

type backgroundStatus struct {
	mu       sync.Mutex
	refresh  string
	profiles []awsProfileStatus
}

func newBackgroundStatus(accounts []Account) *backgroundStatus {
	status := &backgroundStatus{refresh: "Waiting for first refresh"}
	for _, account := range accounts {
		profile := awsProfileStatus{Label: account.Label, Refresh: "Waiting", Connection: "Not checked"}
		for _, name := range account.KubernetesContexts {
			profile.Contexts = append(profile.Contexts, kubernetesContextStatus{Name: name, Result: "Not checked"})
		}
		status.profiles = append(status.profiles, profile)
	}
	return status
}

func (status *backgroundStatus) beginRefresh() {
	status.mu.Lock()
	defer status.mu.Unlock()
	status.refresh = "Refreshing AWS credentials"
}

func (status *backgroundStatus) finishRefresh(roles []RoleWithAccount, err error) {
	status.mu.Lock()
	defer status.mu.Unlock()
	current := make(map[string]time.Time, len(roles))
	for _, role := range roles {
		current[role.Account.Label] = aws.ToTime(role.Role.Credentials.Expiration)
	}
	status.refresh = fmt.Sprintf("Updated %d/%d profiles at %s", len(roles), len(status.profiles), time.Now().Format("15:04:05"))
	if err != nil {
		status.refresh += " (refresh errors)"
	}
	for i := range status.profiles {
		profile := &status.profiles[i]
		if expiration, ok := current[profile.Label]; ok {
			profile.Expiration = expiration
			profile.Refresh = "Updated"
		} else {
			profile.Refresh = "Refresh failed"
		}
	}
}

func (status *backgroundStatus) lines() (string, []string) {
	status.mu.Lock()
	defer status.mu.Unlock()
	profiles := make([]string, 0, len(status.profiles))
	for _, profile := range status.profiles {
		line := fmt.Sprintf("%s · %s · AWS %s", profile.Label, profile.Refresh, profile.Connection)
		if !profile.Expiration.IsZero() {
			label := "expires"
			if !profile.Expiration.After(time.Now()) {
				label = "expired"
			}
			line += fmt.Sprintf(" · %s %s", label, profile.Expiration.Local().Format("Jan 2 15:04 MST"))
		}
		profiles = append(profiles, line)
		for _, cluster := range profile.Contexts {
			profiles = append(profiles, "    "+cluster.Name+" · "+cluster.Result)
		}
	}
	return status.refresh, profiles
}

func runConnectivityChecks(ctx context.Context, config Config, status *backgroundStatus) {
	// Keep the worker responsive and bound the number of simultaneous CLI invocations.
	awsExecutable, awsErr := findProbeExecutable("aws")
	kubectl, kubectlErr := findProbeExecutable("kubectl")
	var group sync.WaitGroup
	slots := make(chan struct{}, 4)
	schedule := func(probe func()) {
		group.Go(func() {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-slots }()
			probe()
		})
	}
	for i, account := range config.Accounts {
		schedule(func() {
			result := "CLI unavailable"
			if awsErr == nil {
				result = checkAWSConnection(ctx, awsExecutable, config.Region, account)
			}
			status.mu.Lock()
			status.profiles[i].Connection = result
			status.mu.Unlock()
		})
		for j, name := range account.KubernetesContexts {
			schedule(func() {
				result := "kubectl unavailable"
				if kubectlErr == nil {
					result = checkKubernetesConnection(ctx, kubectl, account.Label, name)
				}
				status.mu.Lock()
				status.profiles[i].Contexts[j].Result = result
				status.mu.Unlock()
			})
		}
	}
	group.Wait()
}

func resolveProbeExecutable(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("CLI path must be absolute")
	}
	return path, nil
}

var executeProbe = runProbe
var findProbeExecutable = resolveProbeExecutable

func checkAWSConnection(ctx context.Context, executable, region string, account Account) string {
	env, err := accountProbeEnvironment(account.Label)
	if err != nil {
		return "credentials unavailable"
	}
	args := []string{"sts", "get-caller-identity", "--profile=" + account.Label, "--output=json", "--no-cli-pager", "--no-cli-auto-prompt"}
	if region = normalizedRegionValue(region); region != "" {
		args = append(args, "--region="+region)
	}
	output, failure := executeProbe(ctx, executable, args, env)
	if failure != "" {
		return probeFailure(failure, false)
	}
	var identity struct{ Account string }
	if json.Unmarshal(output, &identity) != nil || identity.Account == "" {
		return "invalid CLI response"
	}
	if identity.Account != account.AccountNumber {
		return "account mismatch"
	}
	return "connected"
}

func accountProbeEnvironment(profile string) ([]string, error) {
	path, err := defaultAWSCredentialsPath()
	if err != nil {
		return nil, err
	}
	env := make([]string, 0)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
			"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_SHARED_CREDENTIALS_FILE",
			"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_EC2_METADATA_DISABLED", "AWS_MAX_ATTEMPTS",
			"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
			"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE":
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "AWS_PROFILE="+profile, "AWS_DEFAULT_PROFILE="+profile, "AWS_SHARED_CREDENTIALS_FILE="+path, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=1")
	return env, nil
}

func checkKubernetesConnection(ctx context.Context, executable, profile, name string) string {
	env, err := accountProbeEnvironment(profile)
	if err != nil {
		return "credentials unavailable"
	}
	_, failure := executeProbe(ctx, executable, []string{"--context=" + name, "--request-timeout=8s", "get", "--raw=/readyz"}, env)
	if failure == "" {
		return "Ready"
	}
	return probeFailure(failure, true)
}

func probeFailure(failure string, kubernetes bool) string {
	switch {
	case strings.Contains(failure, "context deadline exceeded"), strings.Contains(failure, "connection"),
		strings.Contains(failure, "unable to connect"), strings.Contains(failure, "no such host"),
		strings.Contains(failure, "certificate"), strings.Contains(failure, "i/o timeout"),
		strings.Contains(failure, "could not connect"):
		return "Unreachable"
	case strings.Contains(failure, "unauthorized"), strings.Contains(failure, "forbidden"),
		strings.Contains(failure, "expiredtoken"), strings.Contains(failure, "invalidclienttokenid"),
		strings.Contains(failure, "accessdenied"), strings.Contains(failure, "must be logged in"), strings.Contains(failure, "provide credentials"):
		return "Access denied"
	case kubernetes && (strings.Contains(failure, "internalerror") || strings.Contains(failure, "serviceunavailable") || strings.Contains(failure, "healthz check failed")):
		return "Not ready"
	case kubernetes && (strings.Contains(failure, "context was not found") || strings.Contains(failure, "no context exists") || strings.Contains(failure, "context does not exist")):
		return "Context unavailable"
	default:
		return "Check failed"
	}
}

func runProbe(parent context.Context, executable string, args, env []string) ([]byte, string) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = env
	cmd.SysProcAttr = backgroundSysProcAttr()
	cmd.WaitDelay = time.Second
	var output, diagnostics limitedProbeOutput
	cmd.Stdout, cmd.Stderr = &output, &diagnostics
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err().Error()
		}
		if diagnostics.Len() == 0 {
			return nil, "command failed"
		}
		return nil, strings.ToLower(diagnostics.String())
	}
	return output.Bytes(), ""
}

type limitedProbeOutput struct{ bytes.Buffer }

func (output *limitedProbeOutput) Write(data []byte) (int, error) {
	count := len(data)
	const maxOutput = 8192
	if remaining := maxOutput - output.Len(); remaining > 0 {
		_, _ = output.Buffer.Write(data[:min(count, remaining)])
	}
	return count, nil
}
