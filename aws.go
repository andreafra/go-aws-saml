package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type RoleWithAccount struct {
	Account Account
	Role    *sts.AssumeRoleWithSAMLOutput
}

type samlRoleAssumer interface {
	AssumeRoleWithSAML(context.Context, *sts.AssumeRoleWithSAMLInput, ...func(*sts.Options)) (*sts.AssumeRoleWithSAMLOutput, error)
}

func assumeRoles(ctx context.Context, region string, accounts []Account, assertion string) ([]RoleWithAccount, error) {
	options := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithCredentialsProvider(aws.AnonymousCredentials{}),
		awsconfig.WithHTTPClient(awshttp.NewBuildableClient()),
	}
	if region = normalizedRegionValue(region); region != "" {
		options = append(options, awsconfig.WithRegion(region))
	}
	config, err := awsconfig.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return nil, fmt.Errorf("could not load AWS configuration for STS")
	}
	if config.Region == "" {
		return nil, fmt.Errorf("AWS region is not configured in %s or the AWS shared configuration", configFileName)
	}
	transport, ok := config.HTTPClient.(*awshttp.BuildableClient)
	if !ok {
		return nil, fmt.Errorf("could not initialize the AWS STS transport")
	}
	stsClient := sts.NewFromConfig(config, func(options *sts.Options) {
		options.HTTPClient = &http.Client{
			Transport:     transport.GetTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		// Client options are applied after environment and profile endpoint resolution.
		options.BaseEndpoint = nil
		options.EndpointResolver = nil
		options.ClientLogMode = 0
	})
	return assumeConfiguredRoles(ctx, stsClient, accounts, assertion)
}

func assumeConfiguredRoles(ctx context.Context, client samlRoleAssumer, accounts []Account, assertion string) ([]RoleWithAccount, error) {
	roles := make([]RoleWithAccount, 0, len(accounts))
	var failures []error
	for _, account := range accounts {
		if ctx.Err() != nil {
			return roles, errors.Join(append(failures, ctx.Err())...)
		}
		roleCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		role, err := assumeRole(roleCtx, client, account, assertion)
		cancel()
		if err != nil {
			failures = append(failures, err)
			continue
		}
		roles = append(roles, RoleWithAccount{Account: account, Role: role})
	}
	return roles, errors.Join(failures...)
}

func assumeRole(ctx context.Context, client samlRoleAssumer, account Account, assertion string) (*sts.AssumeRoleWithSAMLOutput, error) {
	role, err := client.AssumeRoleWithSAML(ctx, &sts.AssumeRoleWithSAMLInput{
		RoleArn:       aws.String(fmt.Sprintf("arn:aws:iam::%s:role/%s", account.AccountNumber, account.IAMRole)),
		PrincipalArn:  aws.String(fmt.Sprintf("arn:aws:iam::%s:saml-provider/%s", account.AccountNumber, account.SAMLProvider)),
		SAMLAssertion: aws.String(assertion),
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: STS request: %w", account.Label, ctx.Err())
		}
		var serviceError interface{ ErrorCode() string }
		if errors.As(err, &serviceError) && safeStatusCode(serviceError.ErrorCode()) {
			return nil, fmt.Errorf("%s: STS rejected the request (%s)", account.Label, serviceError.ErrorCode())
		}
		return nil, fmt.Errorf("%s: STS request failed", account.Label)
	}
	if role == nil || !completeCredentials(role.Credentials) {
		return nil, fmt.Errorf("%s: STS returned incomplete or expired credentials", account.Label)
	}
	return role, nil
}

func safeStatusCode(code string) bool {
	if code == "" || len(code) > 80 {
		return false
	}
	for _, char := range code {
		if !(char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_') {
			return false
		}
	}
	return true
}
