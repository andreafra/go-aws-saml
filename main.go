package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

var (
	loadConfigFileFn                 = loadConfigFile
	readExistingConfigFn             = readConfigFile
	saveDefaultProfileFn             = saveDefaultProfile
	selectDefaultProfileFn           = selectDefaultProfile
	authenticateWithBrowserFn        = authenticateWithBrowser
	assumeRolesFn                    = assumeRoles
	writeRolesToAWSCredentialsFileFn = writeRolesToAWSCredentialsFile
	startBackgroundProcessFn         = startBackgroundProcess
	reattachBackgroundSessionFn      = reattachBackgroundSession
	runManagedBackgroundSessionFn    = runManagedBackgroundSession
	signSelectedTenantURLFn          = signSelectedTenantURL
	buildIAMAuthTokenFn              = buildIAMAuthToken
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	flags := flag.NewFlagSet("go-aws-saml", flag.ContinueOnError)
	flags.SetOutput(stdout)

	selectDefault := flags.Bool("select-default", false, "choose the account written as the AWS default profile")
	backgroundRun := flags.Bool("background-run", false, "")
	stopBackground := flags.Bool("stop-background", false, "stop the running background refresh")
	migrateSecrets := flags.Bool("migrate-secrets", false, "move plaintext IdP secrets to the system keychain")
	setSecrets := flags.Bool("set-secrets", false, "enter or rotate IdP secrets in the system keychain")
	signURL := flags.String("sign-url", "", "generate a SigV4-signed URL using the selected tenant credentials")
	signService := flags.String("sign-service", "elasticache", "AWS service name to use for SigV4 signing")
	signRegion := flags.String("sign-region", "", "AWS region to use for SigV4 signing; defaults to the selected profile region")
	signMethod := flags.String("sign-method", http.MethodGet, "HTTP method to use for SigV4 signing")
	signExpires := flags.Int("sign-expires", defaultSignURLExpiresSeconds, "expiration for the signed URL in seconds")
	if err := flags.Parse(args); err != nil {
		return err
	}

	if *stopBackground {
		return stopBackgroundSession(stdout)
	}
	if *migrateSecrets && *setSecrets {
		return fmt.Errorf("choose either --migrate-secrets or --set-secrets")
	}

	configPath, err := defaultConfigPath()
	if err != nil {
		return err
	}

	if *migrateSecrets {
		return storeIdPSecrets(configPath, stdin, stdout, false)
	}
	load := loadConfigFileFn
	if *backgroundRun || *signURL != "" {
		load = func(path string, _ io.Reader, _ io.Writer) (Config, error) { return readExistingConfigFn(path) }
	}
	config, err := load(configPath, stdin, stdout)
	if err != nil {
		return err
	}

	if *setSecrets {
		return storeIdPSecrets(configPath, stdin, stdout, true)
	}

	if *selectDefault {
		result, err := selectDefaultProfileFn(stdin, stdout, &config)
		if err != nil {
			return err
		}
		if !result.changed {
			return nil
		}
		if err := saveDefaultProfileFn(configPath, config); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "Saved %s with credentials.default = %q\n", configPath, config.Credentials.DefaultProfile)
		return nil
	}

	if *signURL != "" {
		signedURL, err := signSelectedTenantURLFn(config, *signURL, *signService, *signRegion, *signMethod, *signExpires)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(stdout, signedURL)
		return nil
	}

	if !*backgroundRun {
		offerSecretMigration(configPath, &config, stdin, os.Stderr, false)
	}
	if err := validateRuntimeConfig(config); err != nil {
		return err
	}

	setRuntimeDebugLogging(config.Browser.Debug)

	if *backgroundRun {
		return runManagedBackgroundSessionFn(stdin, stdout, configPath, &config)
	}

	if attached, err := reattachBackgroundSessionFn(stdin, stdout, configPath); err != nil {
		return err
	} else if attached {
		return nil
	}

	return runRefreshLoop(stdin, stdout, configPath, &config)
}

func runRefreshLoop(stdin io.Reader, stdout io.Writer, configPath string, config *Config) error {
	backgroundRequested, quitRequested, err := refreshCredentialsWithSAML(stdin, stdout, configPath, config, true)
	if quitRequested {
		return err
	}
	if err != nil {
		fmt.Fprintln(stdout, err)
	}
	if backgroundRequested {
		if err := startBackgroundProcessFn(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Background refresh started.")
		return nil
	}
	ticker := time.NewTicker(time.Duration(config.RefreshInterval) * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		_, _, err := refreshCredentialsWithSAML(stdin, stdout, configPath, config, false)
		if err != nil {
			fmt.Fprintln(stdout, err)
		}
		ticker.Reset(time.Duration(config.RefreshInterval) * time.Second)
	}
	return nil
}

func refreshCredentialsWithSAML(stdin io.Reader, stdout io.Writer, configPath string, config *Config, promptForDefault bool) (bool, bool, error) {
	runtimeDebugLogln("Refreshing credentials...")

	backgroundRequested := false
	quitRequested := false
	if promptForDefault {
		result, err := selectDefaultProfileFn(stdin, stdout, config)
		if err != nil {
			return false, true, err
		}
		if result.changed {
			if err := saveDefaultProfileFn(configPath, *config); err != nil {
				return false, true, err
			}
			_, _ = fmt.Fprintf(stdout, "Saved %s with credentials.default = %q\n", configPath, config.Credentials.DefaultProfile)
		}
		backgroundRequested = result.background
		quitRequested = result.quit
	}

	if backgroundRequested || quitRequested {
		return backgroundRequested, quitRequested, nil
	}
	_, err := performCredentialRefresh(context.Background(), configPath, *config)
	return false, false, err
}

func performCredentialRefresh(ctx context.Context, configPath string, config Config) ([]RoleWithAccount, error) {
	// Keep runtime options stable while allowing credential migration and rotation.
	if latest, err := readConfigFile(configPath); err == nil {
		config.Credentials = latest.Credentials
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	assertion, err := authenticateWithBrowserFn(ctx, config)
	if err != nil {
		return nil, err
	}
	roles, failures := assumeRolesFn(ctx, config.Region, config.Accounts, assertion)
	if len(roles) == 0 || ctx.Err() != nil {
		return nil, errors.Join(failures, ctx.Err())
	}
	if err := writeRolesToAWSCredentialsFileFn(roles, config.Credentials.DefaultProfile); err != nil {
		return nil, errors.Join(failures, err)
	}
	if failures != nil && config.Credentials.DefaultProfile != "" {
		defaultUpdated := false
		for _, role := range roles {
			if role.Account.Label == config.Credentials.DefaultProfile {
				defaultUpdated = true
			}
		}
		if !defaultUpdated {
			failures = errors.Join(failures, fmt.Errorf("default profile was retained"))
		}
	}
	return roles, failures
}
