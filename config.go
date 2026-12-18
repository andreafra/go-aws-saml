package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const configFileName = ".go-aws-saml.yml"

type Config struct {
	Region               string               `yaml:"region,omitempty"`
	Credentials          CredentialsConfig    `yaml:"credentials"`
	Accounts             []Account            `yaml:"accounts"`
	Browser              BrowserConfig        `yaml:"browser"`
	IAMAuthTokenRequests []IAMAuthTokenConfig `yaml:"iam-auth-token-requests,omitempty"`
	Background           BackgroundConfig     `yaml:"background,omitempty"`
	RefreshInterval      int                  `yaml:"refresh-in-seconds"`
}

type BackgroundConfig struct {
	Tray                     bool     `yaml:"tray,omitempty"`
	LegacyKubernetesContexts []string `yaml:"kubernetes-contexts,omitempty"`
}

type CredentialsConfig struct {
	KeychainID     string `yaml:"keychain-id,omitempty"`
	DefaultProfile string `yaml:"default,omitempty"`
	Username       string `yaml:"username"`
	Password       string `yaml:"password,omitempty"`
	TOTP           string `yaml:"totp,omitempty"`
}

type Account struct {
	KubernetesContexts []string `yaml:"kubernetes-contexts,omitempty"`
	Label              string   `yaml:"label"`
	IAMRole            string   `yaml:"iam-role"`
	SAMLProvider       string   `yaml:"saml-provider"`
	Env                string   `yaml:"env"`
	AccountNumber      string   `yaml:"account"`
}

type BrowserConfig struct {
	TrustedOrigins []string    `yaml:"trusted-origins,omitempty"`
	StartingURL    string      `yaml:"starting-url"`
	ExecutablePath string      `yaml:"executable-path,omitempty"`
	Headless       *bool       `yaml:"headless,omitempty"`
	Debug          bool        `yaml:"debug,omitempty"`
	Login          LoginConfig `yaml:"login"`
	TOTP           TOTPConfig  `yaml:"totp"`
}

type LoginConfig struct {
	WaitForSelector  string `yaml:"wait-for-selector"`
	UsernameSelector string `yaml:"username-selector"`
	PasswordSelector string `yaml:"password-selector"`
	SubmitSelector   string `yaml:"submit-selector"`
}

type TOTPConfig struct {
	WaitForSelector string `yaml:"wait-for-selector"`
	TOTPSelector    string `yaml:"totp-selector"`
	SubmitSelector  string `yaml:"submit-selector"`
}

type IAMAuthTokenConfig struct {
	Name         string `yaml:"name,omitempty"`
	UserID       string `yaml:"user-id,omitempty"`
	CacheName    string `yaml:"cache-name,omitempty"`
	Region       string `yaml:"region,omitempty"`
	IsServerless bool   `yaml:"is-serverless,omitempty"`
}

func defaultConfigPath() (string, error) {
	userHomeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("get user home directory: %w", err)
	}

	return filepath.Join(userHomeDir, configFileName), nil
}

func readConfigFile(path string) (Config, error) {
	configBytes, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config file %q: %w", path, err)
	}

	var config Config
	if err := yaml.Unmarshal(configBytes, &config); err != nil {
		return Config{}, fmt.Errorf("parse config file %q: invalid YAML or field type", path)
	}

	return config, nil
}

func loadConfigFile(path string, stdin io.Reader, stdout io.Writer) (Config, error) {
	config, err := readConfigFile(path)
	if err == nil {
		return config, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Config{}, err
	}

	config = defaultConfig()
	if err := writeConfigFile(path, config); err != nil {
		return Config{}, err
	}

	_, _ = fmt.Fprintf(stdout, "Created %s with default values.\n", path)
	if err := openConfigInEditor(path, stdin, stdout, os.Stderr); err != nil {
		return Config{}, err
	}

	return readConfigFile(path)
}

func writeConfigFile(path string, config Config) error {
	configBytes, err := yaml.Marshal(&config)
	if err != nil {
		return fmt.Errorf("serialize config file %q: %w", path, err)
	}

	lock, err := openFileLock(path+".lock", true)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := replacePrivateFile(path, configBytes); err != nil {
		return fmt.Errorf("write config file %q: %w", path, err)
	}

	return nil
}

func defaultConfig() Config {
	return Config{
		Region:          "eu-west-1",
		RefreshInterval: 3500,
		Credentials: CredentialsConfig{
			DefaultProfile: "sandbox",
			Username:       "your-username",
		},
		Accounts: []Account{
			{
				Label:         "sandbox",
				IAMRole:       "YourRole",
				SAMLProvider:  "YourProvider",
				Env:           "sandbox",
				AccountNumber: "123456789012",
			},
		},
		Browser: BrowserConfig{
			StartingURL:    "https://example.com/saml/login",
			ExecutablePath: "",
			Headless:       boolPtr(true),
			Debug:          false,
			Login: LoginConfig{
				WaitForSelector:  "#username",
				UsernameSelector: "#username",
				PasswordSelector: "#password",
				SubmitSelector:   "#submit-login",
			},
			TOTP: TOTPConfig{
				WaitForSelector: `//*[@id="otp"]`,
				TOTPSelector:    `//*[@id="otp"]`,
				SubmitSelector:  "#submit-dissms",
			},
		},
		IAMAuthTokenRequests: []IAMAuthTokenConfig{
			{
				Name:         "redis-primary",
				UserID:       "iam-user",
				CacheName:    "cache-name",
				Region:       "eu-west-1",
				IsServerless: true,
			},
		},
	}
}

var runEditor = func(editor string, path string, stdin io.Reader, stdout io.Writer, stderr io.Writer) error {
	args := strings.Fields(editor)
	if len(args) == 0 {
		return fmt.Errorf("empty editor command")
	}

	cmd := exec.Command(args[0], append(args[1:], path)...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("open editor %q for %q: %w", editor, path, err)
	}

	return nil
}

func openConfigInEditor(path string, stdin io.Reader, stdout io.Writer, stderr io.Writer) error {
	editor, err := resolveEditor()
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "Opening %s in %s\n", path, editor)
	return runEditor(editor, path, stdin, stdout, stderr)
}

func resolveEditor() (string, error) {
	for _, name := range []string{"VISUAL", "EDITOR"} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return value, nil
		}
	}

	if runtime.GOOS == "windows" {
		return "notepad.exe", nil
	}
	for _, candidate := range []string{"editor", "nano", "vim", "vi"} {
		if _, err := exec.LookPath(candidate); err == nil {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("no editor configured; set $VISUAL or $EDITOR")
}

func (c BrowserConfig) headlessEnabled() bool {
	return c.Headless == nil || *c.Headless
}

func boolPtr(value bool) *bool {
	return &value
}

func normalizedRegionValue(region string) string {
	return strings.TrimSpace(region)
}

func defaultRegionValue(config Config) string {
	return normalizedRegionValue(config.Region)
}

func validateRuntimeConfig(config Config) error {
	if config.RefreshInterval <= 0 || uint64(config.RefreshInterval) > uint64((1<<63-1)/time.Second) {
		return fmt.Errorf("refresh-in-seconds must be positive and representable")
	}
	if len(config.Accounts) == 0 {
		return fmt.Errorf("at least one account must be configured")
	}

	labels := make(map[string]struct{}, len(config.Accounts))
	for _, account := range config.Accounts {
		label := account.Label
		if !validProfileLabel(label) {
			return fmt.Errorf("invalid AWS profile label %q", label)
		}
		if _, exists := labels[label]; exists {
			return fmt.Errorf("account label %q is configured more than once", label)
		}
		labels[label] = struct{}{}
		for _, name := range account.KubernetesContexts {
			if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\x00\r\n") {
				return fmt.Errorf("account %q has an invalid Kubernetes context name", label)
			}
		}
	}
	if len(config.Background.LegacyKubernetesContexts) > 0 {
		return fmt.Errorf("move background.kubernetes-contexts to kubernetes-contexts under each AWS account")
	}

	defaultProfile := config.Credentials.DefaultProfile
	if defaultProfile == "" {
		return nil
	}

	if _, exists := labels[defaultProfile]; !exists {
		return fmt.Errorf("credentials.default %q does not match any configured account label", defaultProfile)
	}

	return nil
}

func saveDefaultProfile(path string, config Config) error {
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
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("invalid configuration in %s", path)
	}
	root := document.Content[0]
	section := mappingValue(root, "credentials")
	if section == nil {
		section = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMappingValue(root, "credentials", section)
	}
	if section.Kind != yaml.MappingNode {
		return fmt.Errorf("credentials must be a YAML mapping")
	}
	setMappingValue(section, "default", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: config.Credentials.DefaultProfile})
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("could not serialize updated settings")
	}
	return replacePrivateFile(path, updated)
}
