# go-aws-saml

This is a program that automates the process of assuming AWS roles using SAML authentication.

As you know, the AWS CLI does not support SAML authentication out of the box.
In fact, it's rather tedious to do this manually.

This program provides a simple way to assume AWS roles using SAML authentication.

## Usage

On first run, if the following file is missing, `go-aws-saml` creates it with
default values and opens it in your editor:

```
~/.go-aws-saml.yml
```

```yaml
refresh-in-seconds: 3500 # a little less than the default AWS session duration
region: eu-west-1 # optional; default AWS region for role assumption and signing

credentials:
  default: <the account label to write as the AWS default profile>
  username: <your company username>

accounts:
  - label: <your account label - call this whatever you want>
    iam-role: <your iam role>
    saml-provider: <your saml provider>
    env: <the environment name - call this whatever you want>
    account: <your AWS account number>
    kubernetes-contexts:
      - development # optional kubeconfig context checked with this account profile

background:
  tray: false # Windows only

browser:
  starting-url: <HTTPS URL that starts the login flow>
  trusted-origins: [] # add any other HTTPS origin that hosts a login or TOTP form
  executable-path: "" # optional; path to the browser binary, useful on WSL
  headless: true # optional; set to false to display the browser window
  debug: false # optional; set to true to enable debug logs
  login:
    wait-for-selector: <the selector that waits for the login page to load>
    username-selector: "#username" # the username input field
    password-selector: "#password" # the password input field
    submit-selector: "#submit-login" # the login button
  totp:
    wait-for-selector: //*[@id="otp"] # optional; defaults to totp-selector when omitted
    totp-selector: //*[@id="otp"] # the 2FA input field - you can also use XPath
    submit-selector: "#submit-dissms" # the 2FA submit button

iam-auth-token-requests:
  - name: redis-primary
    user-id: iam-user
    cache-name: cache-name
    region: eu-west-1 # optional; defaults to top-level region
    is-serverless: true # optional; adds ResourceType=ServerlessCache
  - name: redis-secondary
    user-id: iam-user-2
    cache-name: cache-name-2
```

Use this command to store the IdP password and TOTP **seed** in your system keychain.

```bash
go-aws-saml --set-secrets
```

The command uses Windows Credential Manager, macOS Keychain, or Linux Secret
Service. Run it again to rotate the two values. On Linux, run in a user session
with a Secret Service provider such as GNOME Keyring or a compatible KWallet.
Headless Linux and WSL need a D-Bus session and a running, accessible provider.

If an existing config contains `credentials.password` or `credentials.totp`,
interactive startup offers to migrate them. You can also run
`go-aws-saml --migrate-secrets`. The app removes those YAML entries after it
verifies the keychain entry. A failed migration leaves the YAML intact. An
existing copy or backup of the old config may still contain the original values.

Each refresh writes the successful profiles to `~/.aws/credentials` (or
`AWS_SHARED_CREDENTIALS_FILE` when set). Failed and unrelated profiles are
preserved. The app keeps the previous `[default]` credentials if the selected
account fails to refresh. Existing `credentials.bak` files from older versions
can contain previous credentials.

The account whose label matches `credentials.default` is also written to the
`[default]` profile in `~/.aws/credentials`.

To change the default profile from the configured accounts:

```bash
go-aws-saml --select-default
```

This updates `credentials.default` in `~/.go-aws-saml.yml`.

In the interactive tenant selector:

- `Up` / `Down` moves the selection
- `Space` / `Enter` sets the selected tenant as default
- `u` opens a second picker for configured IAM auth token requests, then builds the token for the highlighted tenant and selected request
- `q` quits
- `d` starts the refresh loop in the background and returns control to the shell

Starting `go-aws-saml` while a background worker is running opens its log view.
Press `p` to open the tenant menu for default profile selection and IAM token
generation. In the tenant menu, `d` returns to the log view. In the log view,
`d` or `Ctrl+C` detaches and leaves the worker running. Press `q` in the log
view or tenant menu to stop the worker and close the view.

Run `go-aws-saml --stop-background` to stop the worker. On Windows, enabling
`background.tray` adds an icon in the notification area after the next background
launch. Its menu shows the last refresh, each profile's refresh status and
known expiry, AWS CLI connectivity, and Kubernetes API readiness. Use **Refresh
now**, **Check connections**, or **Quit** from the icon. AWS checks use AWS CLI
v2. Set `kubernetes-contexts` under each AWS account (for example, `prod-eks`
under the `prod` account and `test-eks` under the `test` account). Each
`kubectl` check uses the account label as `AWS_PROFILE` and appears beneath
that account in the tray. If the context's kubeconfig exec plugin pins an
AWS profile, use the same profile as the account. Move any existing
`background.kubernetes-contexts` list into the corresponding account entries.
The checks run after each refresh attempt and on demand.

You can also generate a signed URL directly:

```bash
go-aws-saml --sign-url 'https://cache.example.com/?Action=connect&User=iam-user'
```

On WSL, use a Chromium build running inside WSL. Set
`browser.executable-path` if it is outside Chromium's standard installation
paths. For Windows Chrome, run the Windows build of go-aws-saml so the
browser and application can share a local DevTools pipe.
