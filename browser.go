package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/xlzd/gotp"
)

const (
	awsLoginSAMLPageURL = "https://signin.aws.amazon.com/saml"
	browserTimeout      = 30 * time.Second
)

func authenticateWithBrowser(parent context.Context, config Config) (string, error) {
	origins, err := trustedBrowserOrigins(config.Browser)
	if err != nil {
		return "", err
	}
	secrets, err := resolveRefreshSecrets(parent, config.Credentials)
	if err != nil {
		return "", err
	}
	seed := strings.ToUpper(strings.TrimSpace(secrets.TOTP))
	if !gotp.IsSecretValid(seed) {
		return "", fmt.Errorf("invalid IdP TOTP seed")
	}
	deadline, stop := context.WithTimeout(parent, browserTimeout)
	defer stop()
	assertion := make(chan string, 1)
	allocator, closeAllocator := chromedp.NewExecAllocator(deadline, browserAllocatorOptions(config)...)
	defer closeAllocator()
	browser, closeBrowser := chromedp.NewContext(allocator, chromedp.WithListener(func(event any) {
		request, ok := event.(*network.EventRequestWillBeSent)
		if !ok || request.Request == nil || request.Request.Method != "POST" || !isAWSSAMLURL(request.Request.URL) {
			return
		}
		if response, err := samlResponseFromRequest(request.Request.PostDataEntries); err == nil {
			select {
			case assertion <- response:
			default:
			}
		}
	}))
	defer closeBrowser()

	if _, err := chromedp.Run(browser, chromedp.Navigate(config.Browser.StartingURL)); err != nil {
		return "", browserStageError(deadline, "open IdP")
	}
	login := config.Browser.Login
	if err := submitBrowserForm(browser, origins, login.WaitForSelector, login.SubmitSelector,
		[]string{login.UsernameSelector, login.PasswordSelector}, []string{config.Credentials.Username, secrets.Password}); err != nil {
		return "", fmt.Errorf("IdP login: %w", err)
	}
	totp := config.Browser.TOTP
	wait := fallbackSelector(totp.WaitForSelector, totp.TOTPSelector)
	if _, err := chromedp.Run(browser, chromedp.WaitVisible(wait)); err != nil {
		return "", browserStageError(deadline, "find IdP TOTP form")
	}
	if err := submitBrowserForm(browser, origins, "", totp.SubmitSelector,
		[]string{totp.TOTPSelector}, []string{gotp.NewDefaultTOTP(seed).Now()}); err != nil {
		return "", fmt.Errorf("IdP TOTP: %w", err)
	}
	select {
	case response := <-assertion:
		return response, nil
	case <-deadline.Done():
		return "", browserStageError(deadline, "wait for AWS SAML response")
	}
}

func browserStageError(ctx context.Context, stage string) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", stage, ctx.Err())
	}
	return fmt.Errorf("%s failed; check the browser and IdP settings", stage)
}

func browserAllocatorOptions(config Config) []chromedp.ExecAllocatorOption {
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	if !config.Browser.headlessEnabled() {
		opts = append(opts, chromedp.VisibleWindow)
	}
	// Keep Chromium sandboxing enabled, including when started by an elevated user.
	opts = append(opts, chromedp.Flag("no-sandbox", false))
	if config.Browser.ExecutablePath != "" {
		opts = append(opts, chromedp.ExecPath(config.Browser.ExecutablePath))
	}
	return opts
}

func trustedBrowserOrigins(config BrowserConfig) ([]string, error) {
	start, err := url.Parse(config.StartingURL)
	if err != nil || httpsOrigin(start) == "" {
		return nil, fmt.Errorf("browser.starting-url must be an HTTPS URL without user info")
	}
	origins := []string{httpsOrigin(start)}
	for _, entry := range config.TrustedOrigins {
		parsed, err := url.Parse(entry)
		if err != nil || httpsOrigin(parsed) == "" || (parsed.Path != "" && parsed.Path != "/") ||
			parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
			return nil, fmt.Errorf("browser.trusted-origins entries must be HTTPS origins")
		}
		origins = append(origins, httpsOrigin(parsed))
	}
	return origins, nil
}

func httpsOrigin(parsed *url.URL) string {
	if parsed == nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" {
		return ""
	}
	host := strings.ToLower(parsed.Host)
	if parsed.Port() == "443" {
		host = strings.TrimSuffix(host, ":443")
	}
	return "https://" + host
}

func isAWSSAMLURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return httpsOrigin(parsed)+parsed.EscapedPath() == awsLoginSAMLPageURL &&
		parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == ""
}

func submitBrowserForm(ctx context.Context, origins []string, wait, submit string, fields, values []string) error {
	if wait != "" {
		if _, err := chromedp.Run(ctx, chromedp.WaitVisible(wait)); err != nil {
			return browserStageError(ctx, "find IdP form")
		}
	}
	arguments, err := json.Marshal([]any{origins, submit, fields, values, awsLoginSAMLPageURL})
	if err != nil {
		return fmt.Errorf("could not prepare IdP form")
	}
	// Resolve the fields, verify the live document origin, and fill the form in one
	// browser task so a navigation cannot swap pages between the check and input.
	expression := "(" + guardedFormScript + ")(..." + string(arguments) + ")"
	status, err := chromedp.Run(ctx, func(ctx context.Context, target *chromedp.Target) (string, error) {
		tree, err := cdp.Call(ctx, target, page.GetFrameTree, cdp.Empty{})
		if err != nil {
			return "", err
		}
		if tree.FrameTree == nil || tree.FrameTree.Frame == nil {
			return "", fmt.Errorf("browser document unavailable")
		}
		frame := tree.FrameTree.Frame
		if !slices.Contains(origins, frame.SecurityOrigin) {
			return "origin", nil
		}
		world, err := cdp.Call(ctx, target, page.CreateIsolatedWorld, page.CreateIsolatedWorldParams{
			FrameID: frame.ID, WorldName: "go-aws-saml",
		})
		if err != nil {
			return "", err
		}
		if world.ExecutionContextID == 0 {
			return "", fmt.Errorf("browser execution context unavailable")
		}
		return chromedp.Evaluate[string](expression, func(options *runtime.EvaluateParams) {
			options.ContextID = world.ExecutionContextID
		})(ctx, target)
	})
	if err != nil {
		return browserStageError(ctx, "submit IdP form")
	}
	switch status {
	case "ok":
		return nil
	case "origin":
		return fmt.Errorf("page origin is outside browser.trusted-origins")
	case "destination":
		return fmt.Errorf("form submission requires a configured HTTPS origin and POST")
	default:
		return fmt.Errorf("could not locate configured IdP fields")
	}
}

const guardedFormScript = `(origins, submitSelector, fieldSelectors, values, samlURL) => {
 if (!origins.includes(location.origin)) return "origin";
 const find = (selector) => {
  if (!selector) return null;
  try {
   if (/^\s*(\/|\.\/|\()/.test(selector)) {
    return document.evaluate(selector, document, null, XPathResult.FIRST_ORDERED_NODE_TYPE, null).singleNodeValue;
   }
   return document.querySelector(selector);
  } catch {
   return null;
  }
 };
 const submit = find(submitSelector);
 const fields = fieldSelectors.map(find);
 if (!submit || fields.some(field => !(field instanceof HTMLInputElement))) return "fields";
 const allowsSubmission = () => {
  const forms = [...new Set([submit.form, ...fields.map(field => field.form)].filter(Boolean))];
  return forms.every(form => {
   const overrides = submit.form === form;
   const action = overrides && submit.hasAttribute("formaction") ? submit.formAction : form.action;
   const method = overrides && submit.hasAttribute("formmethod") ? submit.formMethod : form.method;
   const endpoint = new URL(action, location.href);
   return method.toLowerCase() === "post" &&
    (origins.includes(endpoint.origin) || endpoint.href === samlURL);
  });
 };
 if (!allowsSubmission()) return "destination";
 const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
 fields.forEach((field, index) => {
  setValue.call(field, values[index]);
  field.dispatchEvent(new Event("input", {bubbles: true}));
  field.dispatchEvent(new Event("change", {bubbles: true}));
 });
 if (!allowsSubmission()) return "destination";
 submit.click();
 return "ok";
}`

func fallbackSelector(selector, fallback string) string {
	if selector != "" {
		return selector
	}
	return fallback
}

func samlResponseFromRequest(entries []*network.PostDataEntry) (string, error) {
	var body strings.Builder
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		if body.Len()+len(entry.Bytes) > 1024*1024 {
			return "", fmt.Errorf("invalid SAML POST body")
		}
		body.Write(entry.Bytes)
	}
	parsed, err := url.ParseQuery(body.String())
	if err != nil || len(parsed["SAMLResponse"]) != 1 || parsed.Get("SAMLResponse") == "" {
		return "", fmt.Errorf("SAML POST must contain exactly one nonempty assertion")
	}
	return parsed.Get("SAMLResponse"), nil
}
