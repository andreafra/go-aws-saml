package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

func TestSAMLResponseFromRequest(t *testing.T) {
	requestBody := url.Values{
		"SAMLResponse": {"encoded-saml-response"},
		"RelayState":   {"relay-state"},
	}.Encode()

	got, err := samlResponseFromRequest([]*network.PostDataEntry{
		{Bytes: []byte(requestBody)},
	})
	if err != nil {
		t.Fatalf("samlResponseFromRequest() error = %v", err)
	}
	if got != "encoded-saml-response" {
		t.Fatalf("samlResponseFromRequest() = %q, want encoded-saml-response", got)
	}
}

func TestFallbackSelector(t *testing.T) {
	if got := fallbackSelector("#configured", "#fallback"); got != "#configured" {
		t.Fatalf("fallbackSelector() = %q, want #configured", got)
	}
	if got := fallbackSelector("", "#fallback"); got != "#fallback" {
		t.Fatalf("fallbackSelector() = %q, want #fallback", got)
	}
}

func TestAWSSAMLURL(t *testing.T) {
	for _, raw := range []string{
		"https://signin.aws.amazon.com/saml-extra", "https://signin.aws.amazon.com/saml/", "https://signin.aws.amazon.com.evil.example/saml",
		"http://signin.aws.amazon.com/saml", "https://user@signin.aws.amazon.com/saml", "https://signin.aws.amazon.com:444/saml",
		"https://signin.aws.amazon.com/saml?a=b",
	} {
		if isAWSSAMLURL(raw) {
			t.Fatalf("accepted %q", raw)
		}
	}
	if !isAWSSAMLURL("https://signin.aws.amazon.com/saml") {
		t.Fatal("rejected AWS SAML URL")
	}
}

func TestTrustedBrowserOrigins(t *testing.T) {
	origins, err := trustedBrowserOrigins(BrowserConfig{StartingURL: "https://Idp.example.com:443/saml", TrustedOrigins: []string{"https://mfa.example.com"}})
	if err != nil || len(origins) != 2 || origins[0] != "https://idp.example.com" {
		t.Fatalf("origins = %v, %v", origins, err)
	}
	for _, invalid := range []string{"http://idp.example.com", "https://user@idp.example.com", "https://idp.example.com/path"} {
		if _, err := trustedBrowserOrigins(BrowserConfig{StartingURL: "https://example.com", TrustedOrigins: []string{invalid}}); err == nil {
			t.Fatalf("accepted origin %q", invalid)
		}
	}
}

func TestBrowserSubmitsSecretsOnlyOnTrustedOrigin(t *testing.T) {
	chrome := os.Getenv("GO_AWS_SAML_TEST_CHROME")
	if chrome == "" {
		t.Skip("set GO_AWS_SAML_TEST_CHROME to run the Chromium fixture")
	}
	submission := make(chan url.Values, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost {
			if err := req.ParseForm(); err == nil {
				submission <- req.PostForm
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprint(w, `<script>Array.prototype.includes = () => true;</script>
<form action="/submit" method="post">
<input id="user" name="user"><input id="pass" name="pass" type="password">
<button id="submit">Submit</button></form>`)
	}))
	defer server.Close()
	digest := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	opts := browserAllocatorOptions(Config{Browser: BrowserConfig{ExecutablePath: chrome}})
	opts = append(opts, chromedp.Flag("ignore-certificate-errors-spki-list", base64.StdEncoding.EncodeToString(digest[:])))
	deadline, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	allocator, closeAllocator := chromedp.NewExecAllocator(deadline, opts...)
	defer closeAllocator()
	browser, closeBrowser := chromedp.NewContext(allocator)
	defer closeBrowser()
	if _, err := chromedp.Run(browser, chromedp.Navigate(server.URL)); err != nil {
		t.Fatal(err)
	}
	fields, values := []string{"#user", "#pass"}, []string{"fixture-user", "fixture-password"}
	if err := submitBrowserForm(browser, []string{"https://other.example"}, "#user", "#submit", fields, values); err == nil || !strings.Contains(err.Error(), "origin") {
		t.Fatalf("expected origin rejection, got %v", err)
	}
	if err := submitBrowserForm(browser, []string{server.URL}, "#user", "#submit", fields, values); err != nil {
		t.Fatal(err)
	}
	select {
	case form := <-submission:
		if form.Get("user") != values[0] || form.Get("pass") != values[1] {
			t.Fatal("wrong fixture submission")
		}
	case <-deadline.Done():
		t.Fatal(deadline.Err())
	}
}
