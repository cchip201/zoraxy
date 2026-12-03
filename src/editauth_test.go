package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
)

/*
	A save from the rule edit screen must keep the rule's auth method.

	/api/proxy/edit read "authprovider" and treated an empty value as "0", so any
	request that did not carry the field (an edit form without the radio, a script,
	a plugin) wrote AuthMethodNone over a rule that used forward auth. The method
	changes only when the request names one.
*/

func postEdit(t *testing.T, form url.Values) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/proxy/edit", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	ReverseProxyHandleEditEndpoint(rec, req)
	return rec.Code, strings.TrimSpace(rec.Body.String())
}

func TestEditEndpointKeepsStoredAuthMethod(t *testing.T) {
	cases := []struct {
		name     string
		stored   dynamicproxy.AuthMethod
		posted   *string // nil = the form has no authprovider field at all
		want     dynamicproxy.AuthMethod
		wantFail bool
	}{
		{"ForwardAuthNoField", dynamicproxy.AuthMethodForward, nil, dynamicproxy.AuthMethodForward, false},
		{"ForwardAuthEmptyField", dynamicproxy.AuthMethodForward, strPtr(""), dynamicproxy.AuthMethodForward, false},
		{"ZorxAuthNoField", dynamicproxy.AuthMethodZorxAuth, nil, dynamicproxy.AuthMethodZorxAuth, false},
		{"BasicNoField", dynamicproxy.AuthMethodBasic, nil, dynamicproxy.AuthMethodBasic, false},
		{"NoneNoField", dynamicproxy.AuthMethodNone, nil, dynamicproxy.AuthMethodNone, false},
		{"ChangeToNone", dynamicproxy.AuthMethodForward, strPtr("0"), dynamicproxy.AuthMethodNone, false},
		{"ChangeToForward", dynamicproxy.AuthMethodNone, strPtr("2"), dynamicproxy.AuthMethodForward, false},
		{"ChangeToZorxAuth", dynamicproxy.AuthMethodForward, strPtr("4"), dynamicproxy.AuthMethodZorxAuth, false},
		{"SameValue", dynamicproxy.AuthMethodForward, strPtr("2"), dynamicproxy.AuthMethodForward, false},
		{"NotANumberIsRefused", dynamicproxy.AuthMethodForward, strPtr("abc"), dynamicproxy.AuthMethodForward, true},
		{"OutOfRangeIsRefused", dynamicproxy.AuthMethodForward, strPtr("9"), dynamicproxy.AuthMethodForward, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := newProxyTestEnv(t)
			rule := testRule("app.example.net", "127.0.0.1:19001", c.stored)
			writeRuleFile(t, dir, rule)
			addRuleToRuntime(t, rule)

			// An unrelated setting changes in the same save, as in the edit screen.
			form := url.Values{"rootname": {"app.example.net"}, "rate": {"true"}, "ratenum": {"100"}}
			if c.posted != nil {
				form.Set("authprovider", *c.posted)
			}
			_, body := postEdit(t, form)
			failed := strings.Contains(body, "error")
			if failed != c.wantFail {
				t.Fatalf("response %q: failed=%v, want failed=%v", body, failed, c.wantFail)
			}

			if got := runtimeAuthMethod(t, "app.example.net"); got != c.want {
				t.Fatalf("running rule: auth method %d, want %d", got, c.want)
			}
			if !c.wantFail {
				if got := fileAuthMethod(t, dir, "app.example.net"); got != c.want {
					t.Fatalf("saved file: auth method %d, want %d", got, c.want)
				}
				ep, _ := dynamicProxyRouter.LoadProxy("app.example.net")
				if !ep.RequireRateLimit || ep.RateLimit != 100 {
					t.Fatalf("the unrelated setting was not saved: rate limit %v/%d", ep.RequireRateLimit, ep.RateLimit)
				}
			}
		})
	}
}

func strPtr(s string) *string { return &s }
