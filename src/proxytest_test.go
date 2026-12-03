package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"imuslab.com/zoraxy/mod/dynamicproxy"
	"imuslab.com/zoraxy/mod/dynamicproxy/loadbalance"
	"imuslab.com/zoraxy/mod/info/logger"
)

/*
	Test harness for the proxy rule handlers in package main.

	newProxyTestEnv gives a test its own rule folder and its own router
	(no listener is started), and puts the package globals the handlers
	read back the way they were when the test ends.
*/

func newProxyTestEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	oldConf, oldRouter, oldLB, oldLogger, oldLoaded := CONF_HTTP_PROXY, dynamicProxyRouter, loadBalancer, SystemWideLogger, proxyRulesLoaded.Load()
	t.Cleanup(func() {
		CONF_HTTP_PROXY, dynamicProxyRouter, loadBalancer, SystemWideLogger = oldConf, oldRouter, oldLB, oldLogger
		proxyRulesLoaded.Store(oldLoaded)
	})
	proxyRulesLoaded.Store(true)

	l, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	SystemWideLogger = l
	loadBalancer = loadbalance.NewLoadBalancer(&loadbalance.Options{Logger: l})
	router, err := dynamicproxy.NewDynamicProxy(dynamicproxy.RouterOption{
		LoadBalancer: loadBalancer,
		Logger:       l,
	})
	if err != nil {
		t.Fatal(err)
	}
	dynamicProxyRouter = router
	CONF_HTTP_PROXY = dir
	return dir
}

// testRule builds a host rule for domain that proxies to origin with the given auth method.
func testRule(domain string, origin string, method dynamicproxy.AuthMethod) *dynamicproxy.ProxyEndpoint {
	ep := dynamicproxy.GetDefaultProxyEndpoint()
	ep.ProxyType = dynamicproxy.ProxyTypeHost
	ep.RootOrMatchingDomain = domain
	ep.ActiveOrigins = []*loadbalance.Upstream{{OriginIpOrDomain: origin, Weight: 1}}
	ep.AuthenticationProvider.AuthMethod = method
	return &ep
}

// writeRuleFile writes the rule the way SaveReverseProxyConfig does, without touching the router.
func writeRuleFile(t *testing.T, dir string, ep *dynamicproxy.ProxyEndpoint) {
	t.Helper()
	js, err := json.MarshalIndent(ep, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	name := ep.RootOrMatchingDomain + ".config"
	if ep.ProxyType == dynamicproxy.ProxyTypeRoot {
		name = "root.config"
	}
	if err := os.WriteFile(filepath.Join(dir, name), js, 0644); err != nil {
		t.Fatal(err)
	}
}

// addRuleToRuntime prepares the rule and adds it to the router, as the web UI does.
func addRuleToRuntime(t *testing.T, ep *dynamicproxy.ProxyEndpoint) {
	t.Helper()
	ready, err := dynamicProxyRouter.PrepareProxyRoute(ep)
	if err != nil {
		t.Fatal(err)
	}
	if err := dynamicProxyRouter.AddProxyRouteToRuntime(ready); err != nil {
		t.Fatal(err)
	}
}

func runtimeAuthMethod(t *testing.T, domain string) dynamicproxy.AuthMethod {
	t.Helper()
	ep, err := dynamicProxyRouter.LoadProxy(domain)
	if err != nil {
		t.Fatalf("rule %s is not in the running router: %v", domain, err)
	}
	return ep.AuthenticationProvider.AuthMethod
}

func fileAuthMethod(t *testing.T, dir string, domain string) dynamicproxy.AuthMethod {
	t.Helper()
	js, err := os.ReadFile(filepath.Join(dir, domain+".config"))
	if err != nil {
		t.Fatal(err)
	}
	var ep dynamicproxy.ProxyEndpoint
	if err := json.Unmarshal(js, &ep); err != nil {
		t.Fatal(err)
	}
	return ep.AuthenticationProvider.AuthMethod
}
