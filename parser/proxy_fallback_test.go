package parser

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gfunc/subconvergo/fetcher"
)

// deadProxy is an address nothing listens on: any connection attempt is
// refused, which is what a broken upstream proxy looks like to the fetcher.
const deadProxy = "socks5://127.0.0.1:1"

func TestShouldRetryDirect(t *testing.T) {
	transportErr := errors.New("socks connect: general SOCKS server failure")
	statusErr := &fetcher.HTTPStatusError{URL: "https://example.com", StatusCode: 403, Status: "403 Forbidden"}

	cases := []struct {
		name  string
		proxy string
		err   error
		want  bool
	}{
		{"proxy configured, transport failure", deadProxy, transportErr, true},
		{"proxy configured, system proxy", "SYSTEM", transportErr, true},
		{"proxy configured, server answered", deadProxy, statusErr, false},
		{"no proxy configured", "", transportErr, false},
		{"proxy disabled", "NONE", transportErr, false},
		{"proxy disabled lowercase", "none", transportErr, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldRetryDirect(tc.proxy, tc.err); got != tc.want {
				t.Fatalf("shouldRetryDirect(%q, %v) = %v, want %v", tc.proxy, tc.err, got, tc.want)
			}
		})
	}
}

// TestFetchSubscriptionRetriesDirectWhenProxyFails pins the behaviour the
// operator asked for: a broken upstream proxy must not silently drop the
// subscription source.
func TestFetchSubscriptionRetriesDirectWhenProxyFails(t *testing.T) {
	body := "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp#node\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}))
	defer srv.Close()

	// The global override carries the allowed hosts the test server needs and
	// a dead proxy, so the first attempt fails on the proxy path only.
	fetcher.SetGlobal(fetcher.New(
		fetcher.DefaultLimits(),
		fetcher.WithAllowedHosts("127.0.0.1", "::1"),
		fetcher.WithProxy(deadProxy),
	))
	t.Cleanup(func() { fetcher.SetGlobal(nil) })

	sp := &SubParser{Index: 0, URL: srv.URL, Proxy: deadProxy}
	got, err := sp.fetchSubscription()
	if err != nil {
		t.Fatalf("fetchSubscription() error = %v, want the source to survive a dead proxy", err)
	}
	if !strings.Contains(got, "vless://") {
		t.Fatalf("fetchSubscription() = %q, want the subscription body", got)
	}
}

// TestFetchSubscriptionKeepsStatusError proves the fallback does not mask a
// server-side answer: a 403 through the proxy stays a failure.
func TestFetchSubscriptionKeepsStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	fetcher.SetGlobal(fetcher.New(
		fetcher.DefaultLimits(),
		fetcher.WithAllowedHosts("127.0.0.1", "::1"),
	))
	t.Cleanup(func() { fetcher.SetGlobal(nil) })

	sp := &SubParser{Index: 0, URL: srv.URL, Proxy: deadProxy}
	_, err := sp.fetchSubscription()
	if err == nil {
		t.Fatal("fetchSubscription() error = nil, want an error")
	}
	var statusErr *fetcher.HTTPStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("fetchSubscription() error = %v, want *fetcher.HTTPStatusError", err)
	}
	if statusErr.StatusCode != http.StatusForbidden {
		t.Fatalf("status code = %d, want %d", statusErr.StatusCode, http.StatusForbidden)
	}
}
