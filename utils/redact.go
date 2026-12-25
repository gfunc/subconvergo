package utils

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gfunc/subconvergo/fetcher"
)

// Log redaction.
//
// Logs must never carry credential-bearing material: subscription/config URLs
// embed access tokens (in the query, the path, or the userinfo), and request
// headers carry Authorization values. Every log line that mentions a URL or
// request headers goes through the helpers below so redaction lives in one
// place instead of per-call-site string surgery.

// URLHash returns fetcher.URLHash.
func URLHash(raw string) string { return fetcher.URLHash(raw) }

// RedactURL returns fetcher.RedactURL.
func RedactURL(raw string) string { return fetcher.RedactURL(raw) }

// RedactURLOrPath redacts p when it looks like a URL and otherwise returns it
// unchanged: local file paths carry no credentials and stay useful in logs.
func RedactURLOrPath(p string) string {
	if strings.Contains(p, "://") {
		return RedactURL(p)
	}
	return p
}

// HeaderSummary renders the allowlisted request headers for logging. Only
// User-Agent is on the allowlist; everything else (Authorization, Cookie,
// tokens echoed by clients) stays out of the logs.
func HeaderSummary(h http.Header) string {
	return "ua=" + strconv.Quote(h.Get("User-Agent"))
}
