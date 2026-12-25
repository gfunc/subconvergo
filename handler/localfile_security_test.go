package handler

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gfunc/subconvergo/cache"
	"github.com/gfunc/subconvergo/config"
)

const (
	fileSubMarker       = "FILE-SUB-MARKER-7701"
	remoteRulesetMarker = "REMOTECFG-RULESET-MARKER-7702"
	remoteImportMarker  = "REMOTEINI-IMPORT-MARKER-7703"
	localImportGroup    = "LOCAL-IMPORT-GROUP-7704"
)

func writeMarkerSubscription(t *testing.T, marker string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sub.txt")
	if err := os.WriteFile(path, markerSubscription(marker), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func markerSubscription(marker string) []byte {
	return []byte(base64.StdEncoding.EncodeToString([]byte("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#" + marker)))
}

func writeProfile(t *testing.T, root, name, body string) {
	t.Helper()
	path := filepath.Join(root, "profiles", name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func localFileSecrets(t *testing.T, markers ...string) []string {
	t.Helper()
	if data, err := os.ReadFile("/etc/hostname"); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		markers = append(markers, strings.TrimSpace(string(data)))
	}
	return markers
}

func TestSub_APIModeRejectsFileURL(t *testing.T) {
	setupSubTestEnv(t) // sets APIMode=true
	h := NewSubHandler()
	path := writeMarkerSubscription(t, fileSubMarker)

	w := doSub(h, "/sub?target=clash&url="+url.QueryEscape("file://"+path))

	if w.Code == http.StatusOK {
		t.Fatalf("file:// subscription URL must be refused in api_mode, got 200")
	}
	if strings.Contains(w.Body.String(), fileSubMarker) {
		t.Fatalf("local file content leaked into response:\n%s", w.Body.String())
	}
}

func TestSub_APIModeRejectsPlainLocalPath(t *testing.T) {
	setupSubTestEnv(t) // sets APIMode=true
	h := NewSubHandler()
	path := writeMarkerSubscription(t, fileSubMarker)

	// Bare absolute path: os.Stat succeeds and routes to os.ReadFile.
	w := doSub(h, "/sub?target=clash&url="+url.QueryEscape(path))

	if w.Code == http.StatusOK {
		t.Fatalf("plain local path subscription must be refused in api_mode, got 200")
	}
	if strings.Contains(w.Body.String(), fileSubMarker) {
		t.Fatalf("local file content leaked into response:\n%s", w.Body.String())
	}
}

func TestGetProfile_NonAPIModeServerLocalSourceLoads(t *testing.T) {
	setupSubTestEnv(t)
	config.Global.Common.APIMode = false
	config.Global.Common.APIAccessToken = "global-token"
	h := NewSubHandler()
	path := writeMarkerSubscription(t, fileSubMarker)

	dir := t.TempDir()
	writeProfile(t, dir, "local.ini", "[Profile]\ntarget=clash\nurl=file://"+path+"\n")
	config.Global.Common.BasePath = dir

	w := doGetProfile(h, "/getprofile?name=local&token=global-token")

	if w.Code != http.StatusOK {
		t.Fatalf("non-API mode must allow a profile's local subscription file, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), fileSubMarker) {
		t.Fatalf("local subscription node missing from output:\n%s", w.Body.String())
	}
}

func TestSub_ClientLocalURLRejectedInBothModes(t *testing.T) {
	setupSubTestEnv(t)
	h := NewSubHandler()
	absPath := writeMarkerSubscription(t, fileSubMarker)
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("resources", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("resources", "nodes.txt"), markerSubscription(fileSubMarker), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct{ name, url string }{
		{"file url to /etc/hostname", "file:///etc/hostname"},
		{"file url to a file under the working directory", "file://resources/nodes.txt"},
		{"file url to an absolute file", "file://" + absPath},
		{"bare absolute path", absPath},
	}
	for _, apiMode := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("api_mode=%t/%s", apiMode, tc.name), func(t *testing.T) {
				config.Global.Common.APIMode = apiMode
				w := doSub(h, "/sub?target=clash&url="+url.QueryEscape(tc.url))

				if w.Code != http.StatusBadRequest {
					t.Errorf("got %d, want 400:\n%s", w.Code, w.Body.String())
				}
				for _, secret := range localFileSecrets(t, fileSubMarker) {
					if strings.Contains(w.Body.String(), secret) {
						t.Errorf("content of a local file reached the response: %q", secret)
					}
				}
			})
		}
	}
}

func TestSub_RemoteConfigCannotReadLocalRuleset(t *testing.T) {
	setupSubTestEnv(t)
	allowLoopbackFetch(t)
	config.Global.Rulesets.Enabled = true
	h := NewSubHandler()

	// Local marker ruleset file that a remote external config must never read.
	markerFile := filepath.Join(t.TempDir(), "marker_rules.list")
	if err := os.WriteFile(markerFile, []byte("DOMAIN-SUFFIX,"+remoteRulesetMarker+".invalid,Auto\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Attacker-hosted external config pointing a ruleset at the local file.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "rulesets:\n  enabled: true\n  rulesets:\n    - group: Auto\n      ruleset: "+markerFile+"\n")
	}))
	defer srv.Close()

	rawURL := "/sub?target=clash" +
		"&url=" + url.QueryEscape("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#plainnode") +
		"&config=" + url.QueryEscape(srv.URL)
	w := doSub(h, rawURL)

	if w.Code != http.StatusOK {
		t.Fatalf("subscription itself must still succeed, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), remoteRulesetMarker) {
		t.Fatalf("remote external config read a local ruleset file:\n%s", w.Body.String())
	}
}

func TestSub_RemoteINIImportRejected(t *testing.T) {
	setupSubTestEnv(t)
	allowLoopbackFetch(t)
	config.Global.Rulesets.Enabled = true
	h := NewSubHandler()

	// Local marker file; a remote INI config's !!import: must never read it.
	importFile := filepath.Join(t.TempDir(), "imported.ini")
	if err := os.WriteFile(importFile, []byte("Auto,[]DOMAIN-SUFFIX,"+remoteImportMarker+".invalid\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Attacker-hosted INI external config importing the local file.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "[rulesets]\nenabled=true\nruleset=!!import:"+importFile+"\n")
	}))
	defer srv.Close()

	rawURL := "/sub?target=clash" +
		"&url=" + url.QueryEscape("ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#plainnode") +
		"&config=" + url.QueryEscape(srv.URL)
	w := doSub(h, rawURL)

	if w.Code != http.StatusOK {
		t.Fatalf("subscription itself must still succeed, got %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), remoteImportMarker) {
		t.Fatalf("remote INI external config imported a local file:\n%s", w.Body.String())
	}
}

// TestLoadExternalConfig_LocalINIImportAllowed pins the trusted path: a local
// (admin-controlled) INI config keeps !!import: for files under base_path.
func TestLoadExternalConfig_LocalINIImportAllowed(t *testing.T) {
	saveGlobal(t)
	cache.Init(t.TempDir())
	h := NewSubHandler()

	dir := t.TempDir()
	config.Global.Common.BasePath = dir

	if err := os.WriteFile(filepath.Join(dir, "imported.ini"),
		[]byte(localImportGroup+"`select`[]DIRECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ext.ini"),
		[]byte("[proxy_groups]\ncustom_proxy_group=!!import:imported.ini\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ecfg, err := h.loadExternalConfig("ext.ini", true)
	if err != nil {
		t.Fatalf("local config load failed: %v", err)
	}
	// The INI branch reports parsed groups via the top-level CustomGroups
	// field; Merge() folds them into ProxyGroups.CustomProxyGroups.
	for _, g := range ecfg.CustomGroups {
		if g.Name == localImportGroup {
			return
		}
	}
	t.Fatalf("imported group %q missing from local external config: %#v", localImportGroup, ecfg.CustomGroups)
}

func TestLoadExternalConfig_OutsideRootsRefused(t *testing.T) {
	saveGlobal(t)
	cache.Init(t.TempDir())
	h := NewSubHandler()

	dir := t.TempDir()
	config.Global.Common.BasePath = dir
	outside := filepath.Join(filepath.Dir(dir), "ext.ini")
	if err := os.WriteFile(outside, []byte("[proxy_groups]\ncustom_proxy_group=Auto`select`.*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(outside) })

	for _, path := range []string{outside, "../" + filepath.Base(dir) + "/../ext.ini"} {
		if cfg, err := h.loadExternalConfig(path, true); err == nil {
			t.Errorf("config %s outside the base directories loaded: %#v", path, cfg.CustomGroups)
		}
	}
}
