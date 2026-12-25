package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gin-gonic/gin"
)

const clientFileMarker = "CLIENT-FILE-MARKER-8801"

func doGetProfile(h *SubHandler, rawURL string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, rawURL, nil)
	h.HandleGetProfile(c)
	return w
}

func goldenProfileURL(name string) string {
	return "/getprofile?name=" + name + "&token=" + goldenGlobalToken
}

func writeLocalConfig(t *testing.T, path string) string {
	t.Helper()
	const group = "GOLDEN-LOCAL-CONFIG-GROUP"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[proxy_groups]\ncustom_proxy_group="+group+"`select`.*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return group
}

func TestGetProfile_ClientLocalURLNotServed(t *testing.T) {
	env := loadGoldenEnv(t)
	absPath := writeMarkerSubscription(t, clientFileMarker)

	for _, tc := range []struct{ name, url string }{
		{"file url to /etc/hostname", "file:///etc/hostname"},
		{"file url to an absolute file", "file://" + absPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawURL := "/getprofile?name=golden&token=" + goldenProfileToken + "&target=clash&url=" + url.QueryEscape(tc.url)
			w := doGetProfile(env.h, rawURL)

			if w.Code != http.StatusOK {
				t.Fatalf("the profile must still be served, got %d: %s", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), "GOLDEN-NODE-ONE") {
				t.Fatalf("the profile's own local source no longer loads:\n%s", w.Body.String())
			}
			for _, secret := range localFileSecrets(t, clientFileMarker) {
				if strings.Contains(w.Body.String(), secret) {
					t.Fatalf("a client-named file was served with the profile, %q found in:\n%s", secret, w.Body.String())
				}
			}
		})
	}
}

func TestSub_ClientLocalConfigNotLoaded(t *testing.T) {
	env := loadGoldenEnv(t)
	absPath := filepath.Join(t.TempDir(), "client.ini")
	group := writeLocalConfig(t, absPath)
	writeLocalConfig(t, filepath.Join("resources", "client.ini"))
	writeLocalConfig(t, filepath.Join(config.GetBasePath(), "config", "client.ini"))

	for _, tc := range []struct{ name, path string }{
		{"/etc/passwd", "/etc/passwd"},
		{"an absolute marker config", absPath},
		{"a marker config under the working directory", "resources/client.ini"},
		{"a marker config under base_path/config", "client.ini"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawURL := "/sub?target=clash&url=" + url.QueryEscape(goldenSubURL) + "&config=" + url.QueryEscape(tc.path)
			w := doSub(env.h, rawURL)

			if w.Code != http.StatusOK {
				t.Fatalf("the subscription must still be served, got %d: %s", w.Code, w.Body.String())
			}
			for _, loaded := range []string{group, "root:x:0:0"} {
				if strings.Contains(w.Body.String(), loaded) {
					t.Fatalf("config=%s loaded a local file, %q found in:\n%s", tc.path, loaded, w.Body.String())
				}
			}
		})
	}
}

func TestGetProfile_ClientLocalConfigNotLoaded(t *testing.T) {
	env := loadGoldenEnv(t)
	absPath := filepath.Join(t.TempDir(), "client.ini")
	group := writeLocalConfig(t, absPath)
	writeLocalConfig(t, filepath.Join("resources", "client.ini"))

	for _, tc := range []struct{ name, profile, token, config string }{
		{"an absolute path", "golden", goldenProfileToken, absPath},
		{"a path under the working directory", "golden", goldenProfileToken, "resources/client.ini"},
		{"an absolute path", "globaltoken", goldenGlobalToken, absPath},
		{"a path under the working directory", "globaltoken", goldenGlobalToken, "resources/client.ini"},
	} {
		t.Run(tc.profile+"/"+tc.name, func(t *testing.T) {
			rawURL := "/getprofile?name=" + tc.profile + "&token=" + tc.token + "&target=clash&config=" + url.QueryEscape(tc.config)
			w := doGetProfile(env.h, rawURL)

			if w.Code != http.StatusOK {
				t.Fatalf("the profile must still be served, got %d: %s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), group) {
				t.Fatalf("a query-string config=%s loaded a local file, %q found in:\n%s", tc.config, group, w.Body.String())
			}
		})
	}
}

func TestGetProfile_ProfileLocalConfigConfined(t *testing.T) {
	env := loadGoldenEnv(t)
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	absPath := filepath.Join(t.TempDir(), "marker.ini")
	group := writeLocalConfig(t, absPath)
	writeLocalConfig(t, filepath.Join(root, "..", "marker.ini"))
	if err := os.Symlink(absPath, filepath.Join(root, "link.ini")); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, profile, config string }{
		{"absolute path", "absconfig", absPath},
		{"parent traversal", "traverseconfig", "../marker.ini"},
		{"symlink escape", "symlinkconfig", "link.ini"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeProfile(t, root, tc.profile+".ini", "[Profile]\ntarget=clash\nurl="+goldenSubURL+"\nconfig="+tc.config+"\n")
			w := doGetProfile(env.h, goldenProfileURL(tc.profile))

			if w.Code != http.StatusOK {
				t.Fatalf("the profile must still be served, got %d: %s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), group) {
				t.Fatalf("config=%s read a local file outside the base directories:\n%s", tc.config, w.Body.String())
			}
		})
	}
}

func TestGetProfile_NonProfileNameRefused(t *testing.T) {
	env := loadGoldenEnv(t)

	for _, tc := range []struct{ name, profile string }{
		{"a node file", "resources/nodes.yaml"},
		{"the pref file through ..", "../pref.toml"},
		{"the pref file through a dot path", "./pref.toml"},
		{"a path that leaves profiles/", "profiles/../pref.toml"},
		{"a profile path without .ini", "profiles/golden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := doGetProfile(env.h, "/getprofile?name="+url.QueryEscape(tc.profile)+"&token=wrong")

			if w.Code != http.StatusNotFound && w.Code != http.StatusForbidden {
				t.Errorf("got %d, want 404 or 403:\n%s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "GOLDEN-") || strings.Contains(w.Body.String(), "Reason") {
				t.Errorf("the reply for name=%s carries file content or error detail: %q", tc.profile, w.Body.String())
			}
		})
	}
}

func TestGetProfile_EmptyNameInListIsInvalid(t *testing.T) {
	env := loadGoldenEnv(t)

	w := doGetProfile(env.h, "/getprofile?name=|golden&token=wrong")

	if w.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want 400 for a name that is not a missing profile:\n%s", w.Code, w.Body.String())
	}
}

func TestGetProfile_ParseFailureDetailNotEchoed(t *testing.T) {
	env := loadGoldenEnv(t)
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	writeProfile(t, root, "broken.ini", "[Profile]\ntarget=clash\nGOLDEN-BROKEN-PROFILE-CANARY\n")

	for _, token := range []string{"wrong", goldenGlobalToken} {
		w := doGetProfile(env.h, "/getprofile?name=broken&token="+token)

		if w.Code != http.StatusInternalServerError {
			t.Errorf("token=%s: got %d, want 500:\n%s", token, w.Code, w.Body.String())
		}
		if got := w.Body.String(); got != "Load profile failed!" {
			t.Errorf("token=%s: the reply must be the fixed failure string, got %q", token, got)
		}
	}
}

func TestSub_ParseFailureBodyOmitsURLToken(t *testing.T) {
	env := loadGoldenEnv(t)
	config.Global.Advanced.SkipFailedLinks = false
	const secret = "GOLDEN-SECRET-TOKEN"

	for _, tc := range []struct{ name, remote string }{
		{"an unknown host", "http://unknown.golden.test/nodes"},
		{"an upstream 404", goldenSubURL + "/missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := doSub(env.h, "/sub?target=clash&url="+url.QueryEscape(tc.remote+"?token="+secret))

			if w.Code != http.StatusBadRequest {
				t.Fatalf("got %d, want 400:\n%s", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), "Failed to parse subscription") {
				t.Fatalf("expected the parse failure reply, got %q", w.Body.String())
			}
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("the token inside url= reached the response body: %q", w.Body.String())
			}
		})
	}
}
