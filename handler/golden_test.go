package handler

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gfunc/subconvergo/cache"
	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/fetcher"
	"github.com/gfunc/subconvergo/generator/core"
	_ "github.com/gfunc/subconvergo/generator/impl"
	"github.com/gin-gonic/gin"
)

const (
	goldenTreeDir = "../testdata/golden/tree"
	goldenOutDir  = "../testdata/golden/out"

	goldenProfileToken = "GOLDEN-PROFILE-TOKEN-ONE"
	goldenGlobalToken  = "GOLDEN-GLOBAL-TOKEN"
	goldenSubURL       = "http://subs.golden.test/nodes"
	goldenConfigURL    = "http://configs.golden.test/config.ini"
)

var goldenRemoteFiles = map[string]string{
	"subs.golden.test/nodes":         "remote/nodes.b64",
	"configs.golden.test/config.ini": "remote/config.ini",
}

var goldenProfiles = []struct {
	name  string
	token string
}{
	{"golden", goldenProfileToken},
	{"globaltoken", goldenGlobalToken},
}

type goldenEnv struct {
	h      *SubHandler
	remote *goldenRemote
	outDir string
}

func loadGoldenEnv(t *testing.T) *goldenEnv {
	t.Helper()
	savedGlobal := config.Global
	outDir, err := filepath.Abs(goldenOutDir)
	if err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{"API_MODE", "MANAGED_PREFIX", "API_TOKEN", "PORT"} {
		t.Setenv(key, "")
	}

	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(goldenTreeDir)); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)

	gin.SetMode(gin.TestMode)
	if _, err := config.LoadConfig("pref.toml"); err != nil {
		t.Fatalf("loading the golden pref.toml: %v", err)
	}
	t.Cleanup(func() { config.Global = savedGlobal })
	cache.Init(config.GetBasePath())

	remote := newGoldenRemote(t)
	fetcher.SetGlobal(fetcher.New(fetcher.DefaultLimits(), fetcher.WithDialContext(remote.dial)))
	t.Cleanup(func() { fetcher.SetGlobal(nil) })

	return &goldenEnv{h: NewSubHandler(), remote: remote, outDir: outDir}
}

type goldenRemote struct {
	addr    string
	srv     *httptest.Server
	mu      sync.Mutex
	refused []string
}

func newGoldenRemote(t *testing.T) *goldenRemote {
	t.Helper()
	r := &goldenRemote{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		file, ok := goldenRemoteFiles[req.Host+req.URL.Path]
		if !ok {
			http.NotFound(w, req)
			return
		}
		data, err := os.ReadFile(file)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(data)
	}))
	r.addr = r.srv.Listener.Addr().String()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *goldenRemote) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	served := false
	for remote := range goldenRemoteFiles {
		served = served || strings.HasPrefix(remote, host+"/")
	}
	if !served {
		r.mu.Lock()
		r.refused = append(r.refused, addr)
		r.mu.Unlock()
		return nil, fmt.Errorf("golden: no stand-in for %s", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, r.addr)
}

func (r *goldenRemote) refusedAddrs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.refused...)
}

type goldenResult struct {
	status int
	ctype  string
	body   []byte
}

type goldenCase struct {
	name    string
	rawURL  string
	profile bool
}

func (e *goldenEnv) request(c goldenCase) goldenResult {
	w := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(w)
	ginCtx.Request = httptest.NewRequest(http.MethodGet, c.rawURL, nil)
	if c.profile {
		e.h.HandleGetProfile(ginCtx)
	} else {
		e.h.HandleSub(ginCtx)
	}
	return goldenResult{status: w.Code, ctype: w.Header().Get("Content-Type"), body: w.Body.Bytes()}
}

func goldenCases() []goldenCase {
	targets := core.GeneratorNames()
	var cases []goldenCase
	for _, p := range goldenProfiles {
		for _, target := range targets {
			cases = append(cases, goldenCase{
				name:    fmt.Sprintf("getprofile-%s-%s", p.name, target),
				rawURL:  fmt.Sprintf("/getprofile?name=%s&token=%s&target=%s", p.name, p.token, target),
				profile: true,
			})
		}
	}
	for _, target := range []string{"clash", "surge"} {
		cases = append(cases, goldenCase{
			name:   "sub-" + target,
			rawURL: "/sub?target=" + target + "&url=" + url.QueryEscape(goldenSubURL) + "&config=" + url.QueryEscape(goldenConfigURL),
		})
	}
	return cases
}

func writeGolden(t *testing.T, path string, got goldenResult) {
	t.Helper()
	if got.status != http.StatusOK {
		t.Fatalf("refusing to record a %d response as golden output:\n%s", got.status, got.body)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	head := fmt.Appendf(nil, "status: %d\ncontent-type: %s\n\n", got.status, got.ctype)
	if err := os.WriteFile(path, append(head, got.body...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readGolden(t *testing.T, path string) goldenResult {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading golden file: %v\nrerun with UPDATE_GOLDEN=1 to write it", err)
	}
	head, body, ok := strings.Cut(string(data), "\n\n")
	if !ok {
		t.Fatalf("golden file %s has no header separator", path)
	}
	lines := strings.Split(head, "\n")
	if len(lines) != 2 {
		t.Fatalf("golden file %s must hold a status line and a Content-Type line", path)
	}
	status, err := strconv.Atoi(strings.TrimPrefix(lines[0], "status: "))
	if err != nil {
		t.Fatalf("golden file %s has a bad status line %q", path, lines[0])
	}
	return goldenResult{status: status, ctype: strings.TrimPrefix(lines[1], "content-type: "), body: []byte(body)}
}

func describeBodyDiff(want, got []byte) string {
	wantLines, gotLines := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
	for i := 0; i < len(wantLines) || i < len(gotLines); i++ {
		var a, b string
		if i < len(wantLines) {
			a = wantLines[i]
		}
		if i < len(gotLines) {
			b = gotLines[i]
		}
		if a != b {
			return fmt.Sprintf("golden %d bytes, got %d bytes, first difference at line %d: golden %q, got %q",
				len(want), len(got), i+1, a, b)
		}
	}
	return fmt.Sprintf("golden %d bytes, got %d bytes, same lines", len(want), len(got))
}

func TestGolden_Output(t *testing.T) {
	env := loadGoldenEnv(t)
	cases := goldenCases()
	recorded, err := filepath.Glob(filepath.Join(env.outDir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(recorded) != len(cases) {
		t.Fatalf("testdata/golden/out holds %d files for %d cases; a registered target without a file fails below, so a target lost its registration", len(recorded), len(cases))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := env.request(c)
			path := filepath.Join(env.outDir, c.name)
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				writeGolden(t, path, got)
				return
			}
			want := readGolden(t, path)
			if want.status != got.status || want.ctype != got.ctype || !bytes.Equal(want.body, got.body) {
				t.Fatalf("%s\n  status:       golden %d, got %d\n  content-type: golden %q, got %q\n  body:         %s\nrerun with UPDATE_GOLDEN=1 to rewrite testdata/golden/out",
					c.name, want.status, got.status, want.ctype, got.ctype, describeBodyDiff(want.body, got.body))
			}
		})
	}
}

func TestGolden_Deterministic(t *testing.T) {
	env := loadGoldenEnv(t)
	for _, c := range goldenCases() {
		first, second := env.request(c), env.request(c)
		if first.status != second.status || first.ctype != second.ctype || !bytes.Equal(first.body, second.body) {
			t.Errorf("%s: two runs in one process differ: %s", c.name, describeBodyDiff(first.body, second.body))
		}
	}
}

func TestGolden_UnknownRemoteIsRefused(t *testing.T) {
	env := loadGoldenEnv(t)
	config.Global.Common.EnableInsert = false

	w := doSub(env.h, "/sub?target=clash&url="+url.QueryEscape("http://unknown.golden.test/nodes"))

	if w.Code == http.StatusOK {
		t.Fatalf("an unknown remote URL must not produce a profile, got 200:\n%s", w.Body.String())
	}
	if got := env.remote.refusedAddrs(); !slices.Contains(got, "unknown.golden.test:80") {
		t.Fatalf("the unknown remote URL did not stop at the dial seam; refused=%v", got)
	}
}
