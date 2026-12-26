package sub

import (
	"crypto/rand"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/gfunc/subconvergo/config"
	genCore "github.com/gfunc/subconvergo/generator/core"
	genImpl "github.com/gfunc/subconvergo/generator/impl"
	proxyParser "github.com/gfunc/subconvergo/parser/proxy"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func randomB64URL32(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestVLESSEncryptionParamRoundTrip(t *testing.T) {
	encryption := "mlkem768x25519plus.native.1rtt." + randomB64URL32(t)
	pbk := randomB64URL32(t)
	uuid := "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
	link := "vless://" + uuid + "@example.com:443?type=tcp&security=reality&pbk=" + pbk +
		"&sni=example.com&fp=chrome&encryption=" + url.QueryEscape(encryption) + "#enc-node"

	p, err := proxyParser.ParseProxy(link)
	assert.NoError(t, err)
	if p == nil {
		return
	}

	s1 := toSingleString(t, p)
	assert.Contains(t, s1, "encryption=")
	u1, err := url.Parse(s1)
	require.NoError(t, err)
	assert.Equal(t, encryption, u1.Query().Get("encryption"))

	p2, err := proxyParser.ParseProxy(s1)
	assert.NoError(t, err)
	if p2 == nil {
		return
	}
	s2 := toSingleString(t, p2)
	u2, err := url.Parse(s2)
	require.NoError(t, err)
	assert.Equal(t, encryption, u2.Query().Get("encryption"))

	m := toClashMap(t, p2)
	assert.Equal(t, encryption, m["encryption"])
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)
}

func TestVLESSXHTTPURIToClashAndRoundTrip(t *testing.T) {
	uuid := "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
	link := "vless://" + uuid + "@example.com:443?type=xhttp&security=tls&sni=cdn.example.com&mode=stream-up&path=/api&host=cdn.example.com#xhttp-node"

	p, err := proxyParser.ParseProxy(link)
	assert.NoError(t, err)
	if p == nil {
		return
	}
	m := toClashMap(t, p)
	assert.Equal(t, "xhttp", m["network"])
	assert.NotContains(t, m, "grpc-opts")
	xhttpOpts, ok := m["xhttp-opts"].(map[string]interface{})
	assert.True(t, ok)
	if ok {
		assert.Equal(t, "stream-up", xhttpOpts["mode"])
		assert.Equal(t, "/api", xhttpOpts["path"])
		assert.Equal(t, "cdn.example.com", xhttpOpts["host"])
	}
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)

	s1 := toSingleString(t, p)
	u1, err := url.Parse(s1)
	require.NoError(t, err)
	assert.Equal(t, "xhttp", u1.Query().Get("type"))
	assert.Equal(t, "stream-up", u1.Query().Get("mode"))
	assert.Equal(t, "/api", u1.Query().Get("path"))
	assert.Equal(t, "cdn.example.com", u1.Query().Get("host"))

	p2, err := proxyParser.ParseProxy(s1)
	assert.NoError(t, err)
	if p2 == nil {
		return
	}
	m2 := toClashMap(t, p2)
	assert.NotContains(t, m2, "grpc-opts")
	xhttpOpts2, ok := m2["xhttp-opts"].(map[string]interface{})
	assert.True(t, ok)
	if ok {
		assert.Equal(t, xhttpOpts["mode"], xhttpOpts2["mode"])
		assert.Equal(t, xhttpOpts["path"], xhttpOpts2["path"])
		assert.Equal(t, xhttpOpts["host"], xhttpOpts2["host"])
	}
	_, err = adapter.ParseProxy(m2)
	assert.NoError(t, err)
}

func TestVLESSClashRichXHTTPOptsPreservedThroughGenerator(t *testing.T) {
	yamlInput := `
proxies:
  - name: vless-xhttp-rich
    type: vless
    server: example.com
    port: 443
    uuid: 6ba7b810-9dad-11d1-80b4-00c04fd430c8
    network: xhttp
    tls: true
    servername: example.com
    xhttp-opts:
      path: /rich
      host: rich.example.com
      mode: auto
      max-receive-buffer-per-stream: 2097152
      headers:
        X-Keep: original
      reuse-settings:
        max-concurrency: "16-32"
        h-keep-alive-period: 30
`
	content, err := ParseSubscription(yamlInput)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 1)
	p := content.Proxies[0]

	mp, ok := p.(*impl.MihomoProxy)
	require.True(t, ok)
	typedMixin, ok := mp.ProxyInterface.(core.ClashConvertableMixin)
	require.True(t, ok)
	typedMap, err := typedMixin.ToClashConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	typedXHTTP, ok := typedMap["xhttp-opts"].(map[string]interface{})
	assert.True(t, ok, "typed VLESSProxy.ToClashConfig must emit xhttp-opts")
	if ok {
		assert.Equal(t, 2097152, typedXHTTP["max-receive-buffer-per-stream"])
		reuse, ok := typedXHTTP["reuse-settings"].(map[string]interface{})
		assert.True(t, ok)
		if ok {
			assert.Equal(t, "16-32", reuse["max-concurrency"])
		}
	}

	clashGen := &genImpl.ClashGenerator{}
	out, err := clashGen.Generate([]core.ProxyInterface{p}, nil, nil, nil, genCore.GeneratorOptions{
		Base:         "proxies: []",
		ProxySetting: config.ProxySetting{},
	})
	require.NoError(t, err)

	var parsed struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(out), &parsed))
	require.Len(t, parsed.Proxies, 1)
	node := parsed.Proxies[0]
	assert.Equal(t, "xhttp", node["network"])
	xhttpOpts, ok := node["xhttp-opts"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, 2097152, xhttpOpts["max-receive-buffer-per-stream"])
	assert.Equal(t, "/rich", xhttpOpts["path"])
	assert.Equal(t, "rich.example.com", xhttpOpts["host"])
	headers, ok := xhttpOpts["headers"].(map[string]interface{})
	assert.True(t, ok)
	if ok {
		assert.Equal(t, "original", headers["X-Keep"])
	}
	reuse, ok := xhttpOpts["reuse-settings"].(map[string]interface{})
	assert.True(t, ok)
	if ok {
		assert.Equal(t, "16-32", reuse["max-concurrency"])
		assert.Equal(t, 30, reuse["h-keep-alive-period"])
	}
	_, err = adapter.ParseProxy(node)
	assert.NoError(t, err)
}
