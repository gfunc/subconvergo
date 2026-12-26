package sub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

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

func generateNaiveTestCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(20261226),
		Subject:               pkix.Name{CommonName: "subconvergo-naive-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func toClashMap(t *testing.T, p interface{}) map[string]interface{} {
	t.Helper()
	mixin, ok := p.(core.ClashConvertableMixin)
	if !assert.True(t, ok, "expected ClashConvertableMixin, got %T", p) {
		return nil
	}
	m, err := mixin.ToClashConfig(&config.ProxySetting{})
	if assert.NoError(t, err) {
		return m
	}
	return nil
}

func toSingleString(t *testing.T, p interface{}) string {
	t.Helper()
	mixin, ok := p.(core.SingleConvertableMixin)
	if !assert.True(t, ok, "expected SingleConvertableMixin, got %T", p) {
		return ""
	}
	s, err := mixin.ToSingleConfig(&config.ProxySetting{})
	if assert.NoError(t, err) {
		return s
	}
	return ""
}

func TestNaiveURIParsingAndRoundTrip(t *testing.T) {
	cases := []struct {
		name         string
		link         string
		wantProtocol string
		wantPort     int
		check        func(t *testing.T, m map[string]interface{}, s string)
	}{
		{
			name:         "full https link",
			link:         "naive+https://user:p%3Ass%2Bword@example.com?udp=1&udp-over-tcp=true&udp-over-tcp-version=2&sni=cdn.example.com&insecure-concurrency=3#My%20Naive",
			wantProtocol: "https",
			wantPort:     443,
			check: func(t *testing.T, m map[string]interface{}, s string) {
				assert.Equal(t, "user", m["username"])
				assert.Equal(t, "p:ss+word", m["password"])
				assert.Equal(t, true, m["udp"])
				assert.Equal(t, true, m["udp-over-tcp"])
				assert.Equal(t, 2, m["udp-over-tcp-version"])
				assert.Equal(t, "cdn.example.com", m["sni"])
				assert.Equal(t, 3, m["insecure-concurrency"])
				assert.True(t, strings.HasPrefix(s, "naive+https://"))
			},
		},
		{
			name:         "quic with colonless userinfo as password",
			link:         "naive+quic://user@quic.example.com:8443",
			wantProtocol: "quic",
			wantPort:     8443,
			check: func(t *testing.T, m map[string]interface{}, s string) {
				assert.Equal(t, "user", m["password"])
				assert.NotContains(t, m, "username")
				assert.True(t, strings.HasPrefix(s, "naive+quic://"))
			},
		},
		{
			name:         "password-only userinfo",
			link:         "naive+https://:onlypass@pass.example.com",
			wantProtocol: "https",
			wantPort:     443,
			check: func(t *testing.T, m map[string]interface{}, s string) {
				assert.Equal(t, "onlypass", m["password"])
				assert.NotContains(t, m, "username")
				assert.True(t, strings.HasPrefix(s, "naive+https://"))
			},
		},
		{
			name:         "ipv6 with plus and at in password",
			link:         "naive+https://u:p+a%40ss@[2001:db8::1]:8443#v6",
			wantProtocol: "https",
			wantPort:     8443,
			check: func(t *testing.T, m map[string]interface{}, s string) {
				assert.Equal(t, "2001:db8::1", m["server"])
				assert.Equal(t, "u", m["username"])
				assert.Equal(t, "p+a@ss", m["password"])
				assert.Contains(t, s, "[2001:db8::1]:8443")
			},
		},
		{
			name:         "cleartext http",
			link:         "naive+http://u:p@http.example.com:8080#http-node",
			wantProtocol: "http",
			wantPort:     8080,
			check: func(t *testing.T, m map[string]interface{}, s string) {
				assert.True(t, strings.HasPrefix(s, "naive+http://"))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := proxyParser.ParseProxy(tc.link)
			assert.NoError(t, err)
			if p == nil {
				return
			}
			assert.Equal(t, "naive", p.GetType())
			m := toClashMap(t, p)
			assert.Equal(t, "naive", m["type"])
			assert.Equal(t, tc.wantProtocol, m["protocol"])
			assert.Equal(t, tc.wantPort, m["port"])
			assert.NotContains(t, m, "skip-cert-verify")
			assert.NotContains(t, m, "tls13")
			tc.check(t, m, toSingleString(t, p))
			_, err = adapter.ParseProxy(m)
			assert.NoError(t, err)

			s1 := toSingleString(t, p)
			p2, err := proxyParser.ParseProxy(s1)
			assert.NoError(t, err)
			if p2 == nil {
				return
			}
			s2 := toSingleString(t, p2)
			p3, err := proxyParser.ParseProxy(s2)
			assert.NoError(t, err)
			if p3 == nil {
				return
			}
			s3 := toSingleString(t, p3)
			assert.Equal(t, s2, s3, "second and third ToSingleConfig must be identical")

			m2 := toClashMap(t, p2)
			m3 := toClashMap(t, p3)
			assert.Equal(t, s1, s2, "link must be stable from first to second round trip")
			for _, k := range []string{"username", "password", "sni", "udp", "udp-over-tcp", "udp-over-tcp-version", "insecure-concurrency"} {
				assert.Equal(t, m[k], m2[k], "field %s must match original after first round trip", k)
				assert.Equal(t, m[k], m3[k], "field %s must match original after second round trip", k)
			}
		})
	}
}

func TestNaiveURIQueryExtrasRoundTrip(t *testing.T) {
	echConfig := base64.StdEncoding.EncodeToString([]byte{0x01, 0xfb, 0xff, 0x02, 0x03, 0xee, 0x44, 0x7f})
	q := url.Values{}
	q.Set("ech", echConfig)
	q.Set("extra-headers", "X-A: one\nX-B: two")
	q.Set("idle-timeout", "120")
	q.Set("tunnel-timeout", "300")
	link := "naive+https://u:p@ech.example.com:443?" + q.Encode() + "#ech-node"

	p, err := proxyParser.ParseProxy(link)
	assert.NoError(t, err)
	if p == nil {
		return
	}
	m := toClashMap(t, p)
	assert.Equal(t, 120, m["idle-timeout"])
	assert.Equal(t, 300, m["tunnel-timeout"])
	echOpts, ok := m["ech-opts"].(map[string]interface{})
	assert.True(t, ok)
	if ok {
		assert.Equal(t, true, echOpts["enable"])
		assert.Equal(t, echConfig, echOpts["config"])
	}
	assert.Equal(t, "X-A: one\r\nX-B: two", m["extra-headers"])
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)

	s1 := toSingleString(t, p)
	p2, err := proxyParser.ParseProxy(s1)
	assert.NoError(t, err)
	if p2 == nil {
		return
	}
	m2 := toClashMap(t, p2)
	assert.Equal(t, m["ech-opts"], m2["ech-opts"])
	assert.Equal(t, m["extra-headers"], m2["extra-headers"])
	assert.Equal(t, 120, m2["idle-timeout"])
	assert.Equal(t, 300, m2["tunnel-timeout"])
}

func TestNaiveClashFidelitySanitizationAndSingbox(t *testing.T) {
	caPEM := generateNaiveTestCAPEM(t)
	yamlInput := `proxies:
  - name: "naive-full"
    type: naive
    server: proxy.example.com
    port: 443
    username: alice
    password: secret
    protocol: https
    sni: cdn.example.com
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
    insecure-concurrency: 2
    idle-timeout: 120
    tunnel-timeout: 300
    extra-headers: "X-A: 1\r\nX-B: 2\x00\x07\r\nX-C: 3"
    ech-opts:
      enable: true
      query-server-name: ech.example.com
    ca: |
` + indentPEM(caPEM, "      ")

	content, err := ParseSubscription(yamlInput)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 1)
	p := content.Proxies[0]

	mp, ok := p.(*impl.MihomoProxy)
	require.True(t, ok, "expected *impl.MihomoProxy, got %T", p)
	rawEH, _ := mp.Options["extra-headers"].(string)
	assert.NotContains(t, rawEH, "\r")
	assert.NotContains(t, rawEH, "\x00")
	assert.NotContains(t, rawEH, "\x07")
	assert.Contains(t, rawEH, "\n")

	scv := true
	clashGen := &genImpl.ClashGenerator{}
	out, err := clashGen.Generate([]core.ProxyInterface{p}, nil, nil, nil, genCore.GeneratorOptions{
		Base:         "proxies: []\nproxy-groups: []\nrules: []",
		ProxySetting: config.ProxySetting{SCV: &scv},
	})
	assert.NoError(t, err)

	var parsed struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(out), &parsed))
	require.Len(t, parsed.Proxies, 1)
	node := parsed.Proxies[0]
	assert.Equal(t, "naive", node["type"])
	assert.NotContains(t, node, "skip-cert-verify")
	assert.NotContains(t, node, "tls13")
	assert.Equal(t, 2, node["udp-over-tcp-version"])
	assert.Equal(t, true, node["udp-over-tcp"])
	caOut, _ := node["ca"].(string)
	assert.Equal(t, caPEM, caOut)
	ehOut, _ := node["extra-headers"].(string)
	assert.Equal(t, "X-A: 1\r\nX-B: 2\r\nX-C: 3", ehOut)
	assert.Equal(t, strings.Count(ehOut, "\r"), strings.Count(ehOut, "\r\n"))
	echOut, ok := node["ech-opts"].(map[string]interface{})
	assert.True(t, ok)
	if ok {
		assert.Equal(t, "ech.example.com", echOut["query-server-name"])
	}
	_, err = adapter.ParseProxy(node)
	assert.NoError(t, err)

	sbMixin, ok := p.(core.SingboxConvertableMixin)
	assert.True(t, ok)
	if ok {
		sb, err := sbMixin.ToSingboxConfig(&config.ProxySetting{})
		assert.NoError(t, err)
		assert.Equal(t, "naive", sb["type"])
		assert.Equal(t, "naive-full", sb["tag"])
		assert.Equal(t, "proxy.example.com", sb["server"])
		assert.Equal(t, 443, sb["server_port"])
		assert.Equal(t, "alice", sb["username"])
		assert.Equal(t, "secret", sb["password"])
		assert.Equal(t, 2, sb["insecure_concurrency"])

		tlsMap, ok := sb["tls"].(map[string]interface{})
		assert.True(t, ok)
		if ok {
			assert.Equal(t, true, tlsMap["enabled"])
			assert.Equal(t, "cdn.example.com", tlsMap["server_name"])
			assert.NotContains(t, tlsMap, "insecure")
		}
		uot, ok := sb["udp_over_tcp"].(map[string]interface{})
		assert.True(t, ok)
		if ok {
			assert.Equal(t, true, uot["enabled"])
			assert.Equal(t, 2, uot["version"])
		}
		ehMap, ok := sb["extra_headers"].(map[string]interface{})
		assert.True(t, ok)
		if ok {
			assert.Equal(t, "2", ehMap["X-B"])
			assert.Equal(t, "3", ehMap["X-C"])
		}
	}
}

func indentPEM(pemStr, prefix string) string {
	lines := strings.Split(strings.TrimSuffix(pemStr, "\n"), "\n")
	return prefix + strings.Join(lines, "\n"+prefix) + "\n"
}

func TestNaiveGeneratorsClashSingboxAndMixedLinks(t *testing.T) {
	links := "naive+https://u:p@n1.example.com:443?sni=n1.example.com#n1\n" +
		"naive+quic://u:p@n2.example.com:8443#n2\n"
	content, err := ParseSubscription(links)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 2)

	mixedGen := &genImpl.SingleGenerator{Target: "mixed"}
	mixedOut, err := mixedGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{})
	assert.NoError(t, err)
	decoded := decodeMixedOutput(t, mixedOut)
	assert.Contains(t, decoded, "naive+https://")
	assert.Contains(t, decoded, "naive+quic://")
	for _, line := range strings.Split(strings.TrimSpace(decoded), "\n") {
		assert.True(t, strings.HasPrefix(line, "naive+"), "unexpected line in mixed output: %q", line)
		p, err := proxyParser.ParseProxy(line)
		assert.NoError(t, err)
		if p != nil {
			_, err := adapter.ParseProxy(toClashMap(t, p))
			assert.NoError(t, err)
		}
	}

	clashGen := &genImpl.ClashGenerator{}
	clashOut, err := clashGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base: "proxies: []",
	})
	assert.NoError(t, err)
	var cp struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(clashOut), &cp))
	require.Len(t, cp.Proxies, 2)
	for _, m := range cp.Proxies {
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err)
	}
	assert.Equal(t, "https", cp.Proxies[0]["protocol"])
	assert.Equal(t, "quic", cp.Proxies[1]["protocol"])

	sbGen := &genImpl.SingBoxGenerator{}
	sbOut, err := sbGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base: `{"outbounds": []}`,
	})
	assert.NoError(t, err)
	var sbDoc struct {
		Outbounds []map[string]interface{} `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal([]byte(sbOut), &sbDoc))
	naiveOutbounds := []map[string]interface{}{}
	for _, ob := range sbDoc.Outbounds {
		if ob["type"] == "naive" {
			naiveOutbounds = append(naiveOutbounds, ob)
		}
	}
	require.Len(t, naiveOutbounds, 2)
	assert.Equal(t, true, naiveOutbounds[1]["quic"])
	_, isBool := naiveOutbounds[0]["quic"]
	assert.False(t, isBool, "https naive should omit quic")
}
