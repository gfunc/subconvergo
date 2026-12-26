package sub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	genCore "github.com/gfunc/subconvergo/generator/core"
	genImpl "github.com/gfunc/subconvergo/generator/impl"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func generateClashYAMLForNodes(t *testing.T, nodes []map[string]interface{}) string {
	t.Helper()
	b, err := yaml.Marshal(map[string]interface{}{"proxies": nodes})
	require.NoError(t, err)
	return string(b)
}

func TestClashWSAndHTTPOptsHeadersDeepMerge(t *testing.T) {
	uuid := "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
	yamlInput := generateClashYAMLForNodes(t, []map[string]interface{}{
		{
			"name":    "vless-ws-headers",
			"type":    "vless",
			"server":  "example.com",
			"port":    443,
			"uuid":    uuid,
			"network": "ws",
			"ws-opts": map[string]interface{}{
				"path": "/ws",
				"headers": map[string]interface{}{
					"Host":     "ws.example.com",
					"X-Custom": "keep-me",
				},
				"v2ray-http-upgrade": true,
			},
		},
		{
			"name":    "vmess-ws-headers",
			"type":    "vmess",
			"server":  "vmess.example.com",
			"port":    443,
			"uuid":    uuid,
			"cipher":  "aes-128-gcm",
			"network": "ws",
			"ws-opts": map[string]interface{}{
				"path": "/vmess-ws",
				"headers": map[string]interface{}{
					"Host":     "vmess-ws.example.com",
					"X-Custom": "keep-vmess",
				},
			},
		},
		{
			"name":    "vless-http-headers",
			"type":    "vless",
			"server":  "example.com",
			"port":    8080,
			"uuid":    uuid,
			"network": "http",
			"http-opts": map[string]interface{}{
				"path": []interface{}{"/"},
				"headers": map[string]interface{}{
					"Host":   []interface{}{"http.example.com"},
					"X-Keep": []interface{}{"keep-http"},
				},
			},
		},
	})

	content, err := ParseSubscription(yamlInput)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 3)

	clashGen := &genImpl.ClashGenerator{}
	out, err := clashGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base: "proxies: []",
	})
	require.NoError(t, err)

	var parsed struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(out), &parsed))
	require.Len(t, parsed.Proxies, 3)

	byName := map[string]map[string]interface{}{}
	for _, n := range parsed.Proxies {
		name, _ := n["name"].(string)
		byName[name] = n
		_, err := adapter.ParseProxy(n)
		assert.NoError(t, err, "node %s must pass mihomo adapter.ParseProxy", name)
	}

	vlessWS := byName["vless-ws-headers"]
	require.NotNil(t, vlessWS)
	wsOpts, ok := vlessWS["ws-opts"].(map[string]interface{})
	require.True(t, ok)
	headers, ok := wsOpts["headers"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "ws.example.com", headers["Host"])
	assert.Equal(t, "keep-me", headers["X-Custom"])
	assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])

	vmessWS := byName["vmess-ws-headers"]
	require.NotNil(t, vmessWS)
	vwsOpts, ok := vmessWS["ws-opts"].(map[string]interface{})
	require.True(t, ok)
	vheaders, ok := vwsOpts["headers"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "vmess-ws.example.com", vheaders["Host"])
	assert.Equal(t, "keep-vmess", vheaders["X-Custom"])

	vlessHTTP := byName["vless-http-headers"]
	require.NotNil(t, vlessHTTP)
	httpOpts, ok := vlessHTTP["http-opts"].(map[string]interface{})
	require.True(t, ok)
	hHeaders, ok := httpOpts["headers"].(map[string]interface{})
	require.True(t, ok)
	assert.Contains(t, hHeaders, "X-Keep")
	assert.Contains(t, fmt.Sprint(hHeaders["X-Keep"]), "keep-http")
}

func openvpnStaticKeyBlock(seed byte) string {
	var sb strings.Builder
	sb.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for line := 0; line < 16; line++ {
		for b := 0; b < 16; b++ {
			fmt.Fprintf(&sb, "%02x", byte(int(seed)+line+b))
		}
		sb.WriteByte('\n')
	}
	sb.WriteString("-----END OpenVPN Static key V1-----\n")
	return sb.String()
}

func openvpnTestKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func TestOpenVPNMultilineFieldsSurviveSanitizationAndGenerator(t *testing.T) {
	caPEM := generateNaiveTestCAPEM(t)
	keyPEM := openvpnTestKeyPEM(t)
	tlsCrypt := openvpnStaticKeyBlock(1)
	tlsAuth := openvpnStaticKeyBlock(3)
	tlsCryptV2Bytes := make([]byte, 320)
	for i := range tlsCryptV2Bytes {
		tlsCryptV2Bytes[i] = byte(i)
	}
	tlsCryptV2 := string(pem.EncodeToMemory(&pem.Block{Type: "OpenVPN tls-crypt-v2 client key", Bytes: tlsCryptV2Bytes}))

	nodes := []map[string]interface{}{
		{
			"name": "ovpn-crypt", "type": "openvpn", "server": "ovpn1.example.com", "port": 1194,
			"proto": "udp", "ca": caPEM, "cert": caPEM, "key": keyPEM, "tls-crypt": tlsCrypt,
		},
		{
			"name": "ovpn-auth", "type": "openvpn", "server": "ovpn2.example.com", "port": 1195,
			"proto": "udp", "ca": caPEM, "username": "u", "password": "p",
			"tls-auth": tlsAuth, "key-direction": "1",
		},
		{
			"name": "ovpn-crypt-v2", "type": "openvpn", "server": "ovpn3.example.com", "port": 1196,
			"proto": "tcp", "ca": caPEM, "username": "u", "password": "p", "tls-crypt-v2": tlsCryptV2,
		},
	}
	for _, m := range nodes {
		_, err := adapter.ParseProxy(m)
		require.NoError(t, err, "original OpenVPN fixture %v must pass adapter.ParseProxy before sanitization", m["name"])
	}

	yamlInput := generateClashYAMLForNodes(t, nodes)
	content, err := ParseSubscription(yamlInput)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 3)

	clashGen := &genImpl.ClashGenerator{}
	out, err := clashGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base: "proxies: []",
	})
	require.NoError(t, err)

	var parsed struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(out), &parsed))
	require.Len(t, parsed.Proxies, 3)

	wantByName := map[string]map[string]interface{}{}
	for _, n := range nodes {
		wantByName[n["name"].(string)] = n
	}
	for _, got := range parsed.Proxies {
		name, _ := got["name"].(string)
		want := wantByName[name]
		require.NotNil(t, want, "unexpected node %q", name)
		for _, field := range []string{"ca", "cert", "key", "tls-crypt", "tls-auth", "tls-crypt-v2"} {
			wv, ok := want[field].(string)
			if !ok {
				continue
			}
			assert.Contains(t, wv, "\n", "fixture field %s must be multiline", field)
			assert.Equal(t, wv, got[field], "field %s on node %s must preserve newlines", field, name)
		}
		_, err := adapter.ParseProxy(got)
		assert.NoError(t, err, "generated node %s must pass adapter.ParseProxy", name)
	}
}

func TestSingleSubscriptionMihomoFallbackParsesContentAfterScheme(t *testing.T) {
	yamlBody := "type: customproto\nname: custom-b64\nserver: 1.2.3.4\nport: 1234\n"
	b64Line := "customproto://" + base64.StdEncoding.EncodeToString([]byte(yamlBody))
	rawLine := "customproto://{type: customproto, name: custom-yaml, server: 5.6.7.8, port: 5678}"

	sp := &SingleSubscriptionParser{}
	sub, err := sp.Parse(b64Line + "\n" + rawLine)
	require.NoError(t, err)
	require.Len(t, sub.Proxies, 2)

	assert.Equal(t, "customproto", sub.Proxies[0].GetType())
	assert.Equal(t, "custom-b64", sub.Proxies[0].GetRemark())
	assert.Equal(t, "1.2.3.4", sub.Proxies[0].GetServer())
	assert.Equal(t, 1234, sub.Proxies[0].GetPort())

	assert.Equal(t, "customproto", sub.Proxies[1].GetType())
	assert.Equal(t, "custom-yaml", sub.Proxies[1].GetRemark())
	assert.Equal(t, "5.6.7.8", sub.Proxies[1].GetServer())
	assert.Equal(t, 5678, sub.Proxies[1].GetPort())
}

func TestParseMihomoProxyErrorDoesNotEchoRawContent(t *testing.T) {
	_, err := ParseMihomoProxy("customproto", "password: SECRET-CONTENT-MARKER\nbad: [unclosed")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "SECRET-CONTENT-MARKER")
}
