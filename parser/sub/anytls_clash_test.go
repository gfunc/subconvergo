package sub

import (
	"encoding/json"
	"strings"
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

func TestAnyTLSClashTypedDispatchAcrossTargets(t *testing.T) {
	yamlInput := `
proxies:
  - name: at-udp-on
    type: anytls
    server: at1.example.com
    port: 8443
    password: secret1
    sni: sni1.example.com
    alpn: [h2, http/1.1]
    idle-session-check-interval: 15
    idle-session-timeout: 45
    min-idle-session: 3
    udp: true
  - name: at-udp-off
    type: anytls
    server: at2.example.com
    port: 443
    password: secret2
    sni: sni2.example.com
    udp: false
`
	content, err := ParseSubscription(yamlInput)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 2)

	for i, p := range content.Proxies {
		mp, ok := p.(*impl.MihomoProxy)
		require.True(t, ok)
		typedMixin, ok := mp.ProxyInterface.(core.ClashConvertableMixin)
		if assert.True(t, ok, "inner proxy %d should implement ClashConvertableMixin, got %T", i, mp.ProxyInterface) {
			typedMap, err := typedMixin.ToClashConfig(&config.ProxySetting{})
			assert.NoError(t, err)
			if i == 0 {
				assert.Equal(t, true, typedMap["udp"])
			} else {
				assert.Equal(t, false, typedMap["udp"])
			}
		}
	}

	clashGen := &genImpl.ClashGenerator{}
	clashOut, err := clashGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base: "proxies: []",
	})
	require.NoError(t, err)
	var cp struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(clashOut), &cp))
	require.Len(t, cp.Proxies, 2)
	assert.Equal(t, "secret1", cp.Proxies[0]["password"])
	assert.Equal(t, "sni1.example.com", cp.Proxies[0]["sni"])
	assert.Equal(t, true, cp.Proxies[0]["udp"])
	assert.Equal(t, false, cp.Proxies[1]["udp"])
	for _, m := range cp.Proxies {
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err)
	}

	sbGen := &genImpl.SingBoxGenerator{}
	sbOut, err := sbGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base: `{"outbounds": []}`,
	})
	require.NoError(t, err)
	var sbDoc struct {
		Outbounds []map[string]interface{} `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal([]byte(sbOut), &sbDoc))
	anytlsOutbounds := []map[string]interface{}{}
	for _, ob := range sbDoc.Outbounds {
		if ob["type"] == "anytls" {
			anytlsOutbounds = append(anytlsOutbounds, ob)
		}
	}
	if assert.Len(t, anytlsOutbounds, 2, "sing-box output must include both anytls nodes from Clash YAML") {
		assert.Equal(t, "at1.example.com", anytlsOutbounds[0]["server"])
		assert.EqualValues(t, 8443, anytlsOutbounds[0]["server_port"])
		assert.Equal(t, "secret1", anytlsOutbounds[0]["password"])
	}

	mixedGen := &genImpl.SingleGenerator{Target: "mixed"}
	mixedOut, err := mixedGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{})
	require.NoError(t, err)
	decoded := decodeMixedOutput(t, mixedOut)
	assert.Contains(t, decoded, "anytls://")
	lines := []string{}
	for _, line := range strings.Split(strings.TrimSpace(decoded), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	require.Len(t, lines, 2)
	for _, line := range lines {
		assert.True(t, strings.HasPrefix(line, "anytls://"), "expected real anytls:// link, got %q", line)
		p, err := proxyParser.ParseProxy(line)
		assert.NoError(t, err)
		if p != nil {
			_, err := adapter.ParseProxy(toClashMap(t, p))
			assert.NoError(t, err)
		}
	}
}

func TestAnyTLSSingleLinkUDPQuery(t *testing.T) {
	p, err := proxyParser.ParseProxy("anytls://pw@example.com:443?sni=s.example.com&udp=1#at-udp-1")
	assert.NoError(t, err)
	if p != nil {
		m := toClashMap(t, p)
		assert.Equal(t, true, m["udp"])
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err)
	}

	pOff, err := proxyParser.ParseProxy("anytls://pw@example.com:443?sni=s.example.com&udp=false#at-udp-0")
	assert.NoError(t, err)
	if pOff != nil {
		m := toClashMap(t, pOff)
		assert.Equal(t, false, m["udp"])
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err)
	}
}
