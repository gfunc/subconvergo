package sub

import (
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/gfunc/subconvergo/config"
	genCore "github.com/gfunc/subconvergo/generator/core"
	genImpl "github.com/gfunc/subconvergo/generator/impl"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"gopkg.in/yaml.v3"
)

func decodeMixedOutput(t *testing.T, encoded string) string {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	assert.NoError(t, err)
	return string(decoded)
}

func TestMixedGenerator_DoesNotEmitMihomoPseudoLinks(t *testing.T) {
	proxies := []core.ProxyInterface{
		&impl.MihomoProxy{
			ProxyInterface: &core.BaseProxy{Type: "sudoku", Remark: "sudoku-node", Server: "1.2.3.4", Port: 443},
			Options: map[string]interface{}{
				"type":   "sudoku",
				"name":   "sudoku-node",
				"server": "1.2.3.4",
				"port":   443,
			},
		},
		&impl.MihomoProxy{
			ProxyInterface: &impl.ShadowsocksProxy{
				BaseProxy:     core.BaseProxy{Type: "ss", Remark: "ss-node", Server: "1.2.3.4", Port: 8388},
				Password:      "pw",
				EncryptMethod: "aes-256-gcm",
			},
		},
	}
	gen := &genImpl.SingleGenerator{Target: "mixed"}
	out, err := gen.Generate(proxies, nil, nil, nil, genCore.GeneratorOptions{})
	assert.NoError(t, err)
	decoded := decodeMixedOutput(t, out)
	assert.NotContains(t, decoded, "sudoku://")
	assert.Contains(t, decoded, "ss://")
}

func TestSnellV4ToV6_ClashSubscriptionRoundTrip(t *testing.T) {
	yamlInput := `
proxies:
  - name: snell-v4
    type: snell
    server: 1.2.3.4
    port: 44046
    psk: snell-v4-psk-1234
    version: 4
    reuse: true
    udp: true
  - name: snell-v5
    type: snell
    server: 1.2.3.4
    port: 44047
    psk: snell-v5-psk-1234
    version: 5
    udp: true
  - name: snell-v6
    type: snell
    server: 1.2.3.4
    port: 44048
    psk: snell-v6-psk-123456
    version: 6
    userkey: user-alpha
    mode: default
    reuse: false
    udp: true
`
	content, err := ParseSubscription(yamlInput)
	assert.NoError(t, err)
	assert.Len(t, content.Proxies, 3)

	gen := &genImpl.ClashGenerator{}
	out, err := gen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base:         "proxies: []\nproxy-groups: []\nrules: []",
		ProxySetting: config.ProxySetting{},
	})
	assert.NoError(t, err)

	var parsed struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	assert.NoError(t, yaml.Unmarshal([]byte(out), &parsed))
	assert.Len(t, parsed.Proxies, 3)

	byName := map[string]map[string]interface{}{}
	for _, m := range parsed.Proxies {
		name, _ := m["name"].(string)
		byName[name] = m
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err, "proxy %s must pass mihomo ParseProxy", name)
	}

	expectedVersions := map[string]int{"snell-v4": 4, "snell-v5": 5, "snell-v6": 6}
	for name, ver := range expectedVersions {
		m, ok := byName[name]
		if assert.True(t, ok, fmt.Sprintf("expected %s in Clash output", name)) {
			assert.Equal(t, ver, m["version"], name)
		}
	}
	if m, ok := byName["snell-v6"]; ok {
		assert.Equal(t, "user-alpha", m["userkey"])
		assert.Equal(t, "default", m["mode"])
		assert.Equal(t, false, m["reuse"])
	}
}
