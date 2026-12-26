package sub

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/gfunc/subconvergo/config"
	genCore "github.com/gfunc/subconvergo/generator/core"
	genImpl "github.com/gfunc/subconvergo/generator/impl"
	proxyParser "github.com/gfunc/subconvergo/parser/proxy"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const mieruTestTrafficPattern = "CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3"

func TestMieruOfficialDocURIRoundTrip(t *testing.T) {
	cases := []struct {
		link          string
		wantTransport string
	}{
		{"mierus://baozi:manlianpenfen@1.2.3.4?handshake-mode=HANDSHAKE_NO_WAIT&multiplexing=MULTIPLEXING_HIGH&port=6666&protocol=TCP#baozi-node", "TCP"},
		{"mierus://baozi:manlianpenfen@1.2.3.4?handshake-mode=HANDSHAKE_NO_WAIT&multiplexing=MULTIPLEXING_HIGH&port=6666&protocol=TCP", "TCP"},
		{"mierus://u:p%40ss%3Aword@example.com:12345?protocol=UDP#auth-port", "UDP"},
		{"mierus://u:p@example.com:12345", "TCP"},
	}
	for _, tc := range cases {
		t.Run(tc.link, func(t *testing.T) {
			p, err := proxyParser.ParseProxy(tc.link)
			assert.NoError(t, err)
			if p == nil {
				return
			}
			m := toClashMap(t, p)
			assert.Equal(t, "mieru", m["type"])
			assert.NotEmpty(t, m["name"])
			assert.NotEmpty(t, m["server"])
			assert.Equal(t, tc.wantTransport, m["transport"])

			assert.NotContains(t, m, "skip-cert-verify")
			assert.NotContains(t, m, "tls13")
			assert.NotContains(t, m, "mtu")
			_, err = adapter.ParseProxy(m)
			assert.NoError(t, err)

			s1 := toSingleString(t, p)
			assert.True(t, strings.HasPrefix(s1, "mierus://"), "expected mierus:// link, got %q", s1)
			p2, err := proxyParser.ParseProxy(s1)
			assert.NoError(t, err)
			if p2 == nil {
				return
			}
			s2 := toSingleString(t, p2)
			assert.Equal(t, s1, s2, "mierus URI must be stable across round trips")
			m2 := toClashMap(t, p2)
			_, err = adapter.ParseProxy(m2)
			assert.NoError(t, err)
		})
	}

	p, err := proxyParser.ParseProxy("mierus://baozi:manlianpenfen@1.2.3.4?handshake-mode=HANDSHAKE_NO_WAIT&multiplexing=MULTIPLEXING_HIGH&port=6666&protocol=TCP")
	assert.NoError(t, err)
	if p != nil {
		m := toClashMap(t, p)
		assert.Equal(t, 6666, m["port"])
		assert.Equal(t, "TCP", m["transport"])
		assert.Equal(t, "baozi", m["username"])
		assert.Equal(t, "manlianpenfen", m["password"])
		assert.Equal(t, "MULTIPLEXING_HIGH", m["multiplexing"])
		assert.Equal(t, "HANDSHAKE_NO_WAIT", m["handshake-mode"])
		assert.NotContains(t, m, "port-range")
	}
}

func TestMieruProtocolCaseNormalization(t *testing.T) {
	p, err := proxyParser.ParseProxy("mierus://u:p@example.com?port=6666&protocol=tcp")
	assert.NoError(t, err)
	if p != nil {
		m := toClashMap(t, p)
		assert.Equal(t, "TCP", m["transport"])
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err)
	}
}

func TestMieruTrafficPatternAndPortRangeURI(t *testing.T) {
	p, err := proxyParser.ParseProxy("mierus://u:p@example.com?port=6666&protocol=TCP&traffic-pattern=" + mieruTestTrafficPattern)
	assert.NoError(t, err)
	if p != nil {
		m := toClashMap(t, p)
		assert.Equal(t, mieruTestTrafficPattern, m["traffic-pattern"])
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err)
	}

	r, err := proxyParser.ParseProxy("mierus://u:p@example.com?port=9998-9999&protocol=UDP#range-node")
	assert.NoError(t, err)
	if r != nil {
		m := toClashMap(t, r)
		assert.Equal(t, "9998-9999", m["port-range"])
		assert.NotContains(t, m, "port")
		assert.Equal(t, "UDP", m["transport"])
		_, err := adapter.ParseProxy(m)
		assert.NoError(t, err)

		s1 := toSingleString(t, r)
		r2, err := proxyParser.ParseProxy(s1)
		assert.NoError(t, err)
		if r2 != nil {
			m2 := toClashMap(t, r2)
			assert.Equal(t, "9998-9999", m2["port-range"])
			assert.Equal(t, "UDP", m2["transport"])
			_, err := adapter.ParseProxy(m2)
			assert.NoError(t, err)
		}
	}

	v6, err := proxyParser.ParseProxy("mierus://u:p@[2001:db8::5]?port=7000&protocol=TCP#v6m")
	assert.NoError(t, err)
	if v6 != nil {
		m := toClashMap(t, v6)
		assert.Equal(t, "2001:db8::5", m["server"])
		assert.Equal(t, 7000, m["port"])
		s1 := toSingleString(t, v6)
		assert.Contains(t, s1, "[2001:db8::5]")
		v2, err := proxyParser.ParseProxy(s1)
		assert.NoError(t, err)
		if v2 != nil {
			assert.Equal(t, s1, toSingleString(t, v2))
		}
	}
}

func TestMieruRejectsInvalidLinksExplicitly(t *testing.T) {
	badLinks := []string{
		"mierus://u:p@example.com?port=6666&port=7777&protocol=TCP&protocol=TCP",
		"mierus://u:p@example.com?port=6666&protocol=TCP&protocol=UDP",
		"mierus://u:p@example.com?port=6666&port=7777&protocol=TCP",
		"mierus://u:p@example.com?port=6666&protocol=SCTP",
		"mierus://:pw@example.com?port=6666&protocol=TCP",
		"mierus://u:@example.com?port=6666&protocol=TCP",
		"mierus://u:p@example.com?port=9999-1000&protocol=TCP",
		"mierus://u:p@example.com?port=0&protocol=TCP",
		"mierus://u:p@example.com?protocol=TCP",
		"mierus://u:p@example.com?port=6666&protocol=TCP&multiplexing=NOT_A_LEVEL",
		"mierus://u:p@example.com?port=6666&protocol=TCP&handshake-mode=BAD_HANDSHAKE",
	}
	for _, link := range badLinks {
		t.Run(link, func(t *testing.T) {
			_, err := proxyParser.ParseProxy(link)
			assert.Error(t, err, "expected error for %s", link)
		})
	}
}

func TestMieruPreservesProfileAndMTUInURIOnly(t *testing.T) {
	p, err := proxyParser.ParseProxy("mierus://u:p@example.com?port=6666&protocol=TCP&mtu=1400&profile=prof1")
	assert.NoError(t, err)
	if p == nil {
		return
	}
	m := toClashMap(t, p)
	assert.NotContains(t, m, "mtu")
	assert.NotContains(t, m, "profile")
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)

	s := toSingleString(t, p)
	u, err := url.Parse(s)
	require.NoError(t, err)
	assert.Equal(t, "prof1", u.Query().Get("profile"))
	assert.Equal(t, "1400", u.Query().Get("mtu"))
}

func TestMieruClashRoundTripAndNoTLSOverrides(t *testing.T) {
	yamlInput := `
proxies:
  - name: mieru-clash
    type: mieru
    server: example.com
    port-range: "10000-10005"
    transport: UDP
    username: cu
    password: cp
    multiplexing: MULTIPLEXING_MIDDLE
    handshake-mode: HANDSHAKE_STANDARD
    traffic-pattern: ` + mieruTestTrafficPattern + `
    udp: true
`
	content, err := ParseSubscription(yamlInput)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 1)
	p := content.Proxies[0]

	scv := true
	tls13 := true
	clashGen := &genImpl.ClashGenerator{}
	out, err := clashGen.Generate([]core.ProxyInterface{p}, nil, nil, nil, genCore.GeneratorOptions{
		Base:         "proxies: []",
		ProxySetting: config.ProxySetting{SCV: &scv, TLS13: &tls13},
	})
	assert.NoError(t, err)

	var parsed struct {
		Proxies []map[string]interface{} `yaml:"proxies"`
	}
	require.NoError(t, yaml.Unmarshal([]byte(out), &parsed))
	require.Len(t, parsed.Proxies, 1)
	node := parsed.Proxies[0]
	assert.Equal(t, "mieru", node["type"])
	assert.Equal(t, "10000-10005", node["port-range"])
	assert.NotContains(t, node, "port")
	assert.Equal(t, "UDP", node["transport"])
	assert.Equal(t, "cu", node["username"])
	assert.Equal(t, "cp", node["password"])
	assert.Equal(t, "MULTIPLEXING_MIDDLE", node["multiplexing"])
	assert.Equal(t, "HANDSHAKE_STANDARD", node["handshake-mode"])
	assert.Equal(t, mieruTestTrafficPattern, node["traffic-pattern"])
	assert.NotContains(t, node, "skip-cert-verify")
	assert.NotContains(t, node, "tls13")
	assert.NotContains(t, node, "mtu")
	_, err = adapter.ParseProxy(node)
	assert.NoError(t, err)
}

func TestMieruMixedLinkAndSingboxSkip(t *testing.T) {
	yamlInput := `
proxies:
  - name: mieru-clash
    type: mieru
    server: example.com
    port: 6666
    transport: TCP
    username: cu
    password: cp
`
	content, err := ParseSubscription(yamlInput)
	require.NoError(t, err)
	require.Len(t, content.Proxies, 1)

	mixedGen := &genImpl.SingleGenerator{Target: "mixed"}
	mixedOut, err := mixedGen.Generate(content.Proxies, nil, nil, nil, genCore.GeneratorOptions{})
	assert.NoError(t, err)
	decoded := decodeMixedOutput(t, mixedOut)
	assert.Contains(t, decoded, "mierus://")
	assert.NotContains(t, decoded, "mieru://")
	for _, line := range strings.Split(strings.TrimSpace(decoded), "\n") {
		if line == "" {
			continue
		}
		p, err := proxyParser.ParseProxy(line)
		assert.NoError(t, err)
		if p != nil {
			_, err := adapter.ParseProxy(toClashMap(t, p))
			assert.NoError(t, err)
		}
	}

	proxies := append([]core.ProxyInterface{}, content.Proxies...)
	ssProxy, err := proxyParser.ParseProxy("ss://YWVzLTI1Ni1nY206cHc=@1.2.3.4:8388#ss-ok")
	require.NoError(t, err)
	proxies = append(proxies, ssProxy)

	sbGen := &genImpl.SingBoxGenerator{}
	sbOut, err := sbGen.Generate(proxies, nil, nil, nil, genCore.GeneratorOptions{
		Base: `{"outbounds": []}`,
	})
	assert.NoError(t, err)
	var sbDoc struct {
		Outbounds []map[string]interface{} `json:"outbounds"`
	}
	require.NoError(t, json.Unmarshal([]byte(sbOut), &sbDoc))
	hasSS := false
	for _, ob := range sbDoc.Outbounds {
		assert.NotEqual(t, "mieru", ob["type"], "sing-box must not receive mieru outbound")
		if ob["type"] == "shadowsocks" {
			hasSS = true
		}
	}
	assert.True(t, hasSS, "sing-box generator should still emit the control shadowsocks proxy")
}
