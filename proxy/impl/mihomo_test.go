package impl

import (
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/stretchr/testify/assert"
)

func TestMihomoProxy_ToSingleConfig(t *testing.T) {
	ssProxy := &ShadowsocksProxy{
		BaseProxy: core.BaseProxy{
			Type:   "ss",
			Remark: "ss-proxy",
			Server: "1.2.3.4",
			Port:   8388,
		},
		Password:      "password",
		EncryptMethod: "aes-256-gcm",
	}

	mihomoProxy := &MihomoProxy{
		ProxyInterface: ssProxy,
	}

	link, err := mihomoProxy.ToSingleConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.Contains(t, link, "ss://")
	assert.Contains(t, link, "#ss-proxy")
}

func TestMihomoProxy_ToClashConfig(t *testing.T) {
	ssProxy := &ShadowsocksProxy{
		BaseProxy: core.BaseProxy{
			Type:   "ss",
			Remark: "ss-proxy",
			Server: "1.2.3.4",
			Port:   8388,
		},
		Password:      "password",
		EncryptMethod: "aes-256-gcm",
	}

	mihomoProxy := &MihomoProxy{
		ProxyInterface: ssProxy,
	}

	clashConfig, err := mihomoProxy.ToClashConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.NotNil(t, clashConfig)
	assert.Equal(t, "ss", clashConfig["type"])
	assert.Equal(t, "ss-proxy", clashConfig["name"])
	assert.Equal(t, "1.2.3.4", clashConfig["server"])
	assert.Equal(t, 8388, clashConfig["port"])
	assert.Equal(t, "password", clashConfig["password"])
	assert.Equal(t, "aes-256-gcm", clashConfig["cipher"])
}

func TestMihomoProxy_ToClashConfig_GlobalOverrides(t *testing.T) {
	ssProxy := &ShadowsocksProxy{
		BaseProxy: core.BaseProxy{
			Type:   "ss",
			Remark: "ss-proxy",
			Server: "1.2.3.4",
			Port:   8388,
		},
		Password:      "password",
		EncryptMethod: "aes-256-gcm",
	}

	mihomoProxy := &MihomoProxy{
		ProxyInterface: ssProxy,
		Options: map[string]interface{}{
			"name": "original-name",
		},
	}

	// Test with global overrides
	udp := true
	tfo := true
	scv := true
	tls13 := true
	opts := &config.ProxySetting{
		UDP:   &udp,
		TFO:   &tfo,
		SCV:   &scv,
		TLS13: &tls13,
	}

	clashConfig, err := mihomoProxy.ToClashConfig(opts)
	assert.NoError(t, err)
	assert.NotNil(t, clashConfig)

	// Verify overrides
	assert.Equal(t, true, clashConfig["udp"])
	assert.Equal(t, true, clashConfig["tfo"])
	assert.Equal(t, true, clashConfig["skip-cert-verify"])
	assert.Equal(t, true, clashConfig["tls13"])

	// Verify name is updated to remark
	assert.Equal(t, "ss-proxy", clashConfig["name"])
}

func TestMihomoProxy_ToClashConfig_NoTLSOverridesForNonTLSTypes(t *testing.T) {
	scv := true
	tls13 := true
	opts := &config.ProxySetting{SCV: &scv, TLS13: &tls13}

	wgProxy := &WireGuardProxy{
		BaseProxy: core.BaseProxy{Type: "wireguard", Remark: "wg", Server: "1.2.3.4", Port: 29976},
		Ip:        "10.99.0.2", PrivateKey: "AAAA", PublicKey: "BBBB",
	}
	mihomoProxy := &MihomoProxy{ProxyInterface: wgProxy}

	clashConfig, err := mihomoProxy.ToClashConfig(opts)
	assert.NoError(t, err)
	assert.Equal(t, "10.99.0.2", clashConfig["ip"])
	assert.NotContains(t, clashConfig, "skip-cert-verify")
	assert.NotContains(t, clashConfig, "tls13")
}

func TestMihomoProxy_ToClashConfig_TLSOverridesStillAppliedToTLSTypes(t *testing.T) {
	scv := true
	opts := &config.ProxySetting{SCV: &scv}

	trojanProxy := &TrojanProxy{
		BaseProxy: core.BaseProxy{Type: "trojan", Remark: "tj", Server: "1.2.3.4", Port: 443},
		Password:  "pw", TLS: true,
	}
	mihomoProxy := &MihomoProxy{ProxyInterface: trojanProxy}

	clashConfig, err := mihomoProxy.ToClashConfig(opts)
	assert.NoError(t, err)
	assert.Equal(t, true, clashConfig["skip-cert-verify"])
}

type partialClashProxy struct {
	core.BaseProxy
	out map[string]interface{}
}

func (p *partialClashProxy) ToClashConfig(*config.ProxySetting) (map[string]interface{}, error) {
	return p.out, nil
}

func TestMihomoProxy_ToClashConfig_DeepMergePreservesOptions(t *testing.T) {
	options := map[string]interface{}{
		"type": "vless",
		"name": "orig",
		"ws-opts": map[string]interface{}{
			"path":               "/orig",
			"v2ray-http-upgrade": true,
			"headers": map[string]interface{}{
				"Host":     "a.example",
				"X-Custom": "keep-me",
			},
		},
		"reality-opts": map[string]interface{}{
			"public-key":             "orig-pbk",
			"short-id":               "abcd",
			"support-x25519mlkem768": true,
		},
		"obfs-opts": map[string]interface{}{
			"password": "keep-pw",
		},
		"keep-top": "yes",
	}
	generatedOut := map[string]interface{}{
		"type": "vless",
		"ws-opts": map[string]interface{}{
			"path": "/new",
			"headers": map[string]interface{}{
				"Host": "b.example",
			},
		},
		"reality-opts": map[string]interface{}{
			"public-key": "new-pbk",
		},
	}
	inner := &partialClashProxy{
		BaseProxy: core.BaseProxy{Type: "vless", Remark: "merged-remark", Server: "example.com", Port: 443},
		out:       generatedOut,
	}
	m := &MihomoProxy{ProxyInterface: inner, Options: options}

	merged, err := m.ToClashConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.Equal(t, "merged-remark", merged["name"])
	assert.Equal(t, "yes", merged["keep-top"])

	wsOpts, ok := merged["ws-opts"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "/new", wsOpts["path"])
	assert.Equal(t, true, wsOpts["v2ray-http-upgrade"])
	headers, ok := wsOpts["headers"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "b.example", headers["Host"])
	assert.Equal(t, "keep-me", headers["X-Custom"])

	realityOpts, ok := merged["reality-opts"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "new-pbk", realityOpts["public-key"])
	assert.Equal(t, "abcd", realityOpts["short-id"])
	assert.Equal(t, true, realityOpts["support-x25519mlkem768"])

	obfsOpts, ok := merged["obfs-opts"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "keep-pw", obfsOpts["password"])

	wsOpts["path"] = "caller-mutated"
	headers["X-Custom"] = "caller-mutated"
	realityOpts["support-x25519mlkem768"] = false
	obfsOpts["password"] = "caller-mutated"
	merged["keep-top"] = "caller-mutated"

	origWS, _ := options["ws-opts"].(map[string]interface{})
	assert.Equal(t, "/orig", origWS["path"])
	origHeaders, _ := origWS["headers"].(map[string]interface{})
	assert.Equal(t, "keep-me", origHeaders["X-Custom"])
	origReality, _ := options["reality-opts"].(map[string]interface{})
	assert.Equal(t, true, origReality["support-x25519mlkem768"])
	origObfs, _ := options["obfs-opts"].(map[string]interface{})
	assert.Equal(t, "keep-pw", origObfs["password"])
	assert.Equal(t, "yes", options["keep-top"])

	origGenWS, _ := generatedOut["ws-opts"].(map[string]interface{})
	assert.Equal(t, "/new", origGenWS["path"])
	origGenHeaders, _ := origGenWS["headers"].(map[string]interface{})
	assert.Equal(t, "b.example", origGenHeaders["Host"])

	again, err := m.ToClashConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	againWS, _ := again["ws-opts"].(map[string]interface{})
	assert.Equal(t, "/new", againWS["path"])
	assert.Equal(t, true, againWS["v2ray-http-upgrade"])
}

func TestMihomoProxy_ToClashConfig_NonTLSOptionTypesSkipTLSOverrides(t *testing.T) {
	scv := true
	tls13 := true
	opts := &config.ProxySetting{SCV: &scv, TLS13: &tls13}

	for _, proxyType := range []string{
		"wireguard", "socks5", "ssh", "mieru", "sudoku", "naive",
		"easytier", "tailscale", "zerotier", "openvpn", "shadowquic", "snell",
	} {
		t.Run(proxyType, func(t *testing.T) {
			m := &MihomoProxy{
				ProxyInterface: &core.BaseProxy{Type: proxyType, Remark: proxyType + "-node", Server: "example.com", Port: 443},
				Options: map[string]interface{}{
					"type": proxyType,
					"name": proxyType + "-node",
				},
			}
			clash, err := m.ToClashConfig(opts)
			assert.NoError(t, err)
			assert.NotContains(t, clash, "skip-cert-verify")
			assert.NotContains(t, clash, "tls13")
		})
	}

	for _, proxyType := range []string{
		"trojan", "vmess", "vless", "http", "hysteria2", "tuic", "anytls",
		"masque", "trusttunnel", "gost-relay",
	} {
		t.Run(proxyType+"-tls-defaults-allowed", func(t *testing.T) {
			tlsNode := &MihomoProxy{
				ProxyInterface: &core.BaseProxy{Type: proxyType, Remark: proxyType + "-node", Server: "example.com", Port: 443},
				Options:        map[string]interface{}{"type": proxyType, "name": proxyType + "-node"},
			}
			clash, err := tlsNode.ToClashConfig(opts)
			assert.NoError(t, err)
			assert.Equal(t, true, clash["skip-cert-verify"])
			assert.Equal(t, true, clash["tls13"])
		})
	}
}

func TestMihomoProxy_ToSingleConfig_NoPseudoLinkForBaseProxy(t *testing.T) {
	m := &MihomoProxy{
		ProxyInterface: &core.BaseProxy{Type: "sudoku", Remark: "sdk", Server: "1.2.3.4", Port: 443},
		Options: map[string]interface{}{
			"type":   "sudoku",
			"name":   "sdk",
			"server": "1.2.3.4",
			"port":   443,
		},
	}
	link, err := m.ToSingleConfig(&config.ProxySetting{})
	assert.Error(t, err)
	assert.Empty(t, link)

	ssTyped := &ShadowsocksProxy{
		BaseProxy:     core.BaseProxy{Type: "ss", Remark: "ss-real", Server: "1.2.3.4", Port: 8388},
		Password:      "pw",
		EncryptMethod: "aes-256-gcm",
	}
	wrapped := &MihomoProxy{ProxyInterface: ssTyped}
	realLink, err := wrapped.ToSingleConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.Contains(t, realLink, "ss://")
}
