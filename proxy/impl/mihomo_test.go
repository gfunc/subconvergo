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
		Ip: "10.99.0.2", PrivateKey: "AAAA", PublicKey: "BBBB",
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
		Password: "pw", TLS: true,
	}
	mihomoProxy := &MihomoProxy{ProxyInterface: trojanProxy}

	clashConfig, err := mihomoProxy.ToClashConfig(opts)
	assert.NoError(t, err)
	assert.Equal(t, true, clashConfig["skip-cert-verify"])
}
