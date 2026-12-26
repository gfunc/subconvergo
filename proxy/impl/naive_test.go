package impl

import (
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
)

func TestNaiveProxy_ECHOptsDeepCopyAndSingboxSchema(t *testing.T) {
	uot := true
	p := &NaiveProxy{
		BaseProxy: core.BaseProxy{
			Type:            "naive",
			Remark:          "n-ech",
			Server:          "proxy.example.com",
			Port:            443,
			UnderlyingProxy: "dialer-out",
		},
		Protocol: "https",
		SNI:      "sni.example.com",
		ECHOpts: map[string]interface{}{
			"enable": true,
			"extra": map[string]interface{}{
				"nested": "keep",
			},
		},
		UDPOverTCP:        &uot,
		UDPOverTCPVersion: 1,
	}

	clash, err := p.ToClashConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.NotContains(t, clash, "skip-cert-verify")
	assert.NotContains(t, clash, "tls13")
	_, err = adapter.ParseProxy(clash)
	assert.NoError(t, err)

	clashECH, ok := clash["ech-opts"].(map[string]interface{})
	assert.True(t, ok)
	clashExtra, _ := clashECH["extra"].(map[string]interface{})
	clashExtra["nested"] = "mutated"
	origExtra, _ := p.ECHOpts["extra"].(map[string]interface{})
	assert.Equal(t, "keep", origExtra["nested"])

	sb, err := p.ToSingboxConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"enabled": true, "version": 1}, sb["udp_over_tcp"])
	assert.Equal(t, "dialer-out", sb["detour"])

	p.Protocol = "http"
	_, err = p.ToSingboxConfig(&config.ProxySetting{})
	assert.Error(t, err)
}

func TestNaiveProxy_SingboxDuplicateExtraHeadersAsList(t *testing.T) {
	p := &NaiveProxy{
		BaseProxy:    core.BaseProxy{Type: "naive", Remark: "dup", Server: "h.example", Port: 443},
		ExtraHeaders: "X-Multi: a\nX-Multi: b",
	}
	sb, err := p.ToSingboxConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	eh, ok := sb["extra_headers"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, []string{"a", "b"}, eh["X-Multi"])
}
