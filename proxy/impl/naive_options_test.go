package impl

import (
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNaiveProxy_SingboxMapsCAAndECH(t *testing.T) {
	caPEM := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	echCfg := "-----BEGIN ECH CONFIGS-----\nBBBB\n-----END ECH CONFIGS-----\n"

	p := &NaiveProxy{
		BaseProxy: core.BaseProxy{Type: "naive", Remark: "n-tls", Server: "proxy.example.com", Port: 443},
		Protocol:  "https",
		SNI:       "sni.example.com",
		CA:        caPEM,
		ECHOpts:   map[string]interface{}{"enable": true, "config": echCfg},
	}

	sb, err := p.ToSingboxConfig(&config.ProxySetting{})
	require.NoError(t, err)
	tlsOpts, ok := sb["tls"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, true, tlsOpts["enabled"])
	assert.Equal(t, "sni.example.com", tlsOpts["server_name"])
	assert.Equal(t, caPEM, tlsOpts["certificate"])
	echMap, ok := tlsOpts["ech"].(map[string]interface{})
	require.True(t, ok, "expected tls.ech map, got %T", tlsOpts["ech"])
	if ok {
		assert.Equal(t, true, echMap["enabled"])
		assert.Equal(t, echCfg, echMap["config"])
	}
	assert.NotContains(t, tlsOpts, "insecure")
	assert.NotContains(t, tlsOpts, "alpn")

	p.ECHOpts = map[string]interface{}{"enable": false, "config": echCfg}
	sbDisabled, err := p.ToSingboxConfig(&config.ProxySetting{})
	require.NoError(t, err)
	tlsDisabled := sbDisabled["tls"].(map[string]interface{})
	assert.NotContains(t, tlsDisabled, "ech")
	assert.Equal(t, caPEM, tlsDisabled["certificate"])

	p.ECHOpts = map[string]interface{}{"enable": true, "config": 12345}
	_, err = p.ToSingboxConfig(&config.ProxySetting{})
	assert.Error(t, err)
}

func TestNaiveProxy_SingboxExtraHeadersStrict(t *testing.T) {
	for _, raw := range []string{"X-Good: 1\nNoColonLine", "X-Good: 1\n: empty-name", "NoColonOnly"} {
		p := &NaiveProxy{
			BaseProxy:    core.BaseProxy{Type: "naive", Remark: "bad-eh", Server: "proxy.example.com", Port: 443},
			ExtraHeaders: raw,
		}
		_, err := p.ToSingboxConfig(&config.ProxySetting{})
		assert.Error(t, err, "expected error for extra-headers %q", raw)
	}

	p := &NaiveProxy{
		BaseProxy:    core.BaseProxy{Type: "naive", Remark: "ok-eh", Server: "proxy.example.com", Port: 443},
		ExtraHeaders: "X-Multi: a\r\nX-Multi: b\r\n\r\nX-One: c",
	}
	sb, err := p.ToSingboxConfig(&config.ProxySetting{})
	require.NoError(t, err)
	eh, ok := sb["extra_headers"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, []string{"a", "b"}, eh["X-Multi"])
	assert.Equal(t, "c", eh["X-One"])
}
