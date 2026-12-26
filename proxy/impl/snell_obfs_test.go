package impl

import (
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSnellProxy_ToClashConfig_SCVPlacementByObfsMode(t *testing.T) {
	scvTrue := true
	scvFalse := false

	t.Run("shadow-tls uses node SCV in obfs-opts and never top-level", func(t *testing.T) {
		p := &SnellProxy{
			BaseProxy: core.BaseProxy{Type: "snell", Remark: "st", Server: "example.com", Port: 8388, SCV: &scvTrue},
			Psk:       "snell-psk-12345",
			Obfs:      "shadow-tls",
			ObfsParam: "sni.example.com",
			Version:   3,
		}
		m, err := p.ToClashConfig(&config.ProxySetting{SCV: &scvFalse})
		require.NoError(t, err)
		assert.NotContains(t, m, "skip-cert-verify")
		obfs, ok := m["obfs-opts"].(map[string]interface{})
		require.True(t, ok)
		assert.Equal(t, "shadow-tls", obfs["mode"])
		assert.Equal(t, true, obfs["skip-cert-verify"])
		_, err = adapter.ParseProxy(m)
		assert.NoError(t, err)
	})

	t.Run("restls falls back to global SCV in obfs-opts", func(t *testing.T) {
		p := &SnellProxy{
			BaseProxy: core.BaseProxy{Type: "snell", Remark: "rl", Server: "example.com", Port: 8388},
			Psk:       "snell-psk-12345",
			Obfs:      "restls",
			ObfsParam: "sni.example.com",
			Version:   3,
		}
		m, err := p.ToClashConfig(&config.ProxySetting{SCV: &scvTrue})
		require.NoError(t, err)
		assert.NotContains(t, m, "skip-cert-verify")
		obfs, ok := m["obfs-opts"].(map[string]interface{})
		require.True(t, ok)
		assert.Equal(t, true, obfs["skip-cert-verify"])
	})

	for _, mode := range []string{"tls", "http", "jls"} {
		t.Run("mode "+mode+" gets no SCV key mihomo cannot decode", func(t *testing.T) {
			p := &SnellProxy{
				BaseProxy: core.BaseProxy{Type: "snell", Remark: "s", Server: "example.com", Port: 8388, SCV: &scvTrue},
				Psk:       "snell-psk-12345",
				Obfs:      mode,
				ObfsParam: "sni.example.com",
				Version:   3,
			}
			m, err := p.ToClashConfig(&config.ProxySetting{SCV: &scvTrue})
			require.NoError(t, err)
			assert.NotContains(t, m, "skip-cert-verify")
			obfs, ok := m["obfs-opts"].(map[string]interface{})
			require.True(t, ok)
			assert.NotContains(t, obfs, "skip-cert-verify")
		})
	}

	t.Run("plain snell without obfs never gets obfs-opts or top-level SCV", func(t *testing.T) {
		p := &SnellProxy{
			BaseProxy: core.BaseProxy{Type: "snell", Remark: "plain", Server: "example.com", Port: 8388, SCV: &scvTrue},
			Psk:       "snell-psk-12345",
			Version:   4,
		}
		m, err := p.ToClashConfig(&config.ProxySetting{SCV: &scvTrue})
		require.NoError(t, err)
		assert.NotContains(t, m, "skip-cert-verify")
		assert.NotContains(t, m, "obfs-opts")
		_, err = adapter.ParseProxy(m)
		assert.NoError(t, err)
	})
}

func TestSnellProxy_MihomoWrapperMergesObfsOptsAndSkipsGlobalTopLevelSCV(t *testing.T) {
	scvTrue := true
	p := &SnellProxy{
		BaseProxy: core.BaseProxy{Type: "snell", Remark: "st-merged", Server: "example.com", Port: 8388},
		Psk:       "snell-psk-12345",
		Obfs:      "shadow-tls",
		ObfsParam: "sni.example.com",
		Version:   3,
	}
	orig := map[string]interface{}{
		"type":    "snell",
		"name":    "st-merged",
		"server":  "example.com",
		"port":    8388,
		"psk":     "snell-psk-12345",
		"version": 3,
		"obfs-opts": map[string]interface{}{
			"mode":     "shadow-tls",
			"host":     "sni.example.com",
			"password": "shadow-tls-password",
			"version":  2,
		},
	}
	mp := &MihomoProxy{ProxyInterface: p, Options: orig}
	m, err := mp.ToClashConfig(&config.ProxySetting{SCV: &scvTrue, TLS13: &scvTrue})
	require.NoError(t, err)

	assert.NotContains(t, m, "skip-cert-verify")
	assert.NotContains(t, m, "tls13")
	obfs, ok := m["obfs-opts"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "shadow-tls-password", obfs["password"])
	assert.Equal(t, true, obfs["skip-cert-verify"])
}
