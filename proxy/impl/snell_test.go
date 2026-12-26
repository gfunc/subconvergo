package impl

import (
	"fmt"
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/utils"
	mihomoAdapter "github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/assert"
)

func TestSnellProxy_ToSingleConfig(t *testing.T) {
	proxy := &SnellProxy{
		BaseProxy: core.BaseProxy{
			Remark: "test-snell",
			Server: "1.2.3.4",
			Port:   8080,
		},
		Psk:       "psk",
		Obfs:      "http",
		ObfsParam: "example.com",
		Version:   2,
	}

	link, err := proxy.ToSingleConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	// snell://1.2.3.4:8080?obfs=http&obfs-host=example.com&psk=psk&version=2#test-snell
	assert.Contains(t, link, "snell://1.2.3.4:8080")
	assert.Contains(t, link, "psk=psk")
	assert.Contains(t, link, "obfs=http")
	assert.Contains(t, link, "obfs-host=example.com")
	assert.Contains(t, link, "version=2")
	assert.Contains(t, link, "#test-snell")
}

func TestSnellProxy_ToClashConfig(t *testing.T) {
	proxy := &SnellProxy{
		BaseProxy: core.BaseProxy{
			Remark: "test-snell",
			Server: "1.2.3.4",
			Port:   8080,
		},
		Psk:       "psk",
		Obfs:      "http",
		ObfsParam: "example.com",
		Version:   2,
	}

	clashConfig, err := proxy.ToClashConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.NotNil(t, clashConfig)
	assert.Equal(t, "snell", clashConfig["type"])
	assert.Equal(t, "test-snell", clashConfig["name"])
	assert.Equal(t, "1.2.3.4", clashConfig["server"])
	assert.Equal(t, 8080, clashConfig["port"])
	assert.Equal(t, "psk", clashConfig["psk"])
	assert.Equal(t, 2, clashConfig["version"])

	obfsOpts, ok := clashConfig["obfs-opts"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "http", obfsOpts["mode"])
	assert.Equal(t, "example.com", obfsOpts["host"])
}

func TestSnellProxy_ToSurgeConfig(t *testing.T) {
	proxy := &SnellProxy{
		BaseProxy: core.BaseProxy{
			Remark: "test-snell",
			Server: "1.2.3.4",
			Port:   8080,
		},
		Psk:     "psk",
		Obfs:    "http",
		Version: 2,
	}

	surgeConfig, err := proxy.ToSurgeConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	// test-snell = snell, 1.2.3.4, 8080, psk=psk, obfs=http, version=2
	assert.Contains(t, surgeConfig, "test-snell = snell, 1.2.3.4, 8080")
	assert.Contains(t, surgeConfig, "psk=psk")
	assert.Contains(t, surgeConfig, "obfs=http")
	assert.Contains(t, surgeConfig, "version=2")
}

func TestSnellProxy_ToClashConfig_GlobalOverrides(t *testing.T) {
	proxy := &SnellProxy{
		BaseProxy: core.BaseProxy{
			Remark: "test-snell",
		},
		Psk:     "psk",
		Obfs:    "http",
		Version: 2,
	}
	proxy.Server = "1.2.3.4"
	proxy.Port = 8080

	globalSettings := &config.ProxySetting{
		UDP:   utils.BoolPtr(true),
		TFO:   utils.BoolPtr(true),
		SCV:   utils.BoolPtr(true),
		TLS13: utils.BoolPtr(true), // Snell doesn't support TLS13
	}

	clashConfig, err := proxy.ToClashConfig(globalSettings)
	assert.NoError(t, err)
	assert.NotNil(t, clashConfig)

	assert.Equal(t, true, clashConfig["udp"])
	assert.Equal(t, true, clashConfig["tfo"])
	assert.NotContains(t, clashConfig, "skip-cert-verify")
	assert.Nil(t, clashConfig["tls13"])
}

func TestSnellProxy_ToClashConfig_Versions1To6AcceptedByMihomo(t *testing.T) {
	udpFalse := false
	udpTrue := true
	cases := []struct {
		version int
		udp     *bool
	}{
		{version: 1, udp: &udpFalse},
		{version: 2, udp: &udpFalse},
		{version: 3, udp: &udpTrue},
		{version: 4, udp: &udpTrue},
		{version: 5, udp: &udpTrue},
		{version: 6, udp: &udpTrue},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("v%d", tc.version), func(t *testing.T) {
			p := &SnellProxy{
				BaseProxy: core.BaseProxy{
					Type:   "snell",
					Remark: fmt.Sprintf("snell-v%d", tc.version),
					Server: "1.2.3.4",
					Port:   8080,
					UDP:    tc.udp,
				},
				Psk:     "snell-psk-123456",
				Version: tc.version,
			}
			clashConfig, err := p.ToClashConfig(&config.ProxySetting{})
			assert.NoError(t, err)
			assert.Equal(t, tc.version, clashConfig["version"])
			parsed, err := mihomoAdapter.ParseProxy(clashConfig)
			assert.NoError(t, err)
			if err == nil {
				assert.Equal(t, constant.Snell, parsed.Type())
			}
		})
	}

	for _, invalid := range []int{-1, 7} {
		p := &SnellProxy{
			BaseProxy: core.BaseProxy{Type: "snell", Remark: "bad", Server: "1.2.3.4", Port: 8080},
			Psk:       "snell-psk-123456",
			Version:   invalid,
		}
		_, err := p.ToClashConfig(&config.ProxySetting{})
		assert.Error(t, err)
	}
}
