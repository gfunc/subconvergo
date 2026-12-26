package proxy

import (
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
)

func clashConfigOf(t *testing.T, p core.ParsableProxy) map[string]interface{} {
	t.Helper()
	mixin, ok := p.(core.ClashConvertableMixin)
	assert.True(t, ok)
	if !ok {
		return nil
	}
	m, err := mixin.ToClashConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	return m
}

func TestSnellParser_NewFieldsFromSingleLink(t *testing.T) {
	link := "snell://example.com:8388?psk=snell-v6-psk-123&version=6&userkey=user-1&mode=unshaped&reuse=false&udp=true#v6node"
	p, err := (&SnellParser{}).ParseSingle(link)
	assert.NoError(t, err)

	m := clashConfigOf(t, p)
	assert.Equal(t, 6, m["version"])
	assert.Equal(t, "user-1", m["userkey"])
	assert.Equal(t, "unshaped", m["mode"])
	assert.Equal(t, false, m["reuse"])
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)

	singleLink, err := p.ToSingleConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	p2, err := (&SnellParser{}).ParseSingle(singleLink)
	assert.NoError(t, err)
	m2 := clashConfigOf(t, p2)
	assert.Equal(t, m["version"], m2["version"])
	assert.Equal(t, m["userkey"], m2["userkey"])
	assert.Equal(t, m["mode"], m2["mode"])
	assert.Equal(t, m["reuse"], m2["reuse"])
	assert.Equal(t, m["psk"], m2["psk"])
}

func TestSnellParser_NewFieldsFromClash(t *testing.T) {
	in := map[string]interface{}{
		"type":    "snell",
		"name":    "clash-snell-v6",
		"server":  "1.2.3.4",
		"port":    8080,
		"psk":     "snell-v6-psk-123",
		"version": 6,
		"userkey": "client-id-42",
		"mode":    "unsafe-raw",
		"reuse":   true,
		"udp":     true,
	}
	p, err := (&SnellParser{}).ParseClash(in)
	assert.NoError(t, err)
	m := clashConfigOf(t, p)
	assert.Equal(t, "client-id-42", m["userkey"])
	assert.Equal(t, "unsafe-raw", m["mode"])
	assert.Equal(t, true, m["reuse"])
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)

	singleLink, err := p.ToSingleConfig(&config.ProxySetting{})
	assert.NoError(t, err)
	assert.Contains(t, singleLink, "userkey=client-id-42")
	assert.Contains(t, singleLink, "mode=unsafe-raw")
	assert.Contains(t, singleLink, "reuse=true")
}
