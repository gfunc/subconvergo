package proxy

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSnellParser_RejectsInvalidBoundaryValues(t *testing.T) {
	badLinks := []string{
		"snell://example.com:8388?psk=snell-v6-psk-123&version=6&mode=bad-mode",
		"snell://example.com:8388?psk=psk&version=4&userkey=only-v6",
		"snell://example.com:8388?psk=psk&version=2&mode=default",
		"snell://example.com:8388?psk=psk&version=2&reuse=maybe",
		"snell://example.com:8388?psk=psk&version=7",
		"snell://example.com:8388?psk=psk&version=-1",
		"snell://example.com:8388?psk=psk&version=abc",
	}
	for _, link := range badLinks {
		t.Run(link, func(t *testing.T) {
			_, err := (&SnellParser{}).ParseSingle(link)
			assert.Error(t, err, "expected ParseSingle to reject %s", link)
		})
	}
}

func TestSnellParser_ParseClashRejectsMihomoInvalidCombos(t *testing.T) {
	badMaps := []map[string]interface{}{
		{"type": "snell", "name": "s1", "server": "1.2.3.4", "port": 8388, "psk": "psk", "version": 1, "udp": true},
		{"type": "snell", "name": "s2", "server": "1.2.3.4", "port": 8388, "psk": "psk", "version": 4, "userkey": "u1"},
		{"type": "snell", "name": "s3", "server": "1.2.3.4", "port": 8388, "psk": "snell-v6-psk-123", "version": 6, "mode": "bad-mode"},
	}
	for _, m := range badMaps {
		_, err := (&SnellParser{}).ParseClash(m)
		assert.Error(t, err, "expected ParseClash to reject %v", m)
	}
}

func TestSnellParser_ValidPlaceholdersAndNewFieldsPass(t *testing.T) {
	for _, link := range []string{
		"snell://example.com:8388?psk=psk&version=2&reuse=true",
		"snell://example.com:8388?psk=psk&version=0",
		"snell://example.com:8388?psk=snell-v6-psk-123&version=6&mode=default&userkey=u1&reuse=true",
	} {
		p, err := (&SnellParser{}).ParseSingle(link)
		require.NoError(t, err, "valid link %s must pass", link)
		_, err = adapter.ParseProxy(clashConfigOf(t, p))
		assert.NoError(t, err)
	}

	p, err := (&SnellParser{}).ParseClash(map[string]interface{}{
		"type": "snell", "name": "legacy", "server": "1.2.3.4", "port": 8388, "psk": "psk", "version": 2,
	})
	require.NoError(t, err)
	_, err = adapter.ParseProxy(clashConfigOf(t, p))
	assert.NoError(t, err)
}
