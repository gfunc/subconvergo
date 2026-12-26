package proxy

import (
	"encoding/base64"
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnyTLSParser_PasswordIPv6AndUDPRoundTrip(t *testing.T) {
	for _, udpVal := range []bool{false, true} {
		udp := udpVal
		at := &impl.AnyTLSProxy{
			BaseProxy: core.BaseProxy{Type: "anytls", Remark: "anytls v6 #1", Server: "2001:db8::1", Port: 443, UDP: &udp},
			Password:  "p@ss:word",
			SNI:       "sni.example.com",
		}
		s, err := at.ToSingleConfig(&config.ProxySetting{})
		require.NoError(t, err)

		p2, err := (&AnyTLSParser{}).ParseSingle(s)
		require.NoError(t, err)
		m := clashConfigOf(t, p2)
		assert.Equal(t, "p@ss:word", m["password"])
		assert.Equal(t, "2001:db8::1", m["server"])
		assert.Equal(t, 443, m["port"])
		assert.Equal(t, udpVal, m["udp"])

		s2, err := p2.ToSingleConfig(&config.ProxySetting{})
		require.NoError(t, err)
		p3, err := (&AnyTLSParser{}).ParseSingle(s2)
		require.NoError(t, err)
		m3 := clashConfigOf(t, p3)
		assert.Equal(t, "p@ss:word", m3["password"])
		assert.Equal(t, "2001:db8::1", m3["server"])
		_, err = adapter.ParseProxy(m3)
		assert.NoError(t, err)
	}

	p, err := (&AnyTLSParser{}).ParseSingle("anytls://p%40ss%3Aword@[2001:db8::1]:8443?udp=true#v6")
	require.NoError(t, err)
	m := clashConfigOf(t, p)
	assert.Equal(t, "p@ss:word", m["password"])
	assert.Equal(t, "2001:db8::1", m["server"])
	assert.Equal(t, 8443, m["port"])

	legacy, err := (&AnyTLSParser{}).ParseSingle("anytls://user:pass@1.2.3.4:443")
	require.NoError(t, err)
	assert.NotEmpty(t, clashConfigOf(t, legacy)["password"])

	_, err = (&AnyTLSParser{}).ParseSingle("anytls://pw@example.com:443?udp=maybe")
	assert.Error(t, err, "invalid non-empty udp query must be rejected")
}

func TestAnyTLSParser_ParseClashStillValidatesAndConverts(t *testing.T) {
	p, err := (&AnyTLSParser{}).ParseClash(map[string]interface{}{
		"type": "anytls", "name": "at-c", "server": "at.example.com", "port": 8443, "password": "pw",
	})
	require.NoError(t, err)
	m := clashConfigOf(t, p)
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)
}

func TestVLESSParser_RejectsInvalidEncryption(t *testing.T) {
	_, err := (&VLESSParser{}).ParseSingle("vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@example.com:443?type=tcp&encryption=bad")
	assert.Error(t, err, "ParseSingle must reject invalid encryption")

	_, err = (&VLESSParser{}).ParseClash(map[string]interface{}{
		"type": "vless", "name": "v", "server": "example.com", "port": 443,
		"uuid": "6ba7b810-9dad-11d1-80b4-00c04fd430c8", "network": "tcp", "encryption": "bad",
	})
	assert.Error(t, err, "ParseClash must reject invalid encryption")

	_, err = (&VLESSParser{}).ParseSingle("vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@example.com:443?type=tcp&encryption=none")
	assert.NoError(t, err)

	validEnc := "mlkem768x25519plus.native.1rtt." + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	_, err = (&VLESSParser{}).ParseSingle("vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@example.com:443?type=tcp&encryption=" + validEnc)
	assert.NoError(t, err)
}

func TestVLESSParser_GRPCModeOnlySetForGRPC(t *testing.T) {
	extractVLESS := func(t *testing.T, p core.ParsableProxy) *impl.VLESSProxy {
		t.Helper()
		if mp, ok := p.(*impl.MihomoProxy); ok {
			v, ok := mp.ProxyInterface.(*impl.VLESSProxy)
			require.True(t, ok)
			return v
		}
		v, ok := p.(*impl.VLESSProxy)
		require.True(t, ok)
		return v
	}

	pX, err := (&VLESSParser{}).ParseSingle("vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@example.com:443?type=xhttp&mode=stream-up&path=/x")
	require.NoError(t, err)
	vX := extractVLESS(t, pX)
	assert.Equal(t, "", vX.GRPCMode)
	assert.Equal(t, "stream-up", vX.XHTTPOpts["mode"])

	pG, err := (&VLESSParser{}).ParseSingle("vless://6ba7b810-9dad-11d1-80b4-00c04fd430c8@example.com:443?type=grpc&mode=gun&serviceName=svc")
	require.NoError(t, err)
	vG := extractVLESS(t, pG)
	assert.Equal(t, "gun", vG.GRPCMode)
}

func TestNewSchemesCaseInsensitiveRouting(t *testing.T) {
	cases := []struct {
		link      string
		wantType  string
		wantProto string
	}{
		{"NAIVE+HTTPS://u:p@naive.example.com:443#n", "naive", "https"},
		{"NAIVE+QUIC://u:p@naive.example.com:8443#q", "naive", "quic"},
		{"NAIVE+HTTP://u:p@naive.example.com:8080#h", "naive", "http"},
		{"MIERUS://u:p@example.com?port=6666&protocol=TCP#m", "mieru", ""},
	}
	for _, tc := range cases {
		p, err := ParseProxy(tc.link)
		require.NoError(t, err, "uppercase scheme must route: %s", tc.link)
		m := clashConfigOf(t, p)
		assert.Equal(t, tc.wantType, m["type"])
		if tc.wantProto != "" {
			assert.Equal(t, tc.wantProto, m["protocol"])
		}
		_, err = adapter.ParseProxy(m)
		assert.NoError(t, err)
	}

	_, err := (&NaiveParser{}).ParseSingle("NAIVE+HTTPS://u:p@naive.example.com:443")
	assert.NoError(t, err)
	_, err = (&MieruParser{}).ParseSingle("MIERUS://u:p@example.com?port=6666&protocol=TCP")
	assert.NoError(t, err)
}
