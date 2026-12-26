package proxy

import (
	"net/url"
	"testing"

	"github.com/enfein/mieru/v3/pkg/appctl"
	"github.com/gfunc/subconvergo/config"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMieruParser_RejectsPortConflictAndEnforcesTransport(t *testing.T) {
	bothPorts := map[string]interface{}{
		"type": "mieru", "name": "m", "server": "example.com",
		"port": 6666, "port-range": "7000-7001", "transport": "TCP",
		"username": "u", "password": "p",
	}
	_, err := (&MieruParser{}).ParseClash(bothPorts)
	assert.Error(t, err, "both port and port-range must be rejected, never silently zero port")

	missingTransport := map[string]interface{}{
		"type": "mieru", "name": "m", "server": "example.com", "port": 6666,
		"username": "u", "password": "p",
	}
	_, err = (&MieruParser{}).ParseClash(missingTransport)
	assert.Error(t, err, "missing transport in Clash mieru must be rejected")

	badTransport := map[string]interface{}{
		"type": "mieru", "name": "m", "server": "example.com", "port": 6666, "transport": "SCTP",
		"username": "u", "password": "p",
	}
	_, err = (&MieruParser{}).ParseClash(badTransport)
	assert.Error(t, err)

	lowerUDP := map[string]interface{}{
		"type": "mieru", "name": "m", "server": "example.com", "port": 6666, "transport": "udp",
		"username": "u", "password": "p",
	}
	p, err := (&MieruParser{}).ParseClash(lowerUDP)
	require.NoError(t, err)
	m := clashConfigOf(t, p)
	assert.Equal(t, "UDP", m["transport"])
	_, err = adapter.ParseProxy(m)
	assert.NoError(t, err)
}

func TestMieruParser_MTUValidation(t *testing.T) {
	for _, badMTU := range []string{"abc", "0", "-1400"} {
		_, err := (&MieruParser{}).ParseSingle("mierus://u:p@example.com?port=6666&protocol=TCP&mtu=" + badMTU)
		assert.Error(t, err, "expected mtu=%s to be rejected", badMTU)
	}
}

func TestMieruURIProfileAndMTUAndOfficialClientCompat(t *testing.T) {
	cases := []struct {
		name        string
		link        string
		wantProfile string
		wantMTU     string
		wantMTUInt  int32
		wantPort    int32
		wantProto   string
		hasTP       bool
	}{
		{
			name:        "explicit profile and mtu with traffic pattern",
			link:        "mierus://u:p@example.com?port=6666&protocol=TCP&mtu=1400&profile=prof1&traffic-pattern=CCoQARoECAEQCiIYCAMQASoIMDAwMTAyMDMqCDA0MDUwNjA3",
			wantProfile: "prof1",
			wantMTU:     "1400",
			wantMTUInt:  1400,
			wantPort:    6666,
			wantProto:   "TCP",
			hasTP:       true,
		},
		{
			name:        "default profile when omitted",
			link:        "mierus://u:p@example.com?port=7000&protocol=UDP",
			wantProfile: "default",
			wantMTU:     "",
			wantMTUInt:  0,
			wantPort:    7000,
			wantProto:   "UDP",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := (&MieruParser{}).ParseSingle(tc.link)
			require.NoError(t, err)

			s, err := p.ToSingleConfig(&config.ProxySetting{})
			require.NoError(t, err)

			u, err := url.Parse(s)
			require.NoError(t, err)
			assert.Equal(t, tc.wantProfile, u.Query().Get("profile"))
			assert.Equal(t, tc.wantMTU, u.Query().Get("mtu"))

			m := clashConfigOf(t, p)
			assert.NotContains(t, m, "mtu")
			assert.NotContains(t, m, "profile")
			_, err = adapter.ParseProxy(m)
			assert.NoError(t, err)

			prof, err := appctl.URLToClientProfile(s)
			require.NoError(t, err, "official mieru appctl.URLToClientProfile must accept emitted link")
			assert.Equal(t, tc.wantProfile, prof.GetProfileName())
			assert.Equal(t, "u", prof.GetUser().GetName())
			assert.Equal(t, "p", prof.GetUser().GetPassword())
			require.Len(t, prof.GetServers(), 1)
			require.Len(t, prof.GetServers()[0].GetPortBindings(), 1)
			binding := prof.GetServers()[0].GetPortBindings()[0]
			assert.Equal(t, tc.wantMTUInt, prof.GetMtu())
			assert.Equal(t, tc.wantPort, binding.GetPort())
			assert.Equal(t, tc.wantProto, binding.GetProtocol().String())
			if tc.hasTP {
				assert.NotNil(t, prof.GetTrafficPattern())
			}

			p2, err := (&MieruParser{}).ParseSingle(s)
			require.NoError(t, err)
			s2, err := p2.ToSingleConfig(&config.ProxySetting{})
			require.NoError(t, err)
			assert.Equal(t, s, s2)
		})
	}
}
