package impl

import (
	"net/url"
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVLESSProxy_XHTTPModeAndPathSingleSource(t *testing.T) {
	t.Run("GRPCMode never leaks into xhttp mode", func(t *testing.T) {
		p := &VLESSProxy{
			BaseProxy: core.BaseProxy{Type: "vless", Remark: "x1", Server: "example.com", Port: 443},
			UUID:      "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
			Network:   "xhttp",
			GRPCMode:  "packet-up",
			XHTTPOpts: map[string]interface{}{"path": "/x"},
		}
		m, err := p.ToClashConfig(&config.ProxySetting{})
		require.NoError(t, err)
		xo, ok := m["xhttp-opts"].(map[string]interface{})
		require.True(t, ok)
		assert.NotContains(t, xo, "mode")

		s, err := p.ToSingleConfig(&config.ProxySetting{})
		require.NoError(t, err)
		u, err := url.Parse(s)
		require.NoError(t, err)
		assert.Equal(t, "", u.Query().Get("mode"))
	})

	t.Run("XHTTPOpts mode wins over GRPCMode and struct path override rule is consistent", func(t *testing.T) {
		p := &VLESSProxy{
			BaseProxy: core.BaseProxy{Type: "vless", Remark: "x2", Server: "example.com", Port: 443},
			UUID:      "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
			Network:   "xhttp",
			Path:      "/struct-path",
			GRPCMode:  "gun",
			XHTTPOpts: map[string]interface{}{"path": "/map-path", "mode": "stream-up"},
		}
		m, err := p.ToClashConfig(&config.ProxySetting{})
		require.NoError(t, err)
		xo, ok := m["xhttp-opts"].(map[string]interface{})
		require.True(t, ok)
		assert.Equal(t, "stream-up", xo["mode"])
		assert.Equal(t, "/struct-path", xo["path"])

		s, err := p.ToSingleConfig(&config.ProxySetting{})
		require.NoError(t, err)
		u, err := url.Parse(s)
		require.NoError(t, err)
		assert.Equal(t, "stream-up", u.Query().Get("mode"))
		assert.Equal(t, "/struct-path", u.Query().Get("path"))
	})
}
