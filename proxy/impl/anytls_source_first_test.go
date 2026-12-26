package impl

import (
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnyTLSProxy_SourceFirstSCVAndTFO(t *testing.T) {
	nodeFalse := false
	gTrue := true
	gFalse := false

	t.Run("node false wins over global true in clash and singbox", func(t *testing.T) {
		p := &AnyTLSProxy{
			BaseProxy: core.BaseProxy{Type: "anytls", Remark: "at", Server: "1.2.3.4", Port: 443, SCV: &nodeFalse, TFO: &nodeFalse},
			Password:  "pw",
		}
		m, err := p.ToClashConfig(&config.ProxySetting{SCV: &gTrue, TFO: &gTrue})
		require.NoError(t, err)
		assert.Equal(t, false, m["skip-cert-verify"])
		assert.Equal(t, false, m["tfo"])

		sb, err := p.ToSingboxConfig(&config.ProxySetting{SCV: &gTrue, TFO: &gTrue})
		require.NoError(t, err)
		assert.NotContains(t, sb, "tcp_fast_open")
		tls, ok := sb["tls"].(map[string]interface{})
		require.True(t, ok)
		assert.NotContains(t, tls, "insecure")
	})

	t.Run("node nil inherits global in clash and singbox", func(t *testing.T) {
		p := &AnyTLSProxy{
			BaseProxy: core.BaseProxy{Type: "anytls", Remark: "at-nil", Server: "1.2.3.4", Port: 443},
			Password:  "pw",
		}
		m, err := p.ToClashConfig(&config.ProxySetting{SCV: &gTrue, TFO: &gTrue})
		require.NoError(t, err)
		assert.Equal(t, true, m["skip-cert-verify"])
		assert.Equal(t, true, m["tfo"])

		sb, err := p.ToSingboxConfig(&config.ProxySetting{SCV: &gTrue, TFO: &gTrue})
		require.NoError(t, err)
		assert.Equal(t, true, sb["tcp_fast_open"])
		tls := sb["tls"].(map[string]interface{})
		assert.Equal(t, true, tls["insecure"])
	})

	t.Run("node true wins over global false", func(t *testing.T) {
		p := &AnyTLSProxy{
			BaseProxy: core.BaseProxy{Type: "anytls", Remark: "at-t", Server: "1.2.3.4", Port: 443, SCV: &gTrue, TFO: &gTrue},
			Password:  "pw",
		}
		m, err := p.ToClashConfig(&config.ProxySetting{SCV: &gFalse, TFO: &gFalse})
		require.NoError(t, err)
		assert.Equal(t, true, m["skip-cert-verify"])
		assert.Equal(t, true, m["tfo"])
	})

	t.Run("nil ext does not panic", func(t *testing.T) {
		p := &AnyTLSProxy{
			BaseProxy: core.BaseProxy{Type: "anytls", Remark: "at-noext", Server: "1.2.3.4", Port: 443, SCV: &gTrue},
			Password:  "pw",
		}
		assert.NotPanics(t, func() {
			m, err := p.ToClashConfig(nil)
			assert.NoError(t, err)
			if m != nil {
				assert.Equal(t, true, m["skip-cert-verify"])
			}
		})
	})
}
