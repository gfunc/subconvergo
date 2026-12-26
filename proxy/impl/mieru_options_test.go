package impl

import (
	"testing"

	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMieruProxy_ToClashConfig_TransportValidation(t *testing.T) {
	base := func(tr string) *MieruProxy {
		return &MieruProxy{
			BaseProxy: core.BaseProxy{Type: "mieru", Remark: "m", Server: "example.com", Port: 6666},
			Transport: tr,
			UserName:  "u",
			Password:  "p",
		}
	}

	for _, bad := range []string{"", "SCTP", "bogus"} {
		_, err := base(bad).ToClashConfig(nil)
		require.Error(t, err, "expected error for transport %q", bad)
		assert.Contains(t, err.Error(), "transport must be TCP or UDP")
	}

	for in, want := range map[string]string{"tcp": "TCP", "udp": "UDP", "TCP": "TCP", "UDP": "UDP"} {
		m, err := base(in).ToClashConfig(nil)
		require.NoError(t, err)
		assert.Equal(t, want, m["transport"])
	}
}
