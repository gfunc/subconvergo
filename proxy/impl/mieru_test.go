package impl

import (
	"testing"

	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
)

func TestMieruProxy_InterfaceSurfaceAndClash(t *testing.T) {
	var p core.ParsableProxy = &MieruProxy{
		BaseProxy: core.BaseProxy{
			Type:   "mieru",
			Remark: "m1",
			Server: "1.2.3.4",
			Port:   6666,
		},
		Transport: "TCP",
		UserName:  "u",
		Password:  "p",
	}
	_, hasSingbox := p.(core.SingboxConvertableMixin)
	assert.False(t, hasSingbox, "MieruProxy must not implement ToSingboxConfig since sing-box has no mieru outbound")

	m := &MieruProxy{
		BaseProxy: core.BaseProxy{Type: "mieru", Remark: "mr", Server: "1.2.3.4"},
		PortRange: "9000-9001",
		Transport: "TCP",
		UserName:  "u",
		Password:  "p",
	}
	clash, err := m.ToClashConfig(nil)
	assert.NoError(t, err)
	assert.Equal(t, "TCP", clash["transport"])
	assert.Equal(t, "9000-9001", clash["port-range"])
	assert.NotContains(t, clash, "port")
	_, err = adapter.ParseProxy(clash)
	assert.NoError(t, err)
}
