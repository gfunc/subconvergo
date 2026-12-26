package sub

import (
	"encoding/base64"
	"testing"

	genCore "github.com/gfunc/subconvergo/generator/core"
	genImpl "github.com/gfunc/subconvergo/generator/impl"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
	"github.com/stretchr/testify/assert"
)

func decodeMixedOutput(t *testing.T, encoded string) string {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	assert.NoError(t, err)
	return string(decoded)
}

func TestMixedGenerator_DoesNotEmitMihomoPseudoLinks(t *testing.T) {
	proxies := []core.ProxyInterface{
		&impl.MihomoProxy{
			ProxyInterface: &core.BaseProxy{Type: "sudoku", Remark: "sudoku-node", Server: "1.2.3.4", Port: 443},
			Options: map[string]interface{}{
				"type":   "sudoku",
				"name":   "sudoku-node",
				"server": "1.2.3.4",
				"port":   443,
			},
		},
		&impl.MihomoProxy{
			ProxyInterface: &impl.ShadowsocksProxy{
				BaseProxy:     core.BaseProxy{Type: "ss", Remark: "ss-node", Server: "1.2.3.4", Port: 8388},
				Password:      "pw",
				EncryptMethod: "aes-256-gcm",
			},
		},
	}
	gen := &genImpl.SingleGenerator{Target: "mixed"}
	out, err := gen.Generate(proxies, nil, nil, nil, genCore.GeneratorOptions{})
	assert.NoError(t, err)
	decoded := decodeMixedOutput(t, out)
	assert.NotContains(t, decoded, "sudoku://")
	assert.Contains(t, decoded, "ss://")
}
