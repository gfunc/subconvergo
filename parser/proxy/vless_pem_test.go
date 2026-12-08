package proxy

import (
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"gopkg.in/yaml.v3"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The real path: the vless parser copies certificate/private-key into typed
// struct fields, and SanitizeProxy walks those via reflection. PEM must
// survive there too — the Options-map whitelist alone was not enough.
func TestVlessParseClash_KeepsPemNewlines(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nMIIBVjCB\n-----END CERTIFICATE-----\n"
	key := "-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----\n"
	src := map[string]interface{}{
		"name": "v\n[rewrite_local]", "type": "vless", "server": "1.2.3.4", "port": 443,
		"uuid": "u", "tls": true, "certificate": pem, "private-key": key, "ca": pem,
	}
	out, err := (&VLESSParser{}).ParseClash(src)
	require.NoError(t, err)

	// ParseClash keeps PEM in the typed struct; assert on the emitted
	// Clash map (ToClashConfig), which is what the generator serialises.
	cc, ok := out.(core.ClashConvertableMixin)
	require.True(t, ok)
	opts, err := cc.ToClashConfig(&config.ProxySetting{})
	require.NoError(t, err)
	assert.Equal(t, pem, opts["certificate"], "PEM must keep newlines through parse → ToClashConfig")
	assert.Equal(t, key, opts["private-key"])
	// ca is not a typed VLESS field: ParseClash keeps it only in Options, and
	// ToClashConfig rebuilds from the struct — so it is absent here by design.
	// The Options path is covered by TestToMihomoProxy_KeepsNewlinesInPemFields.
	assert.Equal(t, "v[rewrite_local]", opts["name"], "non-PEM field still stripped")

	// and the YAML the generator actually writes must carry real line breaks
	y, err := yaml.Marshal(opts)
	require.NoError(t, err)
	assert.Contains(t, string(y), "certificate: |\n    -----BEGIN CERTIFICATE-----\n    MIIBVjCB\n    -----END CERTIFICATE-----", "marshalled YAML keeps PEM line breaks")
	assert.Contains(t, string(y), "private-key: |", "private-key also emitted as a literal block")
}
