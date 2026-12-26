package utils_test

import (
	"bytes"
	"log"
	"testing"

	"github.com/gfunc/subconvergo/parser/proxy"
	"github.com/gfunc/subconvergo/parser/utils"
	"github.com/gfunc/subconvergo/proxy/impl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsPemFieldOnlyPEMAndKeyMaterial(t *testing.T) {
	for _, key := range []string{
		"certificate", "private-key", "ca", "public-key", "pre-shared-key",
		"cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
	} {
		assert.True(t, utils.IsPemField(key), "expected %q to be a PEM/key field", key)
	}
	for _, key := range []string{"extra-headers", "name", "password", "server"} {
		assert.False(t, utils.IsPemField(key), "expected %q not to be a PEM/key field", key)
	}
}

func TestToMihomoProxyFromClashKeepsKeyAndHeaderNewlines(t *testing.T) {
	staticKey := "-----BEGIN OpenVPN Static key V1-----\n00112233\n44556677\n-----END OpenVPN Static key V1-----\n"
	opts := map[string]interface{}{
		"type":          "naive",
		"name":          "n\node",
		"extra-headers": "X-A: 1\r\nX-B: 2",
		"tls-crypt":     staticKey,
		"ca":            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	}
	out, err := utils.ToMihomoProxyFromClash(&impl.VLESSProxy{}, opts)
	require.NoError(t, err)
	mp, ok := out.(*impl.MihomoProxy)
	require.True(t, ok)

	assert.Equal(t, "X-A: 1\nX-B: 2", mp.Options["extra-headers"])
	assert.Equal(t, staticKey, mp.Options["tls-crypt"])
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", mp.Options["ca"])
	assert.Equal(t, "node", mp.Options["name"])
}

func TestToMihomoProxyAdapterFailureLogsDoNotLeakSecrets(t *testing.T) {
	oldWriter := log.Writer()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	_, _ = (&proxy.MieruParser{}).ParseSingle("mierus://user:MIERU-SECRET-PW@1.2.3.4?port=6666&protocol=TCP&multiplexing=INVALID_LEVEL")
	_, _ = (&proxy.SnellParser{}).ParseSingle("snell://1.2.3.4:8388?psk=SNELL-SECRET-PSK-123&version=6&mode=bad-mode")

	require.NotEmpty(t, buf.String(), "expected adapter failure log lines to be emitted")
	assert.NotContains(t, buf.String(), "MIERU-SECRET-PW")
	assert.NotContains(t, buf.String(), "SNELL-SECRET-PSK-123")
}
