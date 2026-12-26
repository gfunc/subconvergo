package parser

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParserParseProxyMihomoFallbackParsesContentAfterScheme(t *testing.T) {
	yamlBody := "type: customfallback\nname: fb-node\nserver: 9.8.7.6\nport: 4443\n"
	line := "customfallback://" + base64.StdEncoding.EncodeToString([]byte(yamlBody))

	p, err := ParseProxy(line)
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, "customfallback", p.GetType())
	assert.Equal(t, "fb-node", p.GetRemark())
	assert.Equal(t, "9.8.7.6", p.GetServer())
	assert.Equal(t, 4443, p.GetPort())
}
