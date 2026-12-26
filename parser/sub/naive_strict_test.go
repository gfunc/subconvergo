package sub

import (
	"net/url"
	"testing"

	"github.com/gfunc/subconvergo/config"
	proxyParser "github.com/gfunc/subconvergo/parser/proxy"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
	"github.com/metacubex/mihomo/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestNaiveColonlessUserinfoIsPasswordAcrossRoundTrips(t *testing.T) {
	for _, link := range []string{
		"naive+https://onlypass@pass.example.com:443#only",
		"naive+https://:onlypass@pass.example.com:443#colononly",
	} {
		p, err := proxyParser.ParseProxy(link)
		require.NoError(t, err)
		require.NotNil(t, p)

		m := toClashMap(t, p)
		assert.Equal(t, "onlypass", m["password"])
		assert.NotContains(t, m, "username")

		s1 := toSingleString(t, p)
		u1, err := url.Parse(s1)
		require.NoError(t, err)
		assert.Equal(t, "onlypass", u1.User.Username())
		_, hasColon := u1.User.Password()
		assert.False(t, hasColon)

		p2, err := proxyParser.ParseProxy(s1)
		require.NoError(t, err)
		m2 := toClashMap(t, p2)
		s2 := toSingleString(t, p2)

		p3, err := proxyParser.ParseProxy(s2)
		require.NoError(t, err)
		m3 := toClashMap(t, p3)

		for gen, genMap := range []map[string]interface{}{m, m2, m3} {
			assert.Equal(t, "onlypass", genMap["password"], "gen %d password", gen+1)
			assert.NotContains(t, genMap, "username", "gen %d username", gen+1)
		}
		assert.Equal(t, s1, s2)
	}
}

func TestNaiveExtraHeadersURICRLFRoundTrip(t *testing.T) {
	for _, rawInput := range []string{"X-A: 1\r\nX-B: 2", "X-A: 1\nX-B: 2"} {
		q := url.Values{}
		q.Set("extra-headers", rawInput)
		link := "naive+https://u:p@eh.example.com:443?" + q.Encode() + "#eh"

		p, err := proxyParser.ParseProxy(link)
		require.NoError(t, err)
		m := toClashMap(t, p)
		assert.Equal(t, "X-A: 1\r\nX-B: 2", m["extra-headers"])

		s := toSingleString(t, p)
		u, err := url.Parse(s)
		require.NoError(t, err)
		assert.Equal(t, "X-A: 1\r\nX-B: 2", u.Query().Get("extra-headers"))
		assert.Contains(t, u.RawQuery, "%0D%0A")

		p2, err := proxyParser.ParseProxy(s)
		require.NoError(t, err)
		m2 := toClashMap(t, p2)
		assert.Equal(t, "X-A: 1\r\nX-B: 2", m2["extra-headers"])
		_, err = adapter.ParseProxy(m2)
		assert.NoError(t, err)
	}
}

func TestNaiveClashExtraHeadersStorageLFAndOutputCRLFIdempotent(t *testing.T) {
	node := map[string]interface{}{
		"name": "naive-eh", "type": "naive", "server": "eh.example.com", "port": 443,
		"username": "u", "password": "p", "extra-headers": "X-A: 1\r\nX-B: 2",
	}
	yamlBytes, err := yaml.Marshal(map[string]interface{}{"proxies": []map[string]interface{}{node}})
	require.NoError(t, err)

	content, err := ParseSubscription(string(yamlBytes))
	require.NoError(t, err)
	require.Len(t, content.Proxies, 1)

	mp, ok := content.Proxies[0].(*impl.MihomoProxy)
	require.True(t, ok)
	rawStored, _ := mp.Options["extra-headers"].(string)
	assert.NotContains(t, rawStored, "\r", "m.Options must not hold CR characters")
	assert.Contains(t, rawStored, "\n")

	c1, err := mp.ToClashConfig(&config.ProxySetting{})
	require.NoError(t, err)
	c2, err := mp.ToClashConfig(&config.ProxySetting{})
	require.NoError(t, err)
	assert.Equal(t, "X-A: 1\r\nX-B: 2", c1["extra-headers"])
	assert.Equal(t, c1, c2)

	rawAfter, _ := mp.Options["extra-headers"].(string)
	assert.Equal(t, rawStored, rawAfter)
}

func TestNaiveExtraHeadersRejectsBareCR(t *testing.T) {
	q := url.Values{}
	q.Set("extra-headers", "X-A: 1\rX-B: 2")
	link := "naive+https://u:p@eh.example.com:443?" + q.Encode()
	_, err := (&proxyParser.NaiveParser{}).ParseSingle(link)
	assert.Error(t, err, "ParseSingle must reject bare CR in extra-headers")
	_, err = proxyParser.ParseProxy(link)
	assert.Error(t, err, "ParseProxy must reject bare CR in extra-headers")

	yamlBytes, err := yaml.Marshal(map[string]interface{}{
		"proxies": []map[string]interface{}{{
			"name": "bare-cr", "type": "naive", "server": "eh.example.com", "port": 443,
			"username": "u", "password": "p", "extra-headers": "X-A: 1\rX-B: 2",
		}},
	})
	require.NoError(t, err)
	content, err := ParseSubscription(string(yamlBytes))
	if err == nil {
		assert.Empty(t, content.Proxies, "Clash naive node with bare CR must not be accepted")
	}
}

func TestNaivePaddingURIOnly(t *testing.T) {
	for _, rawVal := range []string{"true", "false", "1", "0"} {
		p, err := (&proxyParser.NaiveParser{}).ParseSingle("naive+https://u:p@pad.example.com:443?padding=" + rawVal)
		require.NoError(t, err)

		m := toClashMap(t, p)
		assert.NotContains(t, m, "padding")
		_, err = adapter.ParseProxy(m)
		assert.NoError(t, err)

		sbMixin, ok := p.(core.SingboxConvertableMixin)
		require.True(t, ok)
		sb, err := sbMixin.ToSingboxConfig(&config.ProxySetting{})
		require.NoError(t, err)
		assert.NotContains(t, sb, "padding")

		s := toSingleString(t, p)
		u, err := url.Parse(s)
		require.NoError(t, err)
		assert.NotEmpty(t, u.Query().Get("padding"))

		p2, err := proxyParser.ParseProxy(s)
		require.NoError(t, err)
		s2 := toSingleString(t, p2)
		u2, err := url.Parse(s2)
		require.NoError(t, err)
		assert.Equal(t, u.Query().Get("padding"), u2.Query().Get("padding"))
	}

	_, err := (&proxyParser.NaiveParser{}).ParseSingle("naive+https://u:p@pad.example.com:443?padding=maybe")
	assert.Error(t, err)
}

func TestNaiveParseSingleRejectsInvalidNumericAndEnumQueryParams(t *testing.T) {
	badQueries := []string{
		"insecure-concurrency=abc",
		"insecure-concurrency=-1",
		"idle-timeout=abc",
		"idle-timeout=-1",
		"tunnel-timeout=-1",
		"tunnel-timeout=abc",
		"udp-over-tcp-version=3",
		"udp-over-tcp-version=abc",
		"udp=maybe",
	}
	for _, bq := range badQueries {
		t.Run(bq, func(t *testing.T) {
			_, err := (&proxyParser.NaiveParser{}).ParseSingle("naive+https://u:p@n.example.com:443?" + bq)
			assert.Error(t, err)
			_, err = proxyParser.ParseProxy("naive+https://u:p@n.example.com:443?" + bq)
			assert.Error(t, err)
		})
	}
}
