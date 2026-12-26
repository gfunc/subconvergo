package impl

import (
	"fmt"
	"sync"
	"testing"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestMihomoProxy_MergeTypedOptionMaps(t *testing.T) {
	options := map[string]interface{}{
		"type": "vless",
		"ws-opts": map[string]interface{}{
			"path": "/orig",
			"headers": map[string]interface{}{
				"Host":     "ws.example.com",
				"X-Custom": "keep-me",
			},
		},
		"http-opts": map[string]interface{}{
			"headers": map[string]interface{}{
				"Host":   []interface{}{"http.example.com"},
				"X-Keep": []interface{}{"keep-http"},
			},
		},
	}
	inner := &partialClashProxy{
		BaseProxy: core.BaseProxy{Type: "vless", Remark: "merged", Server: "example.com", Port: 443},
		out: map[string]interface{}{
			"type": "vless",
			"ws-opts": map[string]interface{}{
				"path":    "/ws",
				"headers": map[string]string{"Host": "override.example.com"},
			},
			"http-opts": map[string]interface{}{
				"headers": map[string][]string{"Host": {"http.example.com"}},
			},
		},
	}
	m := &MihomoProxy{ProxyInterface: inner, Options: options}

	merged, err := m.ToClashConfig(&config.ProxySetting{})
	require.NoError(t, err)

	wsOpts, ok := merged["ws-opts"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, "/ws", wsOpts["path"])
	wsHeaders, ok := wsOpts["headers"].(map[string]interface{})
	require.True(t, ok, "merged ws headers should be map[string]interface{}, got %T", wsOpts["headers"])
	if ok {
		assert.Equal(t, "override.example.com", wsHeaders["Host"])
		assert.Equal(t, "keep-me", wsHeaders["X-Custom"])
	}

	httpOpts, ok := merged["http-opts"].(map[string]interface{})
	require.True(t, ok)
	httpHeaders, ok := httpOpts["headers"].(map[string]interface{})
	require.True(t, ok, "merged http headers should be map[string]interface{}, got %T", httpOpts["headers"])
	if ok {
		assert.Contains(t, httpHeaders, "X-Keep")
		assert.Equal(t, []string{"http.example.com"}, httpHeaders["Host"])
	}
}

func TestMihomoProxy_ToClashConfig_CloneDoesNotAliasSlices(t *testing.T) {
	alpn := []string{"h2", "http/1.1"}
	nested := []string{"s1", "s2"}
	hvals := map[string][]string{"Host": {"h.example"}}
	deepList := []string{"in-map-1"}
	options := map[string]interface{}{
		"type":        "trojan",
		"alpn":        alpn,
		"http-opts":   map[string]interface{}{"headers": hvals},
		"custom-list": []interface{}{nested, map[string]interface{}{"inner": deepList}},
	}
	m := &MihomoProxy{
		ProxyInterface: &core.BaseProxy{Type: "trojan", Remark: "alias", Server: "h", Port: 443},
		Options:        options,
	}

	merged, err := m.ToClashConfig(&config.ProxySetting{})
	require.NoError(t, err)

	gotAlpn, ok := merged["alpn"].([]string)
	require.True(t, ok)
	gotAlpn[0] = "MUTATED"

	httpOpts, ok := merged["http-opts"].(map[string]interface{})
	require.True(t, ok)
	gotHeaders, ok := httpOpts["headers"].(map[string]interface{})
	require.True(t, ok)
	gotHostVals, ok := gotHeaders["Host"].([]string)
	require.True(t, ok)
	gotHostVals[0] = "MUTATED"

	customList, ok := merged["custom-list"].([]interface{})
	require.True(t, ok)
	nestedSlice, ok := customList[0].([]string)
	require.True(t, ok)
	nestedSlice[0] = "MUTATED"
	innerMap, ok := customList[1].(map[string]interface{})
	require.True(t, ok)
	innerList, ok := innerMap["inner"].([]string)
	require.True(t, ok)
	innerList[0] = "MUTATED"

	assert.Equal(t, []string{"h2", "http/1.1"}, alpn)
	assert.Equal(t, "h.example", hvals["Host"][0])
	assert.Equal(t, []string{"s1", "s2"}, nested)
	assert.Equal(t, []string{"in-map-1"}, deepList)

	again, err := m.ToClashConfig(&config.ProxySetting{})
	require.NoError(t, err)
	againAlpn, ok := again["alpn"].([]string)
	require.True(t, ok)
	assert.Equal(t, "h2", againAlpn[0])
}

func TestMihomoProxy_MarshalYAMLConcurrentNoRace(t *testing.T) {
	m := &MihomoProxy{
		ProxyInterface: &core.BaseProxy{Type: "trojan", Remark: "race-remark", Server: "example.com", Port: 443},
		Options: map[string]interface{}{
			"type":    "trojan",
			"name":    "orig-name",
			"ws-opts": map[string]interface{}{"path": "/ws"},
			"alpn":    []string{"h2"},
		},
	}

	workers := 16
	iterations := 20
	if !raceDetectorEnabled {
		workers = 1
		iterations = 1
	}
	out := make([][]byte, workers*iterations)
	errs := make([]error, workers*iterations)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				idx := w*iterations + i
				raw, err := m.MarshalYAML()
				if err != nil {
					errs[idx] = err
					continue
				}
				b, ok := raw.([]byte)
				if !ok {
					errs[idx] = fmt.Errorf("MarshalYAML returned %T, want []byte", raw)
					continue
				}
				out[idx] = b
			}
		}(w)
	}
	wg.Wait()

	for i := 0; i < len(errs); i++ {
		require.NoError(t, errs[i])
		var doc map[string]interface{}
		require.NoError(t, yaml.Unmarshal(out[i], &doc))
		assert.Equal(t, "race-remark", doc["name"])
	}
	assert.Equal(t, "orig-name", m.Options["name"])
}
