package impl

import (
	"encoding/json"
	"fmt"
	"log"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/metacubex/mihomo/constant"

	"gopkg.in/yaml.v3"
)

type MihomoProxy struct {
	core.ProxyInterface
	Clash   constant.Proxy         `yaml:"-" json:"-"`
	Options map[string]interface{} `yaml:"-" json:"-"`
}

var noTLSOverrides = map[string]bool{
	"wireguard":  true,
	"socks5":     true,
	"ssh":        true,
	"mieru":      true,
	"sudoku":     true,
	"naive":      true,
	"easytier":   true,
	"tailscale":  true,
	"zerotier":   true,
	"openvpn":    true,
	"shadowquic": true,
	"snell":      true,
}

func tlsDefaultsAllowed(proxyType string) bool {
	return !noTLSOverrides[proxyType]
}

func (m *MihomoProxy) ToSingleConfig(opts *config.ProxySetting) (string, error) {
	if m.ProxyInterface == nil {
		return "", fmt.Errorf("Plain proxy is not set")
	}
	if p, ok := m.ProxyInterface.(core.ParsableProxy); ok {
		return p.ToSingleConfig(opts)
	}
	return "", fmt.Errorf("ToSingleConfig not supported for proxy type %s", m.GetType())
}

func (m *MihomoProxy) ToClashConfig(opts *config.ProxySetting) (map[string]interface{}, error) {
	var generated map[string]interface{}
	var err error

	if p, ok := m.ProxyInterface.(core.ClashConvertableMixin); ok {
		generated, err = p.ToClashConfig(opts)
		if err != nil {
			return nil, err
		}
	}

	if m.Options != nil {
		merged := mergeProxyOptionMaps(m.Options, generated)
		merged["name"] = m.GetRemark()

		if opts != nil {
			if _, ok := merged["udp"]; !ok && opts.UDP != nil {
				merged["udp"] = *opts.UDP
			}
			if _, ok := merged["tfo"]; !ok && opts.TFO != nil {
				merged["tfo"] = *opts.TFO
			}
			if _, ok := merged["skip-cert-verify"]; !ok && opts.SCV != nil && tlsDefaultsAllowed(m.GetType()) {
				merged["skip-cert-verify"] = *opts.SCV
			}
			if _, ok := merged["tls13"]; !ok && opts.TLS13 != nil && tlsDefaultsAllowed(m.GetType()) {
				merged["tls13"] = *opts.TLS13
			}
		}

		return merged, nil
	}

	if generated != nil {
		return generated, nil
	}

	options, err := m.proxyOptions()
	if err != nil {
		log.Printf("failed to get proxy options: %v", err)
		return nil, err
	}
	return options, nil
}

func asAnyMap(v interface{}) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[string]string:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[k] = val
		}
		return out, true
	case map[string][]string:
		out := make(map[string]any, len(m))
		for k, val := range m {
			cp := make([]string, len(val))
			copy(cp, val)
			out[k] = cp
		}
		return out, true
	default:
		return nil, false
	}
}

func mergeProxyOptionMaps(base, override map[string]any) map[string]any {
	merged := make(map[string]any, len(base)+len(override))
	for k, v := range base {
		merged[k] = cloneProxyOptionValue(v)
	}
	for k, v := range override {
		if ov, ok := asAnyMap(v); ok {
			if bv, ok := asAnyMap(merged[k]); ok {
				merged[k] = mergeProxyOptionMaps(bv, ov)
			} else {
				merged[k] = mergeProxyOptionMaps(nil, ov)
			}
			continue
		}
		merged[k] = cloneProxyOptionValue(v)
	}
	return merged
}

func cloneProxyOptionValue(v interface{}) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		return mergeProxyOptionMaps(nil, val)
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			out[k] = item
		}
		return out
	case map[string][]string:
		out := make(map[string][]string, len(val))
		for k, item := range val {
			cp := make([]string, len(item))
			copy(cp, item)
			out[k] = cp
		}
		return out
	case []string:
		out := make([]string, len(val))
		copy(out, val)
		return out
	case []interface{}:
		out := make([]interface{}, len(val))
		for i, item := range val {
			out[i] = cloneProxyOptionValue(item)
		}
		return out
	default:
		return v
	}
}

func (m *MihomoProxy) proxyOptions() (map[string]interface{}, error) {
	if m.Options != nil {
		return mergeProxyOptionMaps(m.Options, map[string]any{"name": m.GetRemark()}), nil
	}
	// Fallback to marshalling the Clash proxy
	b, err := m.Clash.MarshalJSON()
	if err != nil {
		return nil, err
	}
	options := make(map[string]interface{})
	err = json.Unmarshal(b, &options)
	if err != nil {
		return nil, err
	}
	return options, nil
}

func (m *MihomoProxy) MarshalYAML() (interface{}, error) {
	options, err := m.proxyOptions()
	if err != nil {
		return nil, fmt.Errorf("failed to get proxy options for YAML marshal: %w", err)
	}
	return yaml.Marshal(options)
}

func (m *MihomoProxy) ToSurgeConfig(ext *config.ProxySetting) (string, error) {
	if p, ok := m.ProxyInterface.(core.SurgeConvertableMixin); ok {
		return p.ToSurgeConfig(ext)
	}
	return "", fmt.Errorf("ToSurgeConfig not supported for proxy type %s", m.GetType())
}

func (m *MihomoProxy) ToLoonConfig(ext *config.ProxySetting) (string, error) {
	if p, ok := m.ProxyInterface.(core.LoonConvertableMixin); ok {
		return p.ToLoonConfig(ext)
	}
	return "", fmt.Errorf("ToLoonConfig not supported for proxy type %s", m.GetType())
}

func (m *MihomoProxy) ToQuantumultXConfig(ext *config.ProxySetting) (string, error) {
	if p, ok := m.ProxyInterface.(core.QuantumultXConvertableMixin); ok {
		return p.ToQuantumultXConfig(ext)
	}
	return "", fmt.Errorf("ToQuantumultXConfig not supported for proxy type %s", m.GetType())
}

func (m *MihomoProxy) ToSingboxConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	if p, ok := m.ProxyInterface.(core.SingboxConvertableMixin); ok {
		return p.ToSingboxConfig(ext)
	}
	return nil, fmt.Errorf("ToSingboxConfig not supported for proxy type %s", m.GetType())
}
