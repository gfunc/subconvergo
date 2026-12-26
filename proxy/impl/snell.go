package impl

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/utils"
)

type SnellProxy struct {
	core.BaseProxy `yaml:",inline"`
	Psk            string `yaml:"psk" json:"psk"`
	Obfs           string `yaml:"obfs" json:"obfs"`
	ObfsParam      string `yaml:"obfs-opts" json:"obfs-opts"` // Clash uses obfs-opts
	Version        int    `yaml:"version" json:"version"`
	UserKey        string `yaml:"userkey" json:"userkey"`
	Mode           string `yaml:"mode" json:"mode"`
	Reuse          *bool  `yaml:"reuse" json:"reuse"`
}

func (p *SnellProxy) ToSingleConfig(ext *config.ProxySetting) (string, error) {
	// snell://server:port?psk=...&obfs=...
	params := url.Values{}
	if p.Psk != "" {
		params.Add("psk", p.Psk)
	}
	if p.Obfs != "" {
		params.Add("obfs", p.Obfs)
	}
	if p.ObfsParam != "" {
		params.Add("obfs-host", p.ObfsParam) // Usually obfs-host for http obfs
	}
	if p.Version > 0 {
		params.Add("version", fmt.Sprintf("%d", p.Version))
	}
	if p.UserKey != "" {
		params.Add("userkey", p.UserKey)
	}
	if p.Mode != "" {
		params.Add("mode", p.Mode)
	}
	if p.Reuse != nil {
		params.Add("reuse", fmt.Sprintf("%t", *p.Reuse))
	}

	link := fmt.Sprintf("snell://%s:%d?%s", p.Server, p.Port, params.Encode())
	link += fmt.Sprintf("#%s", utils.UrlEncode(p.Remark))
	return link, nil
}

func (p *SnellProxy) ToClashConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	// mihomo maps version 0 to its default (1) and rejects versions outside 1..6.
	if p.Version < 0 || p.Version > 6 {
		return nil, fmt.Errorf("snell version %d not supported in Clash", p.Version)
	}
	options := map[string]interface{}{
		"type":   "snell",
		"name":   p.Remark,
		"server": p.Server,
		"port":   p.Port,
		"psk":    p.Psk,
	}
	if p.Version > 0 {
		options["version"] = p.Version
	}
	if p.UserKey != "" {
		options["userkey"] = p.UserKey
	}
	if p.Mode != "" {
		options["mode"] = p.Mode
	}
	if p.Reuse != nil {
		options["reuse"] = *p.Reuse
	}
	var udp, tfo, scv *bool
	udp = p.UDP
	tfo = p.TFO
	scv = p.SCV

	if ext != nil {
		if udp == nil && ext.UDP != nil {
			udp = ext.UDP
		}
		if tfo == nil && ext.TFO != nil {
			tfo = ext.TFO
		}
		if scv == nil && ext.SCV != nil {
			scv = ext.SCV
		}
	}

	if p.Obfs != "" {
		obfsOpts := map[string]interface{}{
			"mode": p.Obfs,
			"host": p.ObfsParam,
		}
		if (p.Obfs == "shadow-tls" || p.Obfs == "restls") && scv != nil {
			obfsOpts["skip-cert-verify"] = *scv
		}
		options["obfs-opts"] = obfsOpts
	}

	if udp != nil {
		options["udp"] = *udp
	}
	if tfo != nil {
		options["tfo"] = *tfo
	}

	if p.UnderlyingProxy != "" {
		options["dialer-proxy"] = p.UnderlyingProxy
	}

	return options, nil
}

func (p *SnellProxy) ToSurgeConfig(ext *config.ProxySetting) (string, error) {
	parts := []string{"snell", p.Server, fmt.Sprintf("%d", p.Port), fmt.Sprintf("psk=%s", p.Psk)}
	if p.Obfs != "" {
		parts = append(parts, fmt.Sprintf("obfs=%s", p.Obfs))
		if p.ObfsParam != "" {
			parts = append(parts, fmt.Sprintf("obfs-host=%s", p.ObfsParam))
		}
	}
	if p.Version > 0 {
		parts = append(parts, fmt.Sprintf("version=%d", p.Version))
	}
	if ext.TFO != nil && *ext.TFO {
		parts = append(parts, "tfo=true")
	}
	return fmt.Sprintf("%s = %s", p.Remark, strings.Join(parts, ", ")), nil
}

func (p *SnellProxy) ToLoonConfig(ext *config.ProxySetting) (string, error) {
	return "", fmt.Errorf("snell not supported in Loon")
}

func (p *SnellProxy) ToQuantumultXConfig(ext *config.ProxySetting) (string, error) {
	return "", fmt.Errorf("snell not supported in Quantumult X")
}

func (p *SnellProxy) ToSingboxConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	return nil, fmt.Errorf("snell not supported in sing-box")
}
