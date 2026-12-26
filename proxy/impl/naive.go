package impl

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
)

type NaiveProxy struct {
	core.BaseProxy      `yaml:",inline"`
	UserName            string                 `yaml:"username" json:"username"`
	Password            string                 `yaml:"password" json:"password"`
	Protocol            string                 `yaml:"protocol" json:"protocol"`
	SNI                 string                 `yaml:"sni" json:"sni"`
	ECHOpts             map[string]interface{} `yaml:"ech-opts" json:"ech-opts"`
	InsecureConcurrency int                    `yaml:"insecure-concurrency" json:"insecure-concurrency"`
	ExtraHeaders        string                 `yaml:"extra-headers" json:"extra-headers"`
	IdleTimeout         int                    `yaml:"idle-timeout" json:"idle-timeout"`
	TunnelTimeout       int                    `yaml:"tunnel-timeout" json:"tunnel-timeout"`
	CA                  string                 `yaml:"ca" json:"ca"`
	UDPOverTCP          *bool                  `yaml:"udp-over-tcp" json:"udp-over-tcp"`
	UDPOverTCPVersion   int                    `yaml:"udp-over-tcp-version" json:"udp-over-tcp-version"`
	Padding             *bool                  `yaml:"-" json:"-"`
}

func extraHeadersCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func (p *NaiveProxy) ToClashConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	protocol := p.Protocol
	if protocol == "" {
		protocol = "https"
	}
	options := map[string]interface{}{
		"type":     "naive",
		"name":     p.Remark,
		"server":   p.Server,
		"port":     p.Port,
		"protocol": protocol,
	}
	if p.UserName != "" {
		options["username"] = p.UserName
	}
	if p.Password != "" {
		options["password"] = p.Password
	}
	if p.SNI != "" {
		options["sni"] = p.SNI
	}
	if len(p.ECHOpts) > 0 {
		options["ech-opts"] = cloneProxyOptionValue(p.ECHOpts)
	}
	if p.InsecureConcurrency > 0 {
		options["insecure-concurrency"] = p.InsecureConcurrency
	}
	if p.ExtraHeaders != "" {
		options["extra-headers"] = extraHeadersCRLF(p.ExtraHeaders)
	}
	if p.IdleTimeout > 0 {
		options["idle-timeout"] = p.IdleTimeout
	}
	if p.TunnelTimeout > 0 {
		options["tunnel-timeout"] = p.TunnelTimeout
	}
	if p.CA != "" {
		options["ca"] = p.CA
	}
	udp := p.UDP
	if udp == nil && ext != nil && ext.UDP != nil {
		udp = ext.UDP
	}
	if udp != nil {
		options["udp"] = *udp
	}
	if p.UDPOverTCP != nil {
		options["udp-over-tcp"] = *p.UDPOverTCP
	}
	if p.UDPOverTCPVersion == 1 || p.UDPOverTCPVersion == 2 {
		options["udp-over-tcp-version"] = p.UDPOverTCPVersion
	}
	tfo := p.TFO
	if tfo == nil && ext != nil && ext.TFO != nil {
		tfo = ext.TFO
	}
	if tfo != nil {
		options["tfo"] = *tfo
	}
	if p.UnderlyingProxy != "" {
		options["dialer-proxy"] = p.UnderlyingProxy
	}
	return options, nil
}

func (p *NaiveProxy) ToSingleConfig(ext *config.ProxySetting) (string, error) {
	protocol := p.Protocol
	if protocol == "" {
		protocol = "https"
	}
	var scheme string
	switch protocol {
	case "https":
		scheme = "naive+https"
	case "quic":
		scheme = "naive+quic"
	case "http":
		scheme = "naive+http"
	default:
		return "", fmt.Errorf("naive: unsupported protocol %q", protocol)
	}

	u := &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(p.Server, strconv.Itoa(p.Port)),
	}
	if p.UserName != "" {
		u.User = url.UserPassword(p.UserName, p.Password)
	} else if p.Password != "" {
		u.User = url.User(p.Password)
	}

	q := url.Values{}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if p.InsecureConcurrency > 0 {
		q.Set("insecure-concurrency", strconv.Itoa(p.InsecureConcurrency))
	}
	if p.ExtraHeaders != "" {
		q.Set("extra-headers", extraHeadersCRLF(p.ExtraHeaders))
	}
	if p.Padding != nil {
		q.Set("padding", strconv.FormatBool(*p.Padding))
	}
	if p.IdleTimeout > 0 {
		q.Set("idle-timeout", strconv.Itoa(p.IdleTimeout))
	}
	if p.TunnelTimeout > 0 {
		q.Set("tunnel-timeout", strconv.Itoa(p.TunnelTimeout))
	}
	if p.UDP != nil {
		q.Set("udp", strconv.FormatBool(*p.UDP))
	}
	if p.UDPOverTCP != nil {
		q.Set("udp-over-tcp", strconv.FormatBool(*p.UDPOverTCP))
	}
	if p.UDPOverTCPVersion == 1 || p.UDPOverTCPVersion == 2 {
		q.Set("udp-over-tcp-version", strconv.Itoa(p.UDPOverTCPVersion))
	}
	if p.CA != "" {
		q.Set("ca", p.CA)
	}
	if echCfg, ok := p.ECHOpts["config"].(string); ok && echCfg != "" {
		q.Set("ech", echCfg)
	}
	u.RawQuery = q.Encode()
	u.Fragment = p.Remark
	return u.String(), nil
}

func (p *NaiveProxy) ToSingboxConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	protocol := p.Protocol
	if protocol == "" {
		protocol = "https"
	}
	if protocol != "https" && protocol != "quic" {
		// sing-box v1.14.11 naive outbound requires TLS and rejects cleartext http.
		return nil, fmt.Errorf("sing-box naive outbound does not support protocol %q", protocol)
	}

	outbound := map[string]interface{}{
		"type":        "naive",
		"tag":         p.Remark,
		"server":      p.Server,
		"server_port": p.Port,
	}
	tlsOpts := map[string]interface{}{
		"enabled": true,
	}
	if p.SNI != "" {
		tlsOpts["server_name"] = p.SNI
	}
	if p.CA != "" {
		tlsOpts["certificate"] = p.CA
	}
	if enabled, _ := p.ECHOpts["enable"].(bool); enabled {
		echOpts := map[string]interface{}{"enabled": true}
		if cfg, ok := p.ECHOpts["config"]; ok && cfg != nil {
			switch cfg.(type) {
			case string, []string:
				echOpts["config"] = cfg
			default:
				return nil, fmt.Errorf("naive: unsupported sing-box ech config type %T", cfg)
			}
		}
		tlsOpts["ech"] = echOpts
	}
	outbound["tls"] = tlsOpts
	if protocol == "quic" {
		outbound["quic"] = true
	}
	if p.UserName != "" {
		outbound["username"] = p.UserName
	}
	if p.Password != "" {
		outbound["password"] = p.Password
	}
	if p.InsecureConcurrency > 0 {
		outbound["insecure_concurrency"] = p.InsecureConcurrency
	}
	if p.UDPOverTCP != nil {
		uot := map[string]interface{}{
			"enabled": *p.UDPOverTCP,
		}
		if p.UDPOverTCPVersion == 1 || p.UDPOverTCPVersion == 2 {
			uot["version"] = p.UDPOverTCPVersion
		}
		outbound["udp_over_tcp"] = uot
	}
	if p.ExtraHeaders != "" {
		eh, err := naiveExtraHeadersToSingbox(p.ExtraHeaders)
		if err != nil {
			return nil, err
		}
		if len(eh) > 0 {
			outbound["extra_headers"] = eh
		}
	}
	if p.UnderlyingProxy != "" {
		outbound["detour"] = p.UnderlyingProxy
	}
	return outbound, nil
}

func naiveExtraHeadersToSingbox(raw string) (map[string]interface{}, error) {
	values := make(map[string][]string)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("naive: malformed extra-headers line without ':'")
		}
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("naive: malformed extra-headers line with empty name")
		}
		values[name] = append(values[name], strings.TrimSpace(val))
	}
	out := make(map[string]interface{}, len(values))
	for name, vals := range values {
		if len(vals) == 1 {
			out[name] = vals[0]
		} else {
			out[name] = vals
		}
	}
	return out, nil
}
