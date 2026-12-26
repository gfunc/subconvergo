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

// AnyTLSProxy represents an AnyTLS proxy
type AnyTLSProxy struct {
	core.BaseProxy           `yaml:",inline"`
	Password                 string   `yaml:"password" json:"password"`
	SNI                      string   `yaml:"sni" json:"sni"`
	Alpn                     []string `yaml:"alpn" json:"alpn"`
	Fingerprint              string   `yaml:"fingerprint" json:"fingerprint"`
	IdleSessionCheckInterval int      `yaml:"idle_session_check_interval" json:"idle_session_check_interval"`
	IdleSessionTimeout       int      `yaml:"idle_session_timeout" json:"idle_session_timeout"`
	MinIdleSession           int      `yaml:"min_idle_session" json:"min_idle_session"`
}

func (p *AnyTLSProxy) ToSingleConfig(ext *config.ProxySetting) (string, error) {
	u := &url.URL{
		Scheme: "anytls",
		Host:   net.JoinHostPort(p.Server, strconv.Itoa(p.Port)),
		User:   url.User(p.Password),
	}

	values := url.Values{}
	if p.SNI != "" {
		values.Add("peer", p.SNI)
	}
	if len(p.Alpn) > 0 {
		values.Add("alpn", strings.Join(p.Alpn, ","))
	}
	if p.Fingerprint != "" {
		values.Add("hpkp", p.Fingerprint)
	}
	if p.TFO != nil && *p.TFO {
		values.Add("tfo", "1")
	}
	if p.SCV != nil && *p.SCV {
		values.Add("insecure", "1")
	}
	if p.UDP != nil {
		values.Add("udp", strconv.FormatBool(*p.UDP))
	}
	if p.IdleSessionCheckInterval != 0 {
		values.Add("idle_session_check_interval", strconv.Itoa(p.IdleSessionCheckInterval))
	}
	if p.IdleSessionTimeout != 0 {
		values.Add("idle_session_timeout", strconv.Itoa(p.IdleSessionTimeout))
	}
	if p.MinIdleSession != 0 {
		values.Add("min_idle_session", strconv.Itoa(p.MinIdleSession))
	}
	u.RawQuery = values.Encode()
	u.Fragment = p.Remark

	return u.String(), nil
}

func (p *AnyTLSProxy) ToClashConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	options := map[string]interface{}{
		"type":   "anytls",
		"name":   p.Remark,
		"server": p.Server,
		"port":   p.Port,
	}

	if p.Password != "" {
		options["password"] = p.Password
	}
	if p.SNI != "" {
		options["sni"] = p.SNI
	}
	if len(p.Alpn) > 0 {
		options["alpn"] = p.Alpn
	}
	if p.Fingerprint != "" {
		options["fingerprint"] = p.Fingerprint
	}
	if p.IdleSessionCheckInterval != 0 {
		options["idle-session-check-interval"] = p.IdleSessionCheckInterval
	}
	if p.IdleSessionTimeout != 0 {
		options["idle-session-timeout"] = p.IdleSessionTimeout
	}
	if p.MinIdleSession != 0 {
		options["min-idle-session"] = p.MinIdleSession
	}

	scv := p.SCV
	if scv == nil && ext != nil {
		scv = ext.SCV
	}
	if scv != nil {
		options["skip-cert-verify"] = *scv
	}

	tfo := p.TFO
	if tfo == nil && ext != nil {
		tfo = ext.TFO
	}
	if tfo != nil {
		options["tfo"] = *tfo
	}
	if p.UDP != nil {
		options["udp"] = *p.UDP
	}

	return options, nil
}

func (p *AnyTLSProxy) ToSurgeConfig(ext *config.ProxySetting) (string, error) {
	return "", fmt.Errorf("AnyTLS not supported in Surge")
}

func (p *AnyTLSProxy) ToLoonConfig(ext *config.ProxySetting) (string, error) {
	return "", fmt.Errorf("AnyTLS not supported in Loon")
}

func (p *AnyTLSProxy) ToQuantumultXConfig(ext *config.ProxySetting) (string, error) {
	return "", fmt.Errorf("AnyTLS not supported in Quantumult X")
}

func (p *AnyTLSProxy) ToSingboxConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	outbound := map[string]interface{}{
		"type":        "anytls",
		"tag":         p.Remark,
		"server":      p.Server,
		"server_port": p.Port,
		"password":    p.Password,
	}

	if p.IdleSessionCheckInterval > 0 {
		outbound["idle_session_check_interval"] = p.IdleSessionCheckInterval
	}
	if p.IdleSessionTimeout > 0 {
		outbound["idle_session_timeout"] = p.IdleSessionTimeout
	}
	if p.MinIdleSession > 0 {
		outbound["min_idle_session"] = p.MinIdleSession
	}

	tfo := p.TFO
	if tfo == nil && ext != nil {
		tfo = ext.TFO
	}
	if tfo != nil && *tfo {
		outbound["tcp_fast_open"] = true
	}

	tls := map[string]interface{}{
		"enabled": true,
	}
	if p.SNI != "" {
		tls["server_name"] = p.SNI
	}

	scv := p.SCV
	if scv == nil && ext != nil {
		scv = ext.SCV
	}
	if (scv != nil && *scv) || p.Fingerprint != "" {
		tls["insecure"] = true
	}

	if len(p.Alpn) > 0 {
		tls["alpn"] = p.Alpn
	}

	outbound["tls"] = tls

	return outbound, nil
}
