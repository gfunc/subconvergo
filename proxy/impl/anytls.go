package impl

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/utils"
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
	// Format: anytls://password@server:port?peer=sni&alpn=alpn&hpkp=fingerprint&tfo=1&insecure=1#remark
	link := fmt.Sprintf("anytls://%s@%s:%d", p.Password, p.Server, p.Port)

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
	if p.IdleSessionCheckInterval != 0 {
		values.Add("idle_session_check_interval", fmt.Sprintf("%d", p.IdleSessionCheckInterval))
	}
	if p.IdleSessionTimeout != 0 {
		values.Add("idle_session_timeout", fmt.Sprintf("%d", p.IdleSessionTimeout))
	}
	if p.MinIdleSession != 0 {
		values.Add("min_idle_session", fmt.Sprintf("%d", p.MinIdleSession))
	}

	if len(values) > 0 {
		link += "?" + values.Encode()
	}

	if p.Remark != "" {
		link += "#" + utils.UrlEncode(p.Remark)
	}

	return link, nil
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

	var scv *bool = p.SCV
	if ext.SCV != nil {
		scv = ext.SCV
	}
	if scv != nil && *scv {
		options["skip-cert-verify"] = true
	}

	var tfo *bool = p.TFO
	if ext.TFO != nil {
		tfo = ext.TFO
	}
	if tfo != nil && *tfo {
		options["tfo"] = true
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

	var tfo *bool = p.TFO
	if ext.TFO != nil {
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

	var scv *bool = p.SCV
	if ext.SCV != nil {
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
