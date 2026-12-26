package impl

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
)

type MieruProxy struct {
	core.BaseProxy `yaml:",inline"`
	PortRange      string `yaml:"port_range" json:"port_range"`
	Transport      string `yaml:"transport" json:"transport"`
	UserName       string `yaml:"username" json:"username"`
	Password       string `yaml:"password" json:"password"`
	Multiplexing   string `yaml:"multiplexing" json:"multiplexing"`
	HandshakeMode  string `yaml:"handshake_mode" json:"handshake_mode"`
	TrafficPattern string `yaml:"traffic_pattern" json:"traffic_pattern"`
}

func (p *MieruProxy) ToClashConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	transport := p.Transport
	if transport == "" {
		transport = "TCP"
	}
	options := map[string]interface{}{
		"type":      "mieru",
		"name":      p.Remark,
		"server":    p.Server,
		"transport": transport,
		"username":  p.UserName,
		"password":  p.Password,
	}
	if p.PortRange != "" {
		options["port-range"] = p.PortRange
	} else {
		options["port"] = p.Port
	}
	if p.Multiplexing != "" {
		options["multiplexing"] = p.Multiplexing
	}
	if p.HandshakeMode != "" {
		options["handshake-mode"] = p.HandshakeMode
	}
	if p.TrafficPattern != "" {
		options["traffic-pattern"] = p.TrafficPattern
	}
	if p.UDP != nil {
		options["udp"] = *p.UDP
	}
	if p.TFO != nil {
		options["tfo"] = *p.TFO
	}
	if p.UnderlyingProxy != "" {
		options["dialer-proxy"] = p.UnderlyingProxy
	}
	return options, nil
}

func (p *MieruProxy) ToSingleConfig(ext *config.ProxySetting) (string, error) {
	transport := p.Transport
	if transport == "" {
		transport = "TCP"
	}
	q := url.Values{}
	if p.PortRange != "" {
		q.Set("port", p.PortRange)
	} else {
		q.Set("port", strconv.Itoa(p.Port))
	}
	q.Set("protocol", transport)
	if p.Multiplexing != "" {
		q.Set("multiplexing", p.Multiplexing)
	}
	if p.HandshakeMode != "" {
		q.Set("handshake-mode", p.HandshakeMode)
	}
	if p.TrafficPattern != "" {
		q.Set("traffic-pattern", p.TrafficPattern)
	}

	host := p.Server
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	u := &url.URL{
		Scheme:   "mierus",
		Host:     host,
		User:     url.UserPassword(p.UserName, p.Password),
		RawQuery: q.Encode(),
		Fragment: p.Remark,
	}
	return u.String(), nil
}
