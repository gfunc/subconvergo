package proxy

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/gfunc/subconvergo/parser/utils"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
)

type AnyTLSParser struct{}

func (p *AnyTLSParser) Name() string {
	return "AnyTLS"
}

func (p *AnyTLSParser) CanParseLine(line string) bool {
	return strings.HasPrefix(line, "anytls://")
}

func (p *AnyTLSParser) ParseSingle(line string) (core.ParsableProxy, error) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "anytls://") {
		return nil, fmt.Errorf("not a valid anytls:// link")
	}

	u, err := url.Parse(line)
	if err != nil {
		return nil, fmt.Errorf("invalid anytls link: %w", err)
	}

	server := u.Hostname()
	portStr := u.Port()
	if server == "" || portStr == "" {
		return nil, fmt.Errorf("invalid server:port format")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port: %s", portStr)
	}

	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("invalid anytls query: %w", err)
	}

	password := params.Get("password")
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && u.User.Username() != "" {
			password = u.User.Username() + ":" + pw
		} else if un := u.User.Username(); un != "" {
			password = un
		}
	}

	sni := params.Get("peer")
	if sni == "" {
		sni = params.Get("sni")
	}
	var alpn []string
	if val := params.Get("alpn"); val != "" {
		alpn = strings.Split(val, ",")
	}
	fingerprint := params.Get("hpkp")

	tfo := params.Get("tfo") == "1" || params.Get("tfo") == "true"
	allowInsecure := params.Get("insecure") == "1" || params.Get("insecure") == "true"
	var udp *bool
	if v := params.Get("udp"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("anytls link invalid udp value: %s", v)
		}
		udp = &b
	}

	idleSessionCheckInterval, _ := strconv.Atoi(params.Get("idle_session_check_interval"))
	idleSessionTimeout, _ := strconv.Atoi(params.Get("idle_session_timeout"))
	minIdleSession, _ := strconv.Atoi(params.Get("min_idle_session"))

	remark := u.Fragment
	if remark == "" {
		remark = net.JoinHostPort(server, strconv.Itoa(port))
	}

	pObj := &impl.AnyTLSProxy{
		BaseProxy: core.BaseProxy{
			Type:   "anytls",
			Remark: remark,
			Server: server,
			Port:   port,
			Group:  core.ANYTLS_DEFAULT_GROUP,
			UDP:    udp,
			TFO:    &tfo,
			SCV:    &allowInsecure,
		},
		Password:                 password,
		SNI:                      sni,
		Alpn:                     alpn,
		Fingerprint:              fingerprint,
		IdleSessionCheckInterval: idleSessionCheckInterval,
		IdleSessionTimeout:       idleSessionTimeout,
		MinIdleSession:           minIdleSession,
	}
	return utils.ToMihomoProxy(pObj)
}

func (p *AnyTLSParser) ParseClash(config map[string]interface{}) (core.ParsableProxy, error) {
	at := &impl.AnyTLSProxy{
		BaseProxy: core.BaseProxy{
			Type:   "anytls",
			Server: utils.GetStringField(config, "server"),
			Port:   utils.GetIntField(config, "port"),
			Remark: utils.GetStringField(config, "name"),
			UDP:    utils.GetBoolPtrField(config, "udp"),
			TFO:    utils.GetBoolPtrField(config, "tfo"),
			SCV:    utils.GetBoolPtrField(config, "skip-cert-verify"),
			TLS13:  utils.GetBoolPtrField(config, "tls13"),
		},
		Password:                 utils.GetStringField(config, "password"),
		SNI:                      utils.GetStringField(config, "sni"),
		Fingerprint:              utils.GetStringField(config, "fingerprint"),
		IdleSessionCheckInterval: utils.GetIntField(config, "idle-session-check-interval"),
		IdleSessionTimeout:       utils.GetIntField(config, "idle-session-timeout"),
		MinIdleSession:           utils.GetIntField(config, "min-idle-session"),
	}

	switch alpn := config["alpn"].(type) {
	case []string:
		at.Alpn = append([]string(nil), alpn...)
	case []interface{}:
		for _, item := range alpn {
			if s, ok := item.(string); ok {
				at.Alpn = append(at.Alpn, s)
			}
		}
	}

	return toValidatedMihomoProxy(at)
}
