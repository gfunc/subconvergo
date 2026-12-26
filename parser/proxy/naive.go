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

type NaiveParser struct{}

func (p *NaiveParser) Name() string {
	return "Naive"
}

func (p *NaiveParser) CanParseLine(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	return strings.HasPrefix(lower, "naive+https://") || strings.HasPrefix(lower, "naive+quic://") || strings.HasPrefix(lower, "naive+http://")
}

func (p *NaiveParser) ParseSingle(line string) (core.ParsableProxy, error) {
	u, err := url.Parse(strings.TrimSpace(line))
	if err != nil {
		return nil, fmt.Errorf("invalid naive link: %w", err)
	}

	var protocol string
	switch strings.ToLower(u.Scheme) {
	case "naive+https":
		protocol = "https"
	case "naive+quic":
		protocol = "quic"
	case "naive+http":
		protocol = "http"
	default:
		return nil, fmt.Errorf("invalid naive link scheme: %s", u.Scheme)
	}

	server := u.Hostname()
	if server == "" {
		return nil, fmt.Errorf("naive link missing server host")
	}
	port := 443
	if ps := u.Port(); ps != "" {
		port, err = strconv.Atoi(ps)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("naive link invalid port: %s", ps)
		}
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("naive link invalid query: %w", err)
	}

	np := &impl.NaiveProxy{
		BaseProxy: core.BaseProxy{
			Type:   "naive",
			Server: server,
			Port:   port,
		},
		Protocol:     protocol,
		SNI:          q.Get("sni"),
		ExtraHeaders: q.Get("extra-headers"),
		CA:           q.Get("ca"),
	}
	if u.User != nil {
		np.UserName = u.User.Username()
		np.Password, _ = u.User.Password()
	}

	if v := q.Get("insecure-concurrency"); v != "" {
		np.InsecureConcurrency, _ = strconv.Atoi(v)
	}
	if v := q.Get("idle-timeout"); v != "" {
		np.IdleTimeout, _ = strconv.Atoi(v)
	}
	if v := q.Get("tunnel-timeout"); v != "" {
		np.TunnelTimeout, _ = strconv.Atoi(v)
	}
	if v := q.Get("udp"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("naive link invalid udp value: %s", v)
		}
		np.UDP = &b
	}
	if v := q.Get("udp-over-tcp"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("naive link invalid udp-over-tcp value: %s", v)
		}
		np.UDPOverTCP = &b
	}
	if v := q.Get("udp-over-tcp-version"); v != "" {
		ver, err := strconv.Atoi(v)
		if err != nil || (ver != 1 && ver != 2) {
			return nil, fmt.Errorf("naive link invalid udp-over-tcp-version: %s", v)
		}
		np.UDPOverTCPVersion = ver
	}
	if ech := q.Get("ech"); ech != "" {
		np.ECHOpts = map[string]interface{}{
			"enable": true,
			"config": ech,
		}
	}

	np.Remark = u.Fragment
	if np.Remark == "" {
		np.Remark = net.JoinHostPort(server, strconv.Itoa(port))
	}
	np.Group = q.Get("group")
	if np.Group == "" {
		np.Group = core.NAIVE_DEFAULT_GROUP
	}

	return toValidatedMihomoProxy(np)
}

func (p *NaiveParser) ParseClash(config map[string]interface{}) (core.ParsableProxy, error) {
	np := &impl.NaiveProxy{
		BaseProxy: core.BaseProxy{
			Type:   "naive",
			Server: utils.GetStringField(config, "server"),
			Port:   utils.GetIntField(config, "port"),
			Remark: utils.GetStringField(config, "name"),
		},
		UserName:            utils.GetStringField(config, "username"),
		Password:            utils.GetStringField(config, "password"),
		Protocol:            utils.GetStringField(config, "protocol"),
		SNI:                 utils.GetStringField(config, "sni"),
		InsecureConcurrency: utils.GetIntField(config, "insecure-concurrency"),
		ExtraHeaders:        utils.GetStringField(config, "extra-headers"),
		IdleTimeout:         utils.GetIntField(config, "idle-timeout"),
		TunnelTimeout:       utils.GetIntField(config, "tunnel-timeout"),
		CA:                  utils.GetStringField(config, "ca"),
	}
	np.UDP = utils.GetBoolPtrField(config, "udp")
	np.TFO = utils.GetBoolPtrField(config, "tfo")
	np.UDPOverTCP = utils.GetBoolPtrField(config, "udp-over-tcp")
	if v, ok := config["udp-over-tcp-version"]; ok && v != nil {
		ver := utils.GetIntField(config, "udp-over-tcp-version")
		if ver != 0 && ver != 1 && ver != 2 {
			return nil, fmt.Errorf("naive: invalid udp-over-tcp-version: %v", v)
		}
		np.UDPOverTCPVersion = ver
	}
	if echOpts, ok := config["ech-opts"].(map[string]interface{}); ok && len(echOpts) > 0 {
		np.ECHOpts = copyNaiveOptionMap(echOpts)
	}
	if np.Remark == "" {
		np.Remark = net.JoinHostPort(np.Server, strconv.Itoa(np.Port))
	}
	np.Group = core.NAIVE_DEFAULT_GROUP

	return toValidatedMihomoProxy(np)
}

func toValidatedMihomoProxy(np *impl.NaiveProxy) (core.ParsableProxy, error) {
	res, err := utils.ToMihomoProxy(np)
	if err != nil {
		return nil, err
	}
	mp, ok := res.(*impl.MihomoProxy)
	if !ok {
		return nil, fmt.Errorf("naive: proxy options rejected by mihomo")
	}
	return mp, nil
}

func copyNaiveOptionMap(in map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		switch val := v.(type) {
		case map[string]interface{}:
			out[k] = copyNaiveOptionMap(val)
		case []interface{}:
			s := make([]interface{}, len(val))
			for i, item := range val {
				if m, ok := item.(map[string]interface{}); ok {
					s[i] = copyNaiveOptionMap(m)
				} else {
					s[i] = item
				}
			}
			out[k] = s
		default:
			out[k] = v
		}
	}
	return out
}
