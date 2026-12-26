package proxy

import (
	"fmt"
	"math"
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

	extraHeaders, err := normalizeExtraHeadersLF(q.Get("extra-headers"))
	if err != nil {
		return nil, err
	}

	np := &impl.NaiveProxy{
		BaseProxy: core.BaseProxy{
			Type:   "naive",
			Server: server,
			Port:   port,
		},
		Protocol:     protocol,
		SNI:          q.Get("sni"),
		ExtraHeaders: extraHeaders,
		CA:           q.Get("ca"),
	}
	if u.User != nil {
		if pw, hasColon := u.User.Password(); hasColon {
			np.UserName = u.User.Username()
			np.Password = pw
		} else {
			np.UserName = ""
			np.Password = u.User.Username()
		}
	}

	for _, field := range []struct {
		key string
		dst *int
	}{
		{"insecure-concurrency", &np.InsecureConcurrency},
		{"idle-timeout", &np.IdleTimeout},
		{"tunnel-timeout", &np.TunnelTimeout},
	} {
		if v := q.Get(field.key); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || int64(n) > math.MaxInt32 {
				return nil, fmt.Errorf("naive link invalid %s value: %s", field.key, v)
			}
			*field.dst = n
		}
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
	switch v := q.Get("padding"); v {
	case "true", "1":
		b := true
		np.Padding = &b
	case "false", "0":
		b := false
		np.Padding = &b
	case "":
	default:
		return nil, fmt.Errorf("naive link invalid padding value: %s", v)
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

	return toValidatedNaiveProxy(np)
}

func (p *NaiveParser) ParseClash(config map[string]interface{}) (core.ParsableProxy, error) {
	extraHeaders, err := normalizeExtraHeadersLF(utils.GetStringField(config, "extra-headers"))
	if err != nil {
		return nil, err
	}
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
		ExtraHeaders:        extraHeaders,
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
		np.ECHOpts = deepCopyOptionMap(echOpts)
	}
	if np.Remark == "" {
		np.Remark = net.JoinHostPort(np.Server, strconv.Itoa(np.Port))
	}
	np.Group = core.NAIVE_DEFAULT_GROUP

	return toValidatedNaiveProxy(np)
}

func normalizeExtraHeadersLF(s string) (string, error) {
	if strings.Contains(strings.ReplaceAll(s, "\r\n", ""), "\r") {
		return "", fmt.Errorf("naive: extra-headers contains bare carriage return")
	}
	return strings.ReplaceAll(s, "\r\n", "\n"), nil
}

func toValidatedNaiveProxy(np *impl.NaiveProxy) (core.ParsableProxy, error) {
	res, err := toValidatedMihomoProxy(np)
	if err != nil {
		return nil, err
	}
	if mp, ok := res.(*impl.MihomoProxy); ok && mp.Options != nil {
		if np.ExtraHeaders != "" {
			mp.Options["extra-headers"] = np.ExtraHeaders
		} else {
			delete(mp.Options, "extra-headers")
		}
	}
	return res, nil
}

func toValidatedMihomoProxy(p core.ParsableProxy) (core.ParsableProxy, error) {
	res, err := utils.ToMihomoProxy(p)
	if err != nil {
		return nil, err
	}
	mp, ok := res.(*impl.MihomoProxy)
	if !ok {
		return nil, fmt.Errorf("proxy options rejected by mihomo")
	}
	return mp, nil
}

func deepCopyOptionMap(in map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(in))
	for k, v := range in {
		switch val := v.(type) {
		case map[string]interface{}:
			out[k] = deepCopyOptionMap(val)
		case []interface{}:
			s := make([]interface{}, len(val))
			for i, item := range val {
				if m, ok := item.(map[string]interface{}); ok {
					s[i] = deepCopyOptionMap(m)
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
