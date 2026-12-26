package proxy

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gfunc/subconvergo/parser/utils"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
	vlessencryption "github.com/metacubex/mihomo/transport/vless/encryption"
)

type VLESSParser struct{}

func (p *VLESSParser) Name() string {
	return "VLESS"
}

func (p *VLESSParser) CanParseLine(line string) bool {
	return strings.HasPrefix(line, "vless://")
}

func (p *VLESSParser) ParseSingle(line string) (core.ParsableProxy, error) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "vless://") {
		return nil, fmt.Errorf("not a valid vless:// link")
	}

	line = line[8:]

	var remark, uuid, server, port, network, flow, security, sni, path, host, group string
	var fingerprint, publicKey, shortID, grpcMode, grpcServiceName, encryption string
	var xhttpOpts map[string]interface{}
	var alpn []string
	var allowInsecure bool
	var udp, tfo, scv, tls13 *bool

	if idx := strings.LastIndex(line, "#"); idx != -1 {
		remark = utils.UrlDecode(line[idx+1:])
		line = line[:idx]
	}

	if idx := strings.Index(line, "?"); idx != -1 {
		queryStr := line[idx+1:]
		line = line[:idx]

		params, _ := url.ParseQuery(queryStr)

		network = params.Get("type")
		if network == "" {
			network = "tcp"
		}

		security = params.Get("security")
		flow = params.Get("flow")
		sni = params.Get("sni")

		if params.Get("allowInsecure") == "1" || params.Get("allowInsecure") == "true" {
			allowInsecure = true
			b := true
			scv = &b
		}

		if v := params.Get("tfo"); v == "1" || v == "true" {
			b := true
			tfo = &b
		}
		if v := params.Get("udp"); v == "1" || v == "true" {
			b := true
			udp = &b
		}
		if v := params.Get("tls13"); v == "1" || v == "true" {
			b := true
			tls13 = &b
		}

		group = utils.UrlDecode(params.Get("group"))

		if v := params.Get("alpn"); v != "" {
			alpn = strings.Split(v, ",")
		}

		fingerprint = params.Get("fp")
		publicKey = params.Get("pbk")
		shortID = params.Get("sid")
		grpcServiceName = params.Get("serviceName")
		encryption = params.Get("encryption")

		switch network {
		case "ws":
			path = params.Get("path")
			host = params.Get("host")
		case "xhttp":
			path = params.Get("path")
			host = params.Get("host")
			xhttpOpts = make(map[string]interface{})
			if v := params.Get("path"); v != "" {
				xhttpOpts["path"] = v
			}
			if v := params.Get("host"); v != "" {
				xhttpOpts["host"] = v
			}
			if v := params.Get("mode"); v != "" {
				xhttpOpts["mode"] = v
			}
		case "grpc":
			grpcMode = params.Get("mode")
			if grpcServiceName == "" {
				grpcServiceName = params.Get("serviceName")
			}
			if grpcServiceName == "" {
				grpcServiceName = params.Get("path")
			}
		case "http", "h2":
			path = params.Get("path")
			host = params.Get("host")
		case "quic":
			host = params.Get("quicSecurity")
			path = params.Get("key")
		default:
			path = params.Get("path")
			host = params.Get("host")
		}

		if path == "" {
			path = "/"
		}
	}

	re := regexp.MustCompile(`(.*?)@(.*):(.*)`)
	matches := re.FindStringSubmatch(line)
	if len(matches) != 4 {
		return nil, fmt.Errorf("invalid vless link format")
	}

	uuid = matches[1]
	server = utils.TrimIPv6Brackets(matches[2])
	port = matches[3]

	portNum, err := strconv.Atoi(port)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("invalid port: %s", port)
	}

	if remark == "" {
		remark = server + ":" + port
	}
	if group == "" {
		group = core.VLESS_DEFAULT_GROUP
	}
	if encryption != "" {
		if _, err := vlessencryption.NewClient(encryption); err != nil {
			return nil, fmt.Errorf("invalid vless encryption: %w", err)
		}
	}

	pObj := &impl.VLESSProxy{
		BaseProxy: core.BaseProxy{
			Type:   "vless",
			Remark: remark,
			Server: server,
			Port:   portNum,
			Group:  group,
			UDP:    udp,
			TFO:    tfo,
			SCV:    scv,
			TLS13:  tls13,
		},
		UUID:            uuid,
		Network:         network,
		Path:            path,
		Host:            host,
		TLS:             security == "tls" || security == "xtls" || security == "reality",
		AllowInsecure:   allowInsecure,
		Flow:            flow,
		SNI:             sni,
		Alpn:            alpn,
		Fingerprint:     fingerprint,
		PublicKey:       publicKey,
		ShortID:         shortID,
		GRPCMode:        grpcMode,
		GRPCServiceName: grpcServiceName,
		VlessEncryption: encryption,
		XHTTPOpts:       xhttpOpts,
	}
	return utils.ToMihomoProxy(pObj)
}

// ParseClash parses a Clash config map
func (p *VLESSParser) ParseClash(config map[string]interface{}) (core.ParsableProxy, error) {
	server := utils.GetStringField(config, "server")
	port := utils.GetIntField(config, "port")
	name := utils.GetStringField(config, "name")
	uuid := utils.GetStringField(config, "uuid")
	network := utils.GetStringField(config, "network")
	tls := config["tls"] == true
	flow := utils.GetStringField(config, "flow")
	servername := utils.GetStringField(config, "servername")

	udp := utils.GetBoolPtrField(config, "udp")
	tfo := utils.GetBoolPtrField(config, "tfo")
	scv := utils.GetBoolPtrField(config, "skip-cert-verify")
	tls13 := utils.GetBoolPtrField(config, "tls13")

	v := &impl.VLESSProxy{
		BaseProxy: core.BaseProxy{
			Type:   "vless",
			Server: server,
			Port:   port,
			Remark: name,
			UDP:    udp,
			TFO:    tfo,
			SCV:    scv,
			TLS13:  tls13,
		},
		UUID:    uuid,
		Network: network,
		TLS:     tls,
		Flow:    flow,
		SNI:     servername,
	}

	v.PacketEncoding = utils.GetStringField(config, "packet-encoding")
	v.XUDP = utils.GetBoolPtrField(config, "xudp")
	v.PacketAddr = utils.GetBoolPtrField(config, "packet-addr")
	v.IpVersion = utils.GetStringField(config, "ip-version")
	v.ClientFingerprint = utils.GetStringField(config, "client-fingerprint")
	v.Fingerprint = utils.GetStringField(config, "fingerprint")

	if _, ok := config["flow"]; ok {
		v.FlowSet = true
	}

	if echOpts, ok := config["ech-opts"].(map[string]interface{}); ok {
		v.EchEnable = utils.GetBoolPtrField(echOpts, "enable")
		v.EchConfig = utils.GetStringField(echOpts, "config")
	}

	v.Certificate = utils.GetStringField(config, "certificate")
	v.PrivateKeyPem = utils.GetStringField(config, "private-key")
	v.VlessEncryption = utils.GetStringField(config, "encryption")
	if v.VlessEncryption != "" {
		if _, err := vlessencryption.NewClient(v.VlessEncryption); err != nil {
			return nil, fmt.Errorf("invalid vless encryption: %w", err)
		}
	}

	if config["skip-cert-verify"] == true {
		v.AllowInsecure = true
		b := true
		v.SCV = &b
	}

	if realityOpts, ok := config["reality-opts"].(map[string]interface{}); ok {
		v.PublicKey = utils.GetStringField(realityOpts, "public-key")
		v.ShortID = utils.GetStringField(realityOpts, "short-id")
	}

	if wsOpts, ok := config["ws-opts"].(map[string]interface{}); ok {
		v.Path = utils.GetStringField(wsOpts, "path")
		if headers, ok := wsOpts["headers"].(map[string]interface{}); ok {
			v.Host = utils.GetStringField(headers, "Host")
			v.Edge = utils.GetStringField(headers, "Edge")
		}
		v.WsMaxEarlyData = utils.GetIntField(wsOpts, "max-early-data")
		v.WsEarlyDataHeaderName = utils.GetStringField(wsOpts, "early-data-header-name")
	}

	v.V2rayHttpUpgrade = utils.GetBoolPtrField(config, "v2ray-http-upgrade")
	v.V2rayHttpUpgradeFastOpen = utils.GetBoolPtrField(config, "v2ray-http-upgrade-fast-open")

	if grpcOpts, ok := config["grpc-opts"].(map[string]interface{}); ok {
		v.Path = utils.GetStringField(grpcOpts, "grpc-service-name")
		v.GRPCServiceName = utils.GetStringField(grpcOpts, "grpc-service-name")
		v.GRPCMode = utils.GetStringField(grpcOpts, "grpc-mode")
	}

	if xhttpOpts, ok := config["xhttp-opts"].(map[string]interface{}); ok {
		v.XHTTPOpts = deepCopyOptionMap(xhttpOpts)
	}

	if httpOpts, ok := config["http-opts"].(map[string]interface{}); ok {
		if paths, ok := httpOpts["path"].([]interface{}); ok && len(paths) > 0 {
			if p, ok := paths[0].(string); ok {
				v.Path = p
			}
		}
		if headers, ok := httpOpts["headers"].(map[string]interface{}); ok {
			if hosts, ok := headers["Host"].([]interface{}); ok && len(hosts) > 0 {
				if h, ok := hosts[0].(string); ok {
					v.Host = h
				}
			}
		}
	}

	if h2Opts, ok := config["h2-opts"].(map[string]interface{}); ok {
		v.Path = utils.GetStringField(h2Opts, "path")
		if hosts, ok := h2Opts["host"].([]interface{}); ok && len(hosts) > 0 {
			if h, ok := hosts[0].(string); ok {
				v.Host = h
			}
		}
	}

	return utils.ToMihomoProxy(v)
}
