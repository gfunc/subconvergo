package impl

import (
	"fmt"
	"log"
	"net/url"
	"strings"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/utils"
)

// VLESSProxy represents a VLESS proxy
type VLESSProxy struct {
	core.BaseProxy  `yaml:",inline"`
	UUID            string   `yaml:"uuid" json:"uuid"`
	Network         string   `yaml:"network" json:"network"`
	Path            string   `yaml:"path" json:"path"`
	Host            string   `yaml:"host" json:"host"`
	TLS             bool     `yaml:"tls" json:"tls"`
	AllowInsecure   bool     `yaml:"allow_insecure" json:"allow_insecure"`
	Flow            string   `yaml:"flow" json:"flow"`
	SNI             string   `yaml:"sni" json:"sni"`
	Alpn            []string `yaml:"alpn" json:"alpn"`
	Fingerprint     string   `yaml:"fingerprint" json:"fingerprint"`
	PublicKey       string   `yaml:"public-key" json:"public-key"`
	ShortID         string   `yaml:"short-id" json:"short-id"`
	GRPCMode        string   `yaml:"grpc-mode" json:"grpc-mode"`
	GRPCServiceName string   `yaml:"grpc-service-name" json:"grpc-service-name"`
	Edge            string   `yaml:"edge" json:"edge"`
	XTLS            int      `yaml:"xtls" json:"xtls"`

	// New mihomo parameters
	PacketEncoding           string                 `yaml:"packet_encoding" json:"packet_encoding"`
	XUDP                     *bool                  `yaml:"xudp" json:"xudp"`
	PacketAddr               *bool                  `yaml:"packet_addr" json:"packet_addr"`
	ClientFingerprint        string                 `yaml:"client_fingerprint" json:"client_fingerprint"`
	FlowSet                  bool                   `yaml:"flow_set" json:"flow_set"`
	IpVersion                string                 `yaml:"ip_version" json:"ip_version"`
	EchEnable                *bool                  `yaml:"ech_enable" json:"ech_enable"`
	EchConfig                string                 `yaml:"ech_config" json:"ech_config"`
	Certificate              string                 `yaml:"certificate" json:"certificate"`
	PrivateKeyPem            string                 `yaml:"private_key_pem" json:"private_key_pem"`
	VlessEncryption          string                 `yaml:"vless_encryption" json:"vless_encryption"`
	XHTTPOpts                map[string]interface{} `yaml:"xhttp_opts" json:"xhttp_opts"`
	WsMaxEarlyData           int                    `yaml:"ws_max_early_data" json:"ws_max_early_data"`
	WsEarlyDataHeaderName    string                 `yaml:"ws_early_data_header_name" json:"ws_early_data_header_name"`
	V2rayHttpUpgrade         *bool                  `yaml:"v2ray_http_upgrade" json:"v2ray_http_upgrade"`
	V2rayHttpUpgradeFastOpen *bool                  `yaml:"v2ray_http_upgrade_fast_open" json:"v2ray_http_upgrade_fast_open"`
}

// isCertFingerprint reports whether s looks like a SHA-256 certificate pin
// (64 hex digits, optionally colon-separated). In Mihomo the "fingerprint"
// field is used for certificate pinning, while browser fingerprints belong in
// "client-fingerprint".
func isCertFingerprint(s string) bool {
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// vlessClientFingerprint returns the browser/client fingerprint value that
// should be exported for this proxy. Certificate pins are not client
// fingerprints.
func (p *VLESSProxy) vlessClientFingerprint() string {
	if p.ClientFingerprint != "" {
		return p.ClientFingerprint
	}
	if p.Fingerprint != "" && !isCertFingerprint(p.Fingerprint) {
		return p.Fingerprint
	}
	return ""
}

func (p *VLESSProxy) ToSingleConfig(ext *config.ProxySetting) (string, error) {
	// Format: vless://uuid@server:port?params#remark
	link := fmt.Sprintf("vless://%s@%s:%d", p.UUID, p.Server, p.Port)

	params := []string{fmt.Sprintf("type=%s", p.Network)}

	if p.PublicKey != "" {
		params = append(params, "security=reality")
		params = append(params, fmt.Sprintf("pbk=%s", p.PublicKey))
		if p.ShortID != "" {
			params = append(params, fmt.Sprintf("sid=%s", p.ShortID))
		}
		if fp := p.vlessClientFingerprint(); fp != "" {
			params = append(params, fmt.Sprintf("fp=%s", fp))
		}
		if p.SNI != "" {
			params = append(params, fmt.Sprintf("sni=%s", p.SNI))
		}
		if p.Flow != "" {
			params = append(params, fmt.Sprintf("flow=%s", p.Flow))
		}
	} else if p.TLS {
		params = append(params, "security=tls")
		if p.SNI != "" {
			params = append(params, fmt.Sprintf("sni=%s", p.SNI))
		}
		if len(p.Alpn) > 0 {
			params = append(params, fmt.Sprintf("alpn=%s", strings.Join(p.Alpn, ",")))
		}
		if fp := p.vlessClientFingerprint(); fp != "" {
			params = append(params, fmt.Sprintf("fp=%s", fp))
		}
		if p.Flow != "" {
			params = append(params, fmt.Sprintf("flow=%s", p.Flow))
		}
	}

	if p.Network == "ws" {
		if p.Path != "" {
			params = append(params, fmt.Sprintf("path=%s", url.QueryEscape(p.Path)))
		}
		if p.Host != "" {
			params = append(params, fmt.Sprintf("host=%s", p.Host))
		}
	} else if p.Network == "grpc" {
		if p.GRPCServiceName != "" {
			params = append(params, fmt.Sprintf("serviceName=%s", p.GRPCServiceName))
		}
		if p.GRPCMode != "" {
			params = append(params, fmt.Sprintf("mode=%s", p.GRPCMode))
		}
	} else if p.Network == "http" || p.Network == "h2" {
		if p.Path != "" {
			params = append(params, fmt.Sprintf("path=%s", url.QueryEscape(p.Path)))
		}
		if p.Host != "" {
			params = append(params, fmt.Sprintf("host=%s", p.Host))
		}
	} else if p.Network == "xhttp" {
		path := xhttpOptString(p.XHTTPOpts, "path", p.Path)
		if path != "" {
			params = append(params, "path="+url.QueryEscape(path))
		}
		host := xhttpOptString(p.XHTTPOpts, "host", p.Host)
		if host != "" {
			params = append(params, "host="+url.QueryEscape(host))
		}
		mode := xhttpOptString(p.XHTTPOpts, "mode", p.GRPCMode)
		if mode != "" {
			params = append(params, "mode="+url.QueryEscape(mode))
		}
	} else if p.Network == "tcp" {
		if p.Host != "" {
			params = append(params, fmt.Sprintf("headerType=http&host=%s", p.Host))
		}
	}

	if p.VlessEncryption != "" {
		params = append(params, "encryption="+url.QueryEscape(p.VlessEncryption))
	}

	link += "?" + strings.Join(params, "&")

	if p.Remark != "" {
		link += "#" + utils.UrlEncode(p.Remark)
	}

	return link, nil
}

func (p *VLESSProxy) ToClashConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	options := map[string]interface{}{
		"type":    "vless",
		"name":    p.Remark,
		"server":  p.Server,
		"port":    p.Port,
		"uuid":    p.UUID,
		"network": p.Network,
	}

	if p.UnderlyingProxy != "" {
		options["dialer-proxy"] = p.UnderlyingProxy
	}

	if p.TLS {
		options["tls"] = true
		if p.SNI != "" {
			options["servername"] = p.SNI
		}
		if len(p.Alpn) > 0 {
			options["alpn"] = p.Alpn
		}
	}

	if p.PacketEncoding != "" {
		options["packet-encoding"] = p.PacketEncoding
	}
	if p.XUDP != nil {
		options["xudp"] = *p.XUDP
	}
	if p.PacketAddr != nil {
		options["packet-addr"] = *p.PacketAddr
	}

	if p.IpVersion != "" {
		options["ip-version"] = p.IpVersion
	}

	// "fingerprint" in Mihomo is for TLS certificate pinning (SHA-256 of the
	// leaf certificate). Only emit it when the value actually looks like a pin.
	if p.Fingerprint != "" && isCertFingerprint(p.Fingerprint) {
		options["fingerprint"] = p.Fingerprint
	}

	if p.EchEnable != nil || p.EchConfig != "" {
		echOpts := make(map[string]interface{})
		if p.EchEnable != nil {
			echOpts["enable"] = *p.EchEnable
		}
		if p.EchConfig != "" {
			echOpts["config"] = p.EchConfig
		}
		options["ech-opts"] = echOpts
	}

	if p.Certificate != "" {
		options["certificate"] = p.Certificate
	}
	if p.PrivateKeyPem != "" {
		options["private-key"] = p.PrivateKeyPem
	}

	if p.VlessEncryption != "" {
		options["encryption"] = p.VlessEncryption
	}

	if p.XTLS == 2 {
		options["flow"] = "xtls-rprx-vision"
	} else if p.FlowSet {
		options["flow"] = p.Flow
	} else if p.Flow != "" {
		options["flow"] = p.Flow
	}

	if p.PublicKey != "" || p.ShortID != "" {
		realityOpts := map[string]interface{}{}
		if p.PublicKey != "" {
			realityOpts["public-key"] = p.PublicKey
		}
		if p.ShortID != "" {
			realityOpts["short-id"] = p.ShortID
		}
		options["reality-opts"] = realityOpts
	}

	// client-fingerprint is the uTLS/browser fingerprint. It applies to any TLS
	// VLESS connection, not only REALITY. For REALITY, Mihomo requires a value,
	// so fall back to "random" when nothing else is available.
	if p.TLS {
		clientFP := p.vlessClientFingerprint()
		if clientFP == "" && (p.PublicKey != "" || p.ShortID != "") {
			clientFP = "random"
		}
		if clientFP != "" {
			options["client-fingerprint"] = clientFP
		}
	}

	var udp, tfo, scv, tls13 *bool
	udp = p.UDP
	tfo = p.TFO
	scv = p.SCV
	tls13 = p.TLS13

	if p.AllowInsecure {
		b := true
		scv = &b
	}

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
		if tls13 == nil && ext.TLS13 != nil {
			tls13 = ext.TLS13
		}
	}

	if scv != nil {
		options["skip-cert-verify"] = *scv
	}
	if udp != nil {
		options["udp"] = *udp
		if *udp && p.PacketEncoding == "" {
			options["packet-encoding"] = "xudp"
		}
	}
	if tfo != nil {
		options["tfo"] = *tfo
	}
	if tls13 != nil {
		options["tls13"] = *tls13
	}

	switch p.Network {
	case "tcp":
		if p.Host != "" {
			options["host"] = p.Host
		}
		if p.Path != "" {
			options["path"] = p.Path
		}
	case "ws":
		wsOpts := make(map[string]interface{})
		wsOpts["path"] = "/"
		if p.Path != "" {
			wsOpts["path"] = p.Path
		}
		headers := make(map[string]string)
		if p.Host != "" {
			headers["Host"] = p.Host
		}
		if p.Edge != "" {
			headers["Edge"] = p.Edge
		}
		if len(headers) > 0 {
			wsOpts["headers"] = headers
		}
		if p.WsMaxEarlyData > 0 {
			wsOpts["max-early-data"] = p.WsMaxEarlyData
		}
		if p.WsEarlyDataHeaderName != "" {
			wsOpts["early-data-header-name"] = p.WsEarlyDataHeaderName
		}
		options["ws-opts"] = wsOpts

		if p.V2rayHttpUpgrade != nil {
			options["v2ray-http-upgrade"] = *p.V2rayHttpUpgrade
		}
		if p.V2rayHttpUpgradeFastOpen != nil {
			options["v2ray-http-upgrade-fast-open"] = *p.V2rayHttpUpgradeFastOpen
		}

	case "grpc":
		grpcOpts := make(map[string]interface{})
		if p.GRPCServiceName != "" {
			grpcOpts["grpc-service-name"] = p.GRPCServiceName
		} else if p.Path != "" {
			grpcOpts["grpc-service-name"] = p.Path
		}
		if p.GRPCMode != "" {
			grpcOpts["grpc-mode"] = p.GRPCMode
		}
		options["grpc-opts"] = grpcOpts

	case "xhttp":
		xhttpOpts := make(map[string]interface{}, len(p.XHTTPOpts)+3)
		for k, v := range p.XHTTPOpts {
			xhttpOpts[k] = v
		}
		if p.Path != "" {
			xhttpOpts["path"] = p.Path
		}
		if p.Host != "" {
			xhttpOpts["host"] = p.Host
		}
		if p.GRPCMode != "" {
			xhttpOpts["mode"] = p.GRPCMode
		}
		options["xhttp-opts"] = xhttpOpts

	case "http":
		httpOpts := make(map[string]interface{})
		httpOpts["method"] = "GET"
		path := "/"
		if p.Path != "" {
			path = p.Path
		}
		httpOpts["path"] = []string{path}
		headers := make(map[string][]string)
		if p.Host != "" {
			headers["Host"] = []string{p.Host}
		}
		if p.Edge != "" {
			headers["Edge"] = []string{p.Edge}
		}
		if len(headers) > 0 {
			httpOpts["headers"] = headers
		}
		options["http-opts"] = httpOpts

	case "h2":
		h2Opts := make(map[string]interface{})
		path := "/"
		if p.Path != "" {
			path = p.Path
		}
		h2Opts["path"] = path
		if p.Host != "" {
			h2Opts["host"] = []string{p.Host}
		}
		options["h2-opts"] = h2Opts
	}

	return options, nil
}

func xhttpOptString(opts map[string]interface{}, key, override string) string {
	if override != "" {
		return override
	}
	if s, ok := opts[key].(string); ok {
		return s
	}
	return ""
}

func (p *VLESSProxy) ToSurgeConfig(ext *config.ProxySetting) (string, error) {
	return "", fmt.Errorf("VLESS not supported in Surge")
}

func (p *VLESSProxy) ToLoonConfig(ext *config.ProxySetting) (string, error) {
	return "", fmt.Errorf("ToLoonConfig not supported for proxy type vless")
}

func (p *VLESSProxy) ToQuantumultXConfig(ext *config.ProxySetting) (string, error) {
	// Format: vless = server:port, method=none, password=uuid, [obfs=...], [obfs-host=...], [obfs-uri=...], [reality-base64-pubkey=...], [reality-hex-shortid=...], [vless-flow=...], fast-open=true/false, udp-relay=true/false, tag=tag
	method := "none"
	parts := []string{fmt.Sprintf("vless=%s:%d", p.Server, p.Port), fmt.Sprintf("method=%s", method), fmt.Sprintf("password=%s", p.UUID)}

	var tls13, udp, tfo *bool
	tls13 = p.TLS13
	udp = p.UDP
	tfo = p.TFO

	if ext != nil {
		if udp == nil && ext.UDP != nil {
			udp = ext.UDP
		}
		if tfo == nil && ext.TFO != nil {
			tfo = ext.TFO
		}
		if tls13 == nil && ext.TLS13 != nil {
			tls13 = ext.TLS13
		}
	}

	if p.TLS && tls13 != nil {
		if *tls13 {
			parts = append(parts, "tls13=true")
		} else {
			parts = append(parts, "tls13=false")
		}
	}

	switch p.Network {
	case "ws":
		if p.TLS {
			parts = append(parts, "obfs=wss")
		} else {
			parts = append(parts, "obfs=ws")
		}

		if p.TLS && p.PublicKey != "" && p.SNI == "" {
			log.Printf("Quantumult X vless reality: public key present but SNI missing; skipping reality output.")
		}
		if p.TLS && p.ShortID != "" && p.PublicKey == "" {
			log.Printf("Quantumult X vless reality: shortid present but public key missing; skipping reality output.")
		}

		if p.TLS && p.PublicKey != "" && p.SNI != "" {
			parts = append(parts, fmt.Sprintf("obfs-host=%s", p.SNI))
		} else if p.Host != "" {
			parts = append(parts, fmt.Sprintf("obfs-host=%s", p.Host))
		}

		if p.Path != "" {
			parts = append(parts, fmt.Sprintf("obfs-uri=%s", p.Path))
		}

		if p.TLS && p.PublicKey != "" && p.SNI != "" {
			parts = append(parts, fmt.Sprintf("reality-base64-pubkey=%s", p.PublicKey))
			if p.ShortID != "" {
				parts = append(parts, fmt.Sprintf("reality-hex-shortid=%s", p.ShortID))
			}
		}
	case "http":
		parts = append(parts, "obfs=http")
		if p.Host != "" {
			parts = append(parts, fmt.Sprintf("obfs-host=%s", p.Host))
		}
		if p.Path != "" {
			parts = append(parts, fmt.Sprintf("obfs-uri=%s", p.Path))
		}
	case "tcp":
		if p.TLS {
			parts = append(parts, "obfs=over-tls")

			if p.PublicKey != "" && p.SNI == "" {
				log.Printf("Quantumult X vless reality: public key present but SNI missing; skipping reality output.")
			}
			if p.ShortID != "" && p.PublicKey == "" {
				log.Printf("Quantumult X vless reality: shortid present but public key missing; skipping reality output.")
			}

			if p.PublicKey != "" && p.SNI != "" {
				parts = append(parts, fmt.Sprintf("obfs-host=%s", p.SNI))
				parts = append(parts, fmt.Sprintf("reality-base64-pubkey=%s", p.PublicKey))
				if p.ShortID != "" {
					parts = append(parts, fmt.Sprintf("reality-hex-shortid=%s", p.ShortID))
				}
				if p.Flow != "" {
					parts = append(parts, fmt.Sprintf("vless-flow=%s", p.Flow))
				}
			}
		}
	default:
		if p.TLS {
			parts = append(parts, "obfs=over-tls")
			if p.SNI != "" {
				parts = append(parts, fmt.Sprintf("obfs-host=%s", p.SNI))
			}
		}
	}

	if tfo != nil && *tfo {
		parts = append(parts, "fast-open=true")
	}
	if udp != nil && *udp {
		parts = append(parts, "udp-relay=true")
	}

	parts = append(parts, fmt.Sprintf("tag=%s", p.Remark))
	return strings.Join(parts, ", "), nil
}

func (p *VLESSProxy) ToSingboxConfig(ext *config.ProxySetting) (map[string]interface{}, error) {
	outbound := map[string]interface{}{
		"type":        "vless",
		"tag":         p.Remark,
		"server":      p.Server,
		"server_port": p.Port,
		"uuid":        p.UUID,
	}

	if p.Flow != "" {
		outbound["flow"] = p.Flow
	}

	if p.TLS {
		tls := map[string]interface{}{
			"enabled": true,
		}
		if p.SNI != "" {
			tls["server_name"] = p.SNI
		}
		if p.AllowInsecure {
			tls["insecure"] = true
		}
		outbound["tls"] = tls
	}

	if p.Network == "ws" {
		transport := map[string]interface{}{
			"type": "ws",
		}
		if p.Path != "" {
			transport["path"] = p.Path
		}
		if p.Host != "" {
			transport["headers"] = map[string]string{
				"Host": p.Host,
			}
		}
		outbound["transport"] = transport
	} else if p.Network == "grpc" {
		transport := map[string]interface{}{
			"type": "grpc",
		}
		if p.Path != "" {
			transport["service_name"] = p.Path
		}
		outbound["transport"] = transport
	} else if p.Network == "http" || p.Network == "h2" {
		transport := map[string]interface{}{
			"type": "http",
		}
		if p.Path != "" {
			transport["path"] = p.Path
		}
		if p.Host != "" {
			transport["host"] = []string{p.Host}
		}
		outbound["transport"] = transport
	}

	return outbound, nil
}
