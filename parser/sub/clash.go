package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"

	"github.com/gfunc/subconvergo/config"
	"github.com/gfunc/subconvergo/parser/core"
	"github.com/gfunc/subconvergo/parser/proxy"
	"github.com/gfunc/subconvergo/parser/utils"
	proxyCore "github.com/gfunc/subconvergo/proxy/core"
	"github.com/gfunc/subconvergo/proxy/impl"
	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/config"
	"gopkg.in/yaml.v3"
)

type ClashSubscriptionParser struct{}

func (p *ClashSubscriptionParser) Name() string {
	return "Clash"
}

func (p *ClashSubscriptionParser) CanParse(content string) bool {
	return strings.Contains(content, "proxies:") || strings.Contains(content, "Proxy:")
}

func (p *ClashSubscriptionParser) Parse(content string) (*core.SubContent, error) {
	return ParseMihomoConfig(content)
}

// ParseMihomoConfig parses Clash YAML format and returns proxies
func ParseMihomoConfig(content string) (*core.SubContent, error) {
	// Try parsing as YAML (Clash format)
	var clashConfig C.RawConfig

	if err := yaml.Unmarshal([]byte(content), &clashConfig); err != nil {
		return nil, fmt.Errorf("failed to parse clash format: %w", err)
	}

	if len(clashConfig.Proxy) == 0 && len(clashConfig.ProxyGroup) == 0 && len(clashConfig.Rule) == 0 {
		return nil, fmt.Errorf("no proxies or proxy groups or rules found in clash config")
	}
	custom := &core.SubContent{Proxies: make([]proxyCore.ProxyInterface, 0)}

	for _, proxyMap := range clashConfig.Proxy {
		proxyType, ok := proxyMap["type"].(string)
		if !ok {
			continue
		}

		var p proxyCore.ParsableProxy
		var err error

		switch proxyType {
		case "ss":
			parser := &proxy.ShadowsocksParser{}
			p, err = parser.ParseClash(proxyMap)
		case "ssr":
			parser := &proxy.ShadowsocksRParser{}
			p, err = parser.ParseClash(proxyMap)
		case "vmess":
			parser := &proxy.VMessParser{}
			p, err = parser.ParseClash(proxyMap)
		case "trojan":
			parser := &proxy.TrojanParser{}
			p, err = parser.ParseClash(proxyMap)
		case "snell":
			parser := &proxy.SnellParser{}
			p, err = parser.ParseClash(proxyMap)
		case "http":
			parser := &proxy.HttpParser{}
			p, err = parser.ParseClash(proxyMap)
		case "socks5":
			parser := &proxy.Socks5Parser{}
			p, err = parser.ParseClash(proxyMap)
		case "wireguard":
			parser := &proxy.WireGuardParser{}
			p, err = parser.ParseClash(proxyMap)
		case "hysteria":
			parser := &proxy.HysteriaParser{}
			p, err = parser.ParseClash(proxyMap)
		case "hysteria2":
			parser := &proxy.Hysteria2Parser{}
			p, err = parser.ParseClash(proxyMap)
		case "vless":
			parser := &proxy.VLESSParser{}
			p, err = parser.ParseClash(proxyMap)
		case "tuic":
			parser := &proxy.TUICParser{}
			p, err = parser.ParseClash(proxyMap)
		case "naive":
			parser := &proxy.NaiveParser{}
			p, err = parser.ParseClash(proxyMap)
		case "mieru":
			parser := &proxy.MieruParser{}
			p, err = parser.ParseClash(proxyMap)
		case "anytls":
			parser := &proxy.AnyTLSParser{}
			p, err = parser.ParseClash(proxyMap)
		default:
			p, err = parseMihomoProxy(proxyMap)
		}

		if err != nil {
			log.Printf("failed to parse proxy in clash format: %v", err)
			continue
		}

		// Extract underlying proxy
		if val, ok := proxyMap["dialer-proxy"].(string); ok && val != "" {
			p.SetUnderlyingProxy(val)
		} else if val, ok := proxyMap["underlying-proxy"].(string); ok && val != "" {
			p.SetUnderlyingProxy(val)
		}

		// Wrap in MihomoProxy to preserve original config
		p, err = utils.ToMihomoProxyFromClash(p, proxyMap)
		if err != nil {
			log.Printf("failed to wrap proxy in mihomo proxy: %v", err)
			continue
		}

		custom.Proxies = append(custom.Proxies, p)
	}
	custom.Groups = make([]config.ProxyGroupConfig, 0)
	for _, groupMap := range clashConfig.ProxyGroup {
		if len(custom.Groups) >= utils.MaxSourceProxyGroups {
			log.Printf("[ParseMihomoConfig] source contributes more than %d proxy-groups, dropping the rest", utils.MaxSourceProxyGroups)
			break
		}
		groupBytes, err := json.Marshal(groupMap)
		if err != nil {
			log.Printf("failed to marshal proxy group: %v", err)
			continue
		}
		var proxyGroup config.ProxyGroupConfig
		if err := json.Unmarshal(groupBytes, &proxyGroup); err != nil {
			log.Printf("failed to unmarshal proxy group: %v", err)
			continue
		}

		// Sanitize source-controlled group scalars.
		proxyGroup.Name = utils.SanitizeScalarField(proxyGroup.Name)
		proxyGroup.URL = utils.SanitizeScalarField(proxyGroup.URL)

		if len(proxyGroup.Proxies) > 0 {
			proxyGroup.Rule = make([]string, len(proxyGroup.Proxies))
			for i, p := range proxyGroup.Proxies {
				proxyGroup.Rule[i] = fmt.Sprintf("[]%s", utils.SanitizeScalarField(p))
			}
		} else if len(proxyGroup.Rule) > 0 {
			// A source clash group legitimately has no "rule" key (that is
			// subconvergo pref syntax): keep only safe forms.
			validated := make([]string, 0, len(proxyGroup.Rule))
			for _, rule := range proxyGroup.Rule {
				rule = utils.SanitizeScalarField(rule)
				if strings.HasPrefix(rule, "[]") || utils.IsSafeGroupFilter(rule) {
					validated = append(validated, rule)
				} else {
					log.Printf("[ParseMihomoConfig] dropping unsafe rule %q from source group %q", rule, proxyGroup.Name)
				}
			}
			proxyGroup.Rule = validated
		}

		// Validate the source-provided filter before honoring it.
		// A safe filter is kept as a group rule (membership is expanded
		// server-side under RE2; the regex text never reaches the client);
		// anything else is stripped and the group preserved in a safe form.
		if filter, ok := groupMap["filter"].(string); ok && filter != "" {
			if utils.IsSafeGroupFilter(filter) {
				proxyGroup.Rule = append(proxyGroup.Rule, filter)
			} else {
				log.Printf("[ParseMihomoConfig] dropping unsafe filter %q from source group %q", filter, proxyGroup.Name)
			}
		}

		custom.Groups = append(custom.Groups, proxyGroup)
	}

	custom.RawRules = clashConfig.Rule
	return custom, nil
}

func ParseMihomoProxy(protocol, content string) (*impl.MihomoProxy, error) {
	// Try base64 decode first (standard subscription format)
	decoded, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		decoded = []byte(content)
	}
	options := make(map[string]any)
	if err := yaml.Unmarshal(decoded, &options); err != nil {
		return nil, fmt.Errorf("failed to parse clash proxy: %s://%s, %w", protocol, content, err)
	}
	if _, ok := options["type"]; !ok {
		options["type"] = protocol
	}
	return parseMihomoProxy(options)
}

func parseMihomoProxy(options map[string]any) (*impl.MihomoProxy, error) {
	mihomoProxy, err := adapter.ParseProxy(options)

	var server string
	var port int
	var remark string

	if err == nil {
		addr := mihomoProxy.Addr()
		var portStr string
		server, portStr, _ = net.SplitHostPort(addr)
		port, _ = strconv.Atoi(portStr)
		remark = mihomoProxy.Name()
	} else {
		log.Printf("mihomo adapter failed to parse proxy: %v, falling back to manual extraction", err)
		server = utils.GetStringField(options, "server")
		port = utils.GetIntField(options, "port")
		remark = utils.GetStringField(options, "name")
	}

	mp := &impl.MihomoProxy{
		ProxyInterface: &proxyCore.BaseProxy{
			Type:   utils.GetStringField(options, "type"),
			Remark: remark,
			Server: server,
			Port:   port,
		},
		Clash:   mihomoProxy,
		Options: options,
	}
	// Sanitize the wrapped BaseProxy fields and the preserved raw options
	// map. This construction bypasses the ToMihomoProxy funnel, and the
	// exported ParseMihomoProxy callers (single-line subscription fallback,
	// parser.ParseProxy fallback) consume the result without any downstream
	// sanitization — this call is load-bearing.
	utils.SanitizeProxy(mp)
	return mp, nil
}
