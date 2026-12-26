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

type MieruParser struct{}

func (p *MieruParser) Name() string {
	return "Mieru"
}

func (p *MieruParser) CanParseLine(line string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "mierus://")
}

func (p *MieruParser) ParseSingle(line string) (core.ParsableProxy, error) {
	u, err := url.Parse(strings.TrimSpace(line))
	if err != nil {
		return nil, fmt.Errorf("invalid mierus link: %w", err)
	}
	if strings.ToLower(u.Scheme) != "mierus" || u.Opaque != "" {
		return nil, fmt.Errorf("not a valid mierus:// link")
	}
	if u.User == nil {
		return nil, fmt.Errorf("mierus: missing user info")
	}
	userName := u.User.Username()
	password, _ := u.User.Password()
	if userName == "" || password == "" {
		return nil, fmt.Errorf("mierus: username and password are required")
	}
	server := u.Hostname()
	if server == "" {
		return nil, fmt.Errorf("mierus: missing server host")
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("mierus: invalid query: %w", err)
	}
	ports := q["port"]
	protos := q["protocol"]

	var portVal, protoVal string
	if len(ports) > 0 {
		if len(ports) != len(protos) {
			return nil, fmt.Errorf("mierus: mismatched number of port and protocol values")
		}
		if len(ports) != 1 {
			return nil, fmt.Errorf("mierus: multiple port bindings cannot be represented in one mihomo mieru outbound")
		}
		portVal = ports[0]
		protoVal = strings.ToUpper(strings.TrimSpace(protos[0]))
		if protoVal != "TCP" && protoVal != "UDP" {
			return nil, fmt.Errorf("mierus: invalid protocol %q", protos[0])
		}
	} else {
		portVal = u.Port()
		if portVal == "" {
			return nil, fmt.Errorf("mierus: port is required in query or authority")
		}
		protoVal = "TCP"
		if len(protos) > 1 {
			return nil, fmt.Errorf("mierus: mismatched number of port and protocol values")
		}
		if len(protos) == 1 {
			protoVal = strings.ToUpper(strings.TrimSpace(protos[0]))
			if protoVal != "TCP" && protoVal != "UDP" {
				return nil, fmt.Errorf("mierus: invalid protocol %q", protos[0])
			}
		}
	}

	mtu := ""
	if v := q.Get("mtu"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("mierus: invalid mtu %q", v)
		}
		mtu = strconv.Itoa(n)
	}
	profile := q.Get("profile")
	if profile == "" {
		profile = "default"
	}

	mp := &impl.MieruProxy{
		BaseProxy: core.BaseProxy{
			Type:   "mieru",
			Server: server,
			Group:  q.Get("group"),
		},
		Transport:      protoVal,
		UserName:       userName,
		Password:       password,
		Multiplexing:   q.Get("multiplexing"),
		HandshakeMode:  q.Get("handshake-mode"),
		TrafficPattern: q.Get("traffic-pattern"),
		Profile:        profile,
		MTU:            mtu,
	}
	if strings.Contains(portVal, "-") {
		parts := strings.Split(portVal, "-")
		if len(parts) != 2 {
			return nil, fmt.Errorf("mierus: invalid port range %q", portVal)
		}
		begin, err1 := strconv.Atoi(parts[0])
		end, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || begin < 1 || begin > 65535 || end < 1 || end > 65535 || begin > end {
			return nil, fmt.Errorf("mierus: invalid port range %q", portVal)
		}
		mp.PortRange = fmt.Sprintf("%d-%d", begin, end)
	} else {
		portNum, err := strconv.Atoi(portVal)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("mierus: invalid port %q", portVal)
		}
		mp.Port = portNum
	}

	mp.Remark = u.Fragment
	if mp.Remark == "" {
		mp.Remark = net.JoinHostPort(server, portVal)
	}
	if mp.Group == "" {
		mp.Group = core.MIERU_DEFAULT_GROUP
	}

	return toValidatedMihomoProxy(mp)
}

func (p *MieruParser) ParseClash(config map[string]interface{}) (core.ParsableProxy, error) {
	portNum := utils.GetIntField(config, "port")
	portRange := utils.GetStringField(config, "port-range")
	if portNum != 0 && portRange != "" {
		return nil, fmt.Errorf("mieru: port and port-range cannot be set at the same time")
	}
	transport := strings.ToUpper(strings.TrimSpace(utils.GetStringField(config, "transport")))
	if transport != "TCP" && transport != "UDP" {
		return nil, fmt.Errorf("mieru: transport must be TCP or UDP")
	}
	mp := &impl.MieruProxy{
		BaseProxy: core.BaseProxy{
			Type:   "mieru",
			Server: utils.GetStringField(config, "server"),
			Port:   portNum,
			Remark: utils.GetStringField(config, "name"),
			UDP:    utils.GetBoolPtrField(config, "udp"),
			TFO:    utils.GetBoolPtrField(config, "tfo"),
		},
		PortRange:      portRange,
		Transport:      transport,
		UserName:       utils.GetStringField(config, "username"),
		Password:       utils.GetStringField(config, "password"),
		Multiplexing:   utils.GetStringField(config, "multiplexing"),
		HandshakeMode:  utils.GetStringField(config, "handshake-mode"),
		TrafficPattern: utils.GetStringField(config, "traffic-pattern"),
	}
	if mp.Remark == "" {
		portPart := mp.PortRange
		if portPart == "" {
			portPart = strconv.Itoa(mp.Port)
		}
		mp.Remark = net.JoinHostPort(mp.Server, portPart)
	}
	mp.Group = core.MIERU_DEFAULT_GROUP

	return toValidatedMihomoProxy(mp)
}
