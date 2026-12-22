package guard

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const networkdDir = "/run/systemd/network"

var (
	hostRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`)
)

func defaultNet() NetConfig { return NetConfig{Hostname: "immuti"} }

func validateNet(c NetConfig) error {
	if !hostRe.MatchString(c.Hostname) {
		return errf(CodeInvalid, "ungültiger Hostname")
	}
	for _, d := range c.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			return errf(CodeInvalid, "ungültiger DNS-Server %q", d)
		}
	}
	seen, roles := map[string]bool{}, map[string]bool{}
	for _, l := range c.Links {
		if l.Role != "all" && l.Role != "data" && l.Role != "management" {
			return errf(CodeInvalid, "unbekannte Rolle %q", l.Role)
		}
		if roles[l.Role] {
			return errf(CodeInvalid, "Rolle %s ist doppelt vergeben", l.Role)
		}
		roles[l.Role] = true
		if len(l.Members) == 0 {
			return errf(CodeInvalid, "Netzwerkverbindung ohne Schnittstelle")
		}
		for _, m := range l.Members {
			if !ifaceRe.MatchString(m) || seen[m] {
				return errf(CodeInvalid, "ungültige oder doppelte Schnittstelle %q", m)
			}
			seen[m] = true
		}
		if len(l.Members) > 1 && l.BondMode != "802.3ad" && l.BondMode != "active-backup" {
			return errf(CodeInvalid, "Bond-Modus muss 802.3ad oder active-backup sein")
		}
		if l.MTU != 0 && (l.MTU < 1280 || l.MTU > 9216) {
			return errf(CodeInvalid, "MTU muss zwischen 1280 und 9216 liegen")
		}
		if !l.DHCP {
			if _, err := netip.ParsePrefix(l.Address); err != nil {
				return errf(CodeInvalid, "Adresse bitte mit Präfix angeben, z. B. 192.168.1.10/24")
			}
		}
		if l.Gateway != "" {
			if _, err := netip.ParseAddr(l.Gateway); err != nil {
				return errf(CodeInvalid, "ungültiges Gateway")
			}
		}
	}
	if len(c.Links) > 0 && !roles["all"] && !(roles["data"] && roles["management"]) {
		return errf(CodeInvalid, "Es wird entweder eine gemeinsame oder je eine Daten- und Management-Verbindung benötigt")
	}
	if roles["all"] && len(roles) > 1 {
		return errf(CodeInvalid, "Gemeinsame und getrennte Verbindungen lassen sich nicht mischen")
	}
	return nil
}

func linkName(l Link) string {
	if len(l.Members) > 1 {
		return "bond-" + map[string]string{"all": "all", "data": "data", "management": "mgmt"}[l.Role]
	}
	return l.Members[0]
}

// renderNet returns systemd-networkd units and the nftables ruleset.
func renderNet(c NetConfig) (map[string]string, string) {
	files := map[string]string{}
	network := func(name string, l Link) string {
		var b strings.Builder
		fmt.Fprintf(&b, "[Match]\nName=%s\n", name)
		if l.MTU != 0 {
			fmt.Fprintf(&b, "\n[Link]\nMTUBytes=%d\n", l.MTU)
		}
		b.WriteString("\n[Network]\nLinkLocalAddressing=ipv6\nLLMNR=no\nMulticastDNS=no\n")
		if l.DHCP {
			b.WriteString("DHCP=yes\n")
		} else {
			fmt.Fprintf(&b, "DHCP=no\nIPv6AcceptRA=no\nAddress=%s\n", l.Address)
			if l.Gateway != "" {
				fmt.Fprintf(&b, "Gateway=%s\n", l.Gateway)
			}
		}
		for _, d := range c.DNS {
			fmt.Fprintf(&b, "DNS=%s\n", d)
		}
		// Time servers come from the signed image only, never from DHCP.
		b.WriteString("\n[DHCPv4]\nUseNTP=no\nUseHostname=no\n\n[DHCPv6]\nUseNTP=no\n")
		return b.String()
	}
	if len(c.Links) == 0 {
		files["80-default.network"] = "[Match]\nType=ether\nKind=!*\n\n[Network]\nDHCP=yes\nLLMNR=no\nMulticastDNS=no\n\n[DHCPv4]\nUseNTP=no\nUseHostname=no\n"
	}
	mgmtIf, dataIf := "", ""
	for _, l := range c.Links {
		n := linkName(l)
		if len(l.Members) > 1 {
			mode := "Mode=" + l.BondMode + "\nMIIMonitorSec=100ms\n"
			if l.BondMode == "802.3ad" {
				mode += "TransmitHashPolicy=layer3+4\nLACPTransmitRate=fast\n"
			}
			files["10-"+n+".netdev"] = "[NetDev]\nName=" + n + "\nKind=bond\n\n[Bond]\n" + mode
			for _, m := range l.Members {
				files["20-"+m+".network"] = "[Match]\nName=" + m + "\n\n[Network]\nBond=" + n + "\n"
			}
		}
		files["30-"+n+".network"] = network(n, l)
		switch l.Role {
		case "management":
			mgmtIf = n
		case "data":
			dataIf = n
		}
	}
	web, data := "tcp dport 443", "tcp dport { 445, 9000 }"
	if mgmtIf != "" {
		web = `iifname "` + mgmtIf + `" ` + web
	}
	if dataIf != "" {
		data = `iifname "` + dataIf + `" ` + data
	}
	nft := `flush ruleset
table inet immuti {
	set webflood { type ipv4_addr; flags dynamic, timeout; timeout 1m; }
	chain input {
		type filter hook input priority 0; policy drop;
		ct state established,related accept
		ct state invalid drop
		iif lo accept
		icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 50/second accept
		icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		` + web + ` ct state new add @webflood { ip saddr limit rate over 300/minute burst 100 packets } drop
		` + web + ` accept
		` + data + ` accept
	}
	chain forward { type filter hook forward priority 0; policy drop; }
	chain output { type filter hook output priority 0; policy accept; }
}
`
	return files, nft
}

func loadNet(file string) NetConfig {
	c := defaultNet()
	if b, err := os.ReadFile(file); err == nil {
		var n NetConfig
		if json.Unmarshal(b, &n) == nil && validateNet(n) == nil {
			c = n
		}
	}
	return c
}

func applyNet(c NetConfig) error {
	files, nft := renderNet(c)
	if err := os.MkdirAll(networkdDir, 0o755); err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(networkdDir, "*"))
	for _, f := range old {
		os.Remove(f)
	}
	for n, content := range files {
		if err := os.WriteFile(filepath.Join(networkdDir, n), []byte(content), 0o644); err != nil {
			return err
		}
	}
	unix.Sethostname([]byte(c.Hostname))
	if _, err := runIn(30*time.Second, nft, "nft", "-f", "-"); err != nil {
		return err
	}
	run(30*time.Second, "networkctl", "reload")
	if len(c.Links) > 0 {
		args := []string{"reconfigure"}
		for _, l := range c.Links {
			args = append(args, l.Members...)
			if len(l.Members) > 1 {
				args = append(args, linkName(l))
			}
		}
		run(30*time.Second, "networkctl", args...)
	}
	return nil
}

func listIfaces() []Iface {
	out := []Iface{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		x := Iface{Name: i.Name, MAC: i.HardwareAddr.String(), Up: i.Flags&net.FlagRunning != 0, Addrs: []string{}}
		if b, err := os.ReadFile("/sys/class/net/" + i.Name + "/speed"); err == nil {
			x.Speed, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		as, _ := i.Addrs()
		for _, a := range as {
			x.Addrs = append(x.Addrs, a.String())
		}
		out = append(out, x)
	}
	return out
}

// NetCheck tests gateway and name resolution for the local console.
func NetCheck() []string {
	out := []string{}
	gw := ""
	if s, err := run(5*time.Second, "ip", "-4", "route", "show", "default"); err == nil {
		if f := strings.Fields(s); len(f) > 2 {
			gw = f[2]
		}
	}
	if gw == "" {
		out = append(out, "Gateway   keines eingerichtet")
	} else if _, err := run(5*time.Second, "ping", "-c", "1", "-W", "2", gw); err != nil {
		out = append(out, "Gateway   "+gw+" antwortet nicht")
	} else {
		out = append(out, "Gateway   "+gw+" erreichbar")
	}
	if a, err := net.LookupHost("ptbtime1.ptb.de"); err != nil {
		out = append(out, "DNS       Namensauflösung fehlgeschlagen")
	} else {
		out = append(out, "DNS       ptbtime1.ptb.de = "+a[0])
	}
	return out
}
