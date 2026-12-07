package sysadmin

import (
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Rule is one firewall rule.
type Rule struct {
	Num     int    `json:"num,omitempty"` // ufw rule number
	To      string `json:"to"`
	Action  string `json:"action"` // ALLOW | DENY | REJECT | LIMIT
	Dir     string `json:"dir,omitempty"`
	From    string `json:"from"`
	V6      bool   `json:"v6,omitempty"`
	Comment string `json:"comment,omitempty"`
	Raw     string `json:"raw"` // the rule as the tool prints it (used to delete it safely)
}

// Listener is a port something listens on.
type Listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	Public  bool   `json:"public"` // not only on loopback
}

// Firewall is the firewall's state.
type Firewall struct {
	Tool       string     `json:"tool"` // ufw | firewalld | nftables | iptables | ""
	Active     bool       `json:"active"`
	Incoming   string     `json:"incoming,omitempty"` // default policy
	Outgoing   string     `json:"outgoing,omitempty"`
	Zone       string     `json:"zone,omitempty"`
	Rules      []Rule     `json:"rules"`
	Raw        string     `json:"raw,omitempty"` // nftables/iptables listing, read-only
	Listening  []Listener `json:"listening"`
	SSHPort    int        `json:"sshPort"`
	CanInstall bool       `json:"canInstall"`
}

var (
	ufwNumRe     = regexp.MustCompile(`^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+?)\s*$`)
	ufwDefaultRe = regexp.MustCompile(`Default:\s*(\w+)\s*\(incoming\),\s*(\w+)\s*\(outgoing\)`)
	portRe       = regexp.MustCompile(`^\d{1,5}(:\d{1,5})?$`)
	commentRe    = regexp.MustCompile(`^[A-Za-z0-9 .,_()/+:-]{0,60}$`)
)

// FirewallStatus reads the firewall and what's listening.
func (s *System) FirewallStatus(ctx context.Context) (*Firewall, error) {
	f := &Firewall{Rules: []Rule{}, Listening: s.listening(ctx), SSHPort: s.sshPort(ctx)}
	switch {
	case s.look("ufw"):
		f.Tool = "ufw"
		verbose, err := s.out(ctx, "ufw", "status", "verbose")
		if err != nil {
			return nil, fmt.Errorf("ufw status: %w", err)
		}
		f.Active = strings.Contains(verbose, "Status: active")
		if m := ufwDefaultRe.FindStringSubmatch(verbose); m != nil {
			f.Incoming, f.Outgoing = m[1], m[2]
		}
		if f.Active {
			out, _ := s.out(ctx, "ufw", "status", "numbered")
			f.Rules = parseUFW(out)
		} else if out, err := s.out(ctx, "ufw", "show", "added"); err == nil {
			for _, l := range lines(out) {
				if strings.HasPrefix(l, "ufw ") {
					f.Rules = append(f.Rules, Rule{Raw: strings.TrimPrefix(l, "ufw "), To: strings.TrimPrefix(l, "ufw ")})
				}
			}
		}
	case s.look("firewall-cmd"):
		f.Tool = "firewalld"
		state, _, _ := s.code(ctx, "firewall-cmd", "--state")
		f.Active = strings.TrimSpace(state) == "running"
		if !f.Active {
			break
		}
		zone, _ := s.out(ctx, "firewall-cmd", "--get-default-zone")
		f.Zone = strings.TrimSpace(zone)
		all, err := s.out(ctx, "firewall-cmd", "--zone="+f.Zone, "--list-all")
		if err != nil {
			return nil, err
		}
		f.Rules, f.Incoming = parseFirewalld(all)
		f.Outgoing = "allow"
	case s.look("nft"):
		f.Tool = "nftables"
		out, _ := s.out(ctx, "nft", "list", "ruleset")
		f.Raw = truncate(out, 64<<10)
		f.Active = strings.TrimSpace(out) != ""
		f.CanInstall = s.Manager() == "apt"
	case s.look("iptables"):
		f.Tool = "iptables"
		out, _ := s.out(ctx, "iptables", "-S")
		f.Raw = truncate(out, 64<<10)
		f.Active = len(lines(out)) > 3
		f.CanInstall = s.Manager() == "apt"
	default:
		f.CanInstall = s.Manager() == "apt"
	}
	return f, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "\n…"
	}
	return s
}

func parseUFW(out string) []Rule {
	rules := []Rule{}
	for _, l := range lines(out) {
		m := ufwNumRe.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		r := Rule{Num: n, To: strings.TrimSpace(m[2]), Action: m[3], Dir: m[4], From: strings.TrimSpace(m[5])}
		if from, c, ok := strings.Cut(r.From, "#"); ok {
			r.From, r.Comment = strings.TrimSpace(from), strings.TrimSpace(c)
		}
		r.V6 = strings.Contains(r.To, "(v6)") || strings.Contains(r.From, "(v6)")
		r.Raw = strings.Join(strings.Fields(m[2]+" "+m[3]+" "+m[4]+" "+m[5]), " ")
		rules = append(rules, r)
	}
	return rules
}

func parseFirewalld(all string) ([]Rule, string) {
	rules := []Rule{}
	target := "deny"
	for _, l := range lines(all) {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "target":
			if v == "ACCEPT" {
				target = "allow"
			}
		case "services":
			for _, x := range strings.Fields(v) {
				rules = append(rules, Rule{To: x, Action: "ALLOW", From: "Anywhere", Raw: "service:" + x})
			}
		case "ports":
			for _, x := range strings.Fields(v) {
				rules = append(rules, Rule{To: x, Action: "ALLOW", From: "Anywhere", Raw: "port:" + x})
			}
		case "sources":
			for _, x := range strings.Fields(v) {
				rules = append(rules, Rule{To: "Anywhere", Action: "ALLOW", From: x, Raw: "source:" + x})
			}
		case "rich rules":
			if v != "" {
				rules = append(rules, Rule{To: v, Action: "RICH", Raw: "rich:" + v})
			}
		default:
			if strings.HasPrefix(strings.TrimSpace(l), "rule ") {
				r := strings.TrimSpace(l)
				rules = append(rules, Rule{To: r, Action: "RICH", Raw: "rich:" + r})
			}
		}
	}
	return rules, target
}

func (s *System) listening(ctx context.Context) []Listener {
	out, err := s.out(ctx, "ss", "-Htlnup")
	if err != nil {
		return []Listener{}
	}
	seen := map[string]bool{}
	list := []Listener{}
	procRe := regexp.MustCompile(`users:\(\("([^"]+)"`)
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		addr := strings.Trim(local[:i], "[]")
		if j := strings.Index(addr, "%"); j >= 0 {
			addr = addr[:j]
		}
		lst := Listener{Proto: f[0], Address: addr, Port: port}
		if m := procRe.FindStringSubmatch(l); m != nil {
			lst.Process = m[1]
		}
		ip := net.ParseIP(addr)
		lst.Public = addr == "*" || addr == "0.0.0.0" || addr == "::" || (ip != nil && !ip.IsLoopback())
		key := lst.Proto + "/" + strconv.Itoa(port) + "/" + strconv.FormatBool(lst.Public)
		if seen[key] {
			continue
		}
		seen[key] = true
		list = append(list, lst)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Public != list[j].Public {
			return list[i].Public
		}
		return list[i].Port < list[j].Port
	})
	return list
}

func (s *System) sshPort(ctx context.Context) int {
	if out, err := s.out(ctx, s.sshdBin(), "-T"); err == nil {
		for _, l := range lines(out) {
			if v, ok := strings.CutPrefix(l, "port "); ok {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					return n
				}
			}
		}
	}
	return 22
}

// RuleSpec is a rule to add.
type RuleSpec struct {
	Action  string // allow | deny | limit
	Port    string // 22, 8000:8100
	Proto   string // tcp | udp | "" (both)
	From    string // IP or CIDR, "" = anywhere
	Comment string
}

func (r RuleSpec) check() error {
	if r.Action != "allow" && r.Action != "deny" && r.Action != "limit" {
		return fmt.Errorf("%w: action is allow, deny or limit", ErrInvalid)
	}
	if !portRe.MatchString(r.Port) {
		return fmt.Errorf("%w: port is a number or a range like 8000:8100", ErrInvalid)
	}
	for _, p := range strings.Split(r.Port, ":") {
		if n, _ := strconv.Atoi(p); n < 1 || n > 65535 {
			return fmt.Errorf("%w: ports are 1 to 65535", ErrInvalid)
		}
	}
	if strings.Contains(r.Port, ":") && r.Proto == "" {
		return fmt.Errorf("%w: a port range needs tcp or udp", ErrInvalid)
	}
	if r.Proto != "" && r.Proto != "tcp" && r.Proto != "udp" {
		return fmt.Errorf("%w: protocol is tcp or udp", ErrInvalid)
	}
	if r.From != "" {
		if _, _, err := net.ParseCIDR(r.From); err != nil && net.ParseIP(r.From) == nil {
			return fmt.Errorf("%w: from is an IP address or a CIDR range", ErrInvalid)
		}
	}
	if !commentRe.MatchString(r.Comment) {
		return fmt.Errorf("%w: comments are up to 60 plain characters", ErrInvalid)
	}
	return nil
}

// AddRule adds a firewall rule.
func (s *System) AddRule(ctx context.Context, r RuleSpec) error {
	if err := r.check(); err != nil {
		return err
	}
	switch {
	case s.look("ufw"):
		args := []string{r.Action}
		if r.From != "" {
			args = append(args, "from", r.From)
		} else {
			args = append(args, "from", "any")
		}
		args = append(args, "to", "any", "port", r.Port)
		if r.Proto != "" {
			args = append(args, "proto", r.Proto)
		}
		if r.Comment != "" {
			args = append(args, "comment", r.Comment)
		}
		_, err := s.out(ctx, "ufw", args...)
		return err
	case s.look("firewall-cmd"):
		if r.Action == "limit" {
			return fmt.Errorf("%w: rate limits are a ufw feature", ErrUnsupported)
		}
		protos := []string{r.Proto}
		if r.Proto == "" {
			protos = []string{"tcp", "udp"}
		}
		for _, p := range protos {
			var arg string
			port := strings.ReplaceAll(r.Port, ":", "-")
			if r.From == "" && r.Action == "allow" {
				arg = "--add-port=" + port + "/" + p
			} else {
				fam := "ipv4"
				if strings.Contains(r.From, ":") {
					fam = "ipv6"
				}
				verdict := map[string]string{"allow": "accept", "deny": "drop"}[r.Action]
				src := ""
				if r.From != "" {
					src = ` source address="` + r.From + `"`
				}
				arg = "--add-rich-rule=rule family=\"" + fam + "\"" + src + ` port port="` + port + `" protocol="` + p + `" ` + verdict
			}
			if _, err := s.out(ctx, "firewall-cmd", "--permanent", arg); err != nil {
				return err
			}
		}
		_, err := s.out(ctx, "firewall-cmd", "--reload")
		return err
	}
	return fmt.Errorf("%w: rules can be changed with ufw or firewalld only", ErrUnsupported)
}

// DeleteRule deletes the rule the panel showed: ufw by number, checked
// against the rule's text so a renumbered list can't delete the wrong one.
func (s *System) DeleteRule(ctx context.Context, num int, raw string) error {
	switch {
	case s.look("ufw"):
		out, err := s.out(ctx, "ufw", "status", "numbered")
		if err != nil {
			return err
		}
		for _, r := range parseUFW(out) {
			if r.Num == num {
				if r.Raw != raw {
					return fmt.Errorf("%w: the rules changed since they were read; reload and try again", ErrConflict)
				}
				_, err := s.out(ctx, "ufw", "--force", "delete", strconv.Itoa(num))
				return err
			}
		}
		return fmt.Errorf("%w: no rule %d", ErrNotFound, num)
	case s.look("firewall-cmd"):
		kind, v, _ := strings.Cut(raw, ":")
		flag := map[string]string{"service": "--remove-service=", "port": "--remove-port=", "source": "--remove-source=", "rich": "--remove-rich-rule="}[kind]
		if flag == "" || v == "" || strings.ContainsAny(v, "\n\x00") {
			return fmt.Errorf("%w: unknown rule", ErrInvalid)
		}
		if _, err := s.out(ctx, "firewall-cmd", "--permanent", flag+v); err != nil {
			return err
		}
		_, err := s.out(ctx, "firewall-cmd", "--reload")
		return err
	}
	return fmt.Errorf("%w: rules can be changed with ufw or firewalld only", ErrUnsupported)
}

// SetFirewall turns ufw on or off. Turning it on first allows the SSH port
// (unless keepSSH is false) and sets incoming to deny, outgoing to allow.
// The agent only connects out, so it keeps working either way.
func (s *System) SetFirewall(ctx context.Context, on, keepSSH bool) error {
	if !s.look("ufw") {
		return fmt.Errorf("%w: turning the firewall on and off is done with ufw here; firewalld is a systemd service (see Services)", ErrUnsupported)
	}
	if !on {
		_, err := s.out(ctx, "ufw", "disable")
		return err
	}
	if keepSSH {
		port := strconv.Itoa(s.sshPort(ctx))
		if _, err := s.out(ctx, "ufw", "allow", port+"/tcp", "comment", "SSH (kept open by Fleet Console)"); err != nil {
			return err
		}
	}
	for _, a := range [][]string{{"default", "deny", "incoming"}, {"default", "allow", "outgoing"}} {
		if _, err := s.out(ctx, "ufw", a...); err != nil {
			return err
		}
	}
	_, err := s.out(ctx, "ufw", "--force", "enable")
	return err
}

// --- fail2ban ---

// Jail is one fail2ban jail.
type Jail struct {
	Name            string   `json:"name"`
	CurrentlyFailed int      `json:"currentlyFailed"`
	TotalFailed     int      `json:"totalFailed"`
	CurrentlyBanned int      `json:"currentlyBanned"`
	TotalBanned     int      `json:"totalBanned"`
	Banned          []string `json:"banned"`
	BanTime         string   `json:"bantime,omitempty"`
	FindTime        string   `json:"findtime,omitempty"`
	MaxRetry        string   `json:"maxretry,omitempty"`
}

// Fail2ban is fail2ban's state.
type Fail2ban struct {
	Installed  bool     `json:"installed"`
	Running    bool     `json:"running"`
	Jails      []Jail   `json:"jails"`
	IgnoreIP   []string `json:"ignoreip"`
	CanInstall bool     `json:"canInstall"`
	Managed    bool     `json:"managed"` // Fleet Console's jail file exists
}

// Fail2banDropIn holds the settings the panel sets.
const Fail2banDropIn = "/etc/fail2ban/jail.d/zz-fleet-console.local"

// Fail2banStatus reads jails and bans.
func (s *System) Fail2banStatus(ctx context.Context) (*Fail2ban, error) {
	f := &Fail2ban{Jails: []Jail{}, IgnoreIP: []string{}}
	if !s.look("fail2ban-client") {
		f.CanInstall = s.Manager() != ""
		return f, nil
	}
	f.Installed = true
	f.Managed = s.exists(Fail2banDropIn)
	out, err := s.out(ctx, "fail2ban-client", "status")
	if err != nil {
		return f, nil // installed but not running
	}
	f.Running = true
	var names []string
	for _, l := range lines(out) {
		if _, v, ok := strings.Cut(l, "Jail list:"); ok {
			for _, n := range strings.Split(v, ",") {
				if n = strings.TrimSpace(n); n != "" {
					names = append(names, n)
				}
			}
		}
	}
	num := func(v string) int { n, _ := strconv.Atoi(strings.TrimSpace(v)); return n }
	for _, n := range names {
		j := Jail{Name: n, Banned: []string{}}
		st, err := s.out(ctx, "fail2ban-client", "status", n)
		if err != nil {
			continue
		}
		for _, l := range lines(st) {
			l = strings.TrimLeft(l, "|`- \t")
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "Currently failed":
				j.CurrentlyFailed = num(v)
			case "Total failed":
				j.TotalFailed = num(v)
			case "Currently banned":
				j.CurrentlyBanned = num(v)
			case "Total banned":
				j.TotalBanned = num(v)
			case "Banned IP list":
				j.Banned = strings.Fields(v)
			}
		}
		for _, p := range []string{"bantime", "findtime", "maxretry"} {
			if v, err := s.out(ctx, "fail2ban-client", "get", n, p); err == nil {
				v = strings.TrimSpace(v)
				switch p {
				case "bantime":
					j.BanTime = v
				case "findtime":
					j.FindTime = v
				case "maxretry":
					j.MaxRetry = v
				}
			}
		}
		f.Jails = append(f.Jails, j)
	}
	if len(names) > 0 {
		if v, err := s.out(ctx, "fail2ban-client", "get", names[0], "ignoreip"); err == nil {
			for _, l := range lines(v) {
				l = strings.TrimLeft(l, "|`- \t")
				if l != "" && !strings.HasPrefix(l, "These IP") && !strings.HasPrefix(l, "No IP") {
					f.IgnoreIP = append(f.IgnoreIP, strings.Fields(l)...)
				}
			}
		}
	}
	return f, nil
}

func checkIP(ip string, cidrOK bool) error {
	if net.ParseIP(ip) != nil {
		return nil
	}
	if cidrOK {
		if _, _, err := net.ParseCIDR(ip); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: %q isn't an IP address", ErrInvalid, ip)
}

// Ban bans (or unbans) an IP in a jail.
func (s *System) Ban(ctx context.Context, jail, ip string, ban bool) error {
	if !regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`).MatchString(jail) {
		return fmt.Errorf("%w: bad jail name", ErrInvalid)
	}
	if err := checkIP(ip, false); err != nil {
		return err
	}
	verb := map[bool]string{true: "banip", false: "unbanip"}[ban]
	_, err := s.out(ctx, "fail2ban-client", "set", jail, verb, ip)
	return err
}

// SetFail2ban writes the SSH jail's settings and the addresses never banned, then reloads.
func (s *System) SetFail2ban(ctx context.Context, enabled bool, maxRetry int, findTime, banTime string, ignore []string) error {
	if !s.look("fail2ban-client") {
		return fmt.Errorf("%w: fail2ban isn't installed", ErrNotFound)
	}
	span := regexp.MustCompile(`^(-1|\d{1,7}[smhdw]?)$`)
	if maxRetry < 1 || maxRetry > 100 || !span.MatchString(findTime) || !span.MatchString(banTime) {
		return fmt.Errorf("%w: tries 1 to 100; times like 10m, 1h, 1d (bantime -1 bans forever)", ErrInvalid)
	}
	for _, ip := range ignore {
		if err := checkIP(ip, true); err != nil {
			return err
		}
	}
	ign := append([]string{"127.0.0.1/8", "::1"}, ignore...)
	content := "# Written by Fleet Console\n[DEFAULT]\nignoreip = " + strings.Join(uniq(ign), " ") + "\n\n[sshd]\nenabled = " + strconv.FormatBool(enabled) +
		"\nmaxretry = " + strconv.Itoa(maxRetry) + "\nfindtime = " + findTime + "\nbantime = " + banTime + "\n"
	if !s.exists("/var/log/auth.log") && s.look("journalctl") {
		content += "backend = systemd\n"
	}
	old, oldErr := s.read(Fail2banDropIn)
	if err := s.write(Fail2banDropIn, []byte(content), 0o644, -1, -1); err != nil {
		return err
	}
	if _, err := s.out(ctx, "fail2ban-client", "-t"); err != nil {
		if oldErr == nil {
			_ = s.write(Fail2banDropIn, old, 0o644, -1, -1)
		} else {
			_ = os.Remove(Fail2banDropIn)
		}
		return fmt.Errorf("fail2ban rejected the settings, so nothing changed: %s", errorLine(err.Error()))
	}
	if _, err := s.out(ctx, "fail2ban-client", "reload"); err != nil {
		if _, code, _ := s.code(ctx, "systemctl", "restart", "fail2ban"); code != 0 {
			return fmt.Errorf("settings written, but fail2ban didn't reload: %s", errorLine(err.Error()))
		}
	}
	return nil
}

// errorLine picks the line that says ERROR out of fail2ban's chatter (it warns a lot).
func errorLine(s string) string {
	for _, l := range lines(s) {
		if strings.Contains(l, "ERROR") {
			if i := strings.Index(l, "ERROR"); i >= 0 {
				return strings.TrimSpace(l[i+5:])
			}
		}
	}
	return lastLine(s)
}
