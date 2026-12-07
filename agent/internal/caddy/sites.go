package caddy

import (
	"encoding/json"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Site is one host a server answers for.
type Site struct {
	Host       string // example.com, *.example.com, or ":8080" for a bare port
	Group      string // all hosts of the same block
	Port       uint32
	ListenIP   string // "" = all interfaces
	TLS        string // auto | internal | custom | off
	Upstreams  []string
	Handlers   []string
	Root       string
	RedirectTo string
}

type route struct {
	Match []struct {
		Host []string `json:"host"`
	} `json:"match"`
	Handle []json.RawMessage `json:"handle"`
}

type handler struct {
	Handler   string `json:"handler"`
	Routes    []route
	Upstreams []struct {
		Dial string `json:"dial"`
	} `json:"upstreams"`
	Root      string              `json:"root"`
	Headers   map[string][]string `json:"headers"`
	Status    json.RawMessage     `json:"status_code"`
	Transport struct {
		Protocol string `json:"protocol"`
	} `json:"transport"`
}

type adapted struct {
	Apps struct {
		HTTP struct {
			HTTPPort int `json:"http_port"`
			Servers  map[string]struct {
				Listen       []string `json:"listen"`
				Routes       []route  `json:"routes"`
				AutomaticTLS *struct {
					Disable bool     `json:"disable"`
					Skip    []string `json:"skip"`
				} `json:"automatic_https"`
				TLSPolicies []json.RawMessage `json:"tls_connection_policies"`
			} `json:"servers"`
		} `json:"http"`
		TLS struct {
			Automation struct {
				Policies []struct {
					Subjects []string `json:"subjects"`
					Issuers  []struct {
						Module string `json:"module"`
					} `json:"issuers"`
				} `json:"policies"`
			} `json:"automation"`
			Certificates map[string]json.RawMessage `json:"certificates"`
		} `json:"tls"`
	} `json:"apps"`
}

// ParseSites turns adapted Caddy JSON into the sites it serves.
func ParseSites(raw []byte) ([]Site, error) {
	var cfg adapted
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	internal := map[string]bool{}
	acme := map[string]bool{}
	defaultInternal := false // a policy without subjects (e.g. local_certs) covers every other host
	for _, p := range cfg.Apps.TLS.Automation.Policies {
		for _, iss := range p.Issuers {
			if len(p.Subjects) == 0 {
				defaultInternal = defaultInternal || iss.Module == "internal"
				continue
			}
			for _, sub := range p.Subjects {
				if iss.Module == "internal" {
					internal[sub] = true
				} else {
					acme[sub] = true
				}
			}
		}
	}
	custom := len(cfg.Apps.TLS.Certificates) > 0

	names := make([]string, 0, len(cfg.Apps.HTTP.Servers))
	for n := range cfg.Apps.HTTP.Servers {
		names = append(names, n)
	}
	sort.Strings(names)

	seen := map[string]bool{}
	var out []Site
	for _, name := range names {
		srv := cfg.Apps.HTTP.Servers[name]
		ip, port := listenPort(srv.Listen)
		httpPort := cfg.Apps.HTTP.HTTPPort
		if httpPort == 0 {
			httpPort = 80
		}
		tlsOff := int(port) == httpPort || (srv.AutomaticTLS != nil && srv.AutomaticTLS.Disable && len(srv.TLSPolicies) == 0)
		skip := map[string]bool{}
		if srv.AutomaticTLS != nil {
			for _, h := range srv.AutomaticTLS.Skip {
				skip[h] = true
			}
		}
		for _, r := range srv.Routes {
			var hosts []string
			for _, m := range r.Match {
				hosts = append(hosts, m.Host...)
			}
			info := handlers{}
			info.walk(r.Handle)
			if len(hosts) == 0 {
				hosts = []string{":" + strconv.Itoa(int(port))}
			}
			group := strings.Join(hosts, ", ")
			for _, h := range hosts {
				key := h + "|" + strconv.Itoa(int(port))
				if seen[key] {
					continue
				}
				seen[key] = true
				s := Site{Host: h, Group: group, Port: port, ListenIP: ip, Upstreams: info.upstreams,
					Handlers: info.kinds, Root: info.root, RedirectTo: info.redirect}
				switch {
				case tlsOff, skip[h]:
					s.TLS = "off"
				case internal[h]:
					s.TLS = "internal"
				case acme[h]:
					s.TLS = "auto"
				case custom && !strings.HasPrefix(h, ":"):
					s.TLS = "custom"
				case strings.HasPrefix(h, ":"):
					s.TLS = "off"
				case defaultInternal:
					s.TLS = "internal"
				default:
					s.TLS = "auto"
				}
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// listenPort picks the first listener's address and port (":443" -> "", 443).
func listenPort(listen []string) (string, uint32) {
	for _, l := range listen {
		l = strings.TrimPrefix(l, "tcp/")
		host, p, err := net.SplitHostPort(l)
		if err != nil {
			continue
		}
		if i := strings.IndexByte(p, '-'); i >= 0 { // port ranges
			p = p[:i]
		}
		n, err := strconv.Atoi(p)
		if err == nil {
			return host, uint32(n)
		}
	}
	return "", 443
}

type handlers struct {
	kinds     []string
	upstreams []string
	root      string
	redirect  string
}

func (h *handlers) add(kind string) {
	for _, k := range h.kinds {
		if k == kind {
			return
		}
	}
	h.kinds = append(h.kinds, kind)
}

// walk collects what a route does, descending into subroutes.
func (h *handlers) walk(list []json.RawMessage) {
	for _, raw := range list {
		var x handler
		if json.Unmarshal(raw, &x) != nil {
			continue
		}
		switch x.Handler {
		case "subroute":
			for _, r := range x.Routes {
				h.walk(r.Handle)
			}
		case "reverse_proxy":
			if x.Transport.Protocol == "fastcgi" {
				h.add("php_fastcgi")
			} else {
				h.add("reverse_proxy")
			}
			for _, u := range x.Upstreams {
				if u.Dial != "" && !contains(h.upstreams, u.Dial) {
					h.upstreams = append(h.upstreams, u.Dial)
				}
			}
		case "file_server":
			h.add("file_server")
			if x.Root != "" {
				h.root = x.Root
			}
		case "vars":
			if x.Root != "" && h.root == "" {
				h.root = x.Root
			}
		case "php":
			h.add("php") // FrankenPHP
		case "static_response":
			if loc := x.Headers["Location"]; len(loc) > 0 {
				h.add("redirect")
				h.redirect = strings.ReplaceAll(loc[0], "{http.request.uri}", "")
			} else {
				h.add("respond")
			}
		case "encode", "headers", "rewrite", "request_body", "":
			// plumbing, not what the site "is"
		default:
			h.add(x.Handler)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Checkable reports whether the agent can probe the site: a concrete name or
// a bare port, not a wildcard or an unresolved placeholder.
func (s Site) Checkable() bool {
	return s.Host != "" && !strings.Contains(s.Host, "*") && !strings.Contains(s.Host, "{")
}
