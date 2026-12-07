package hosting

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DirectAdmin and HestiaCP (also VestaCP): accounts read from their own data
// files and v-* commands, so they show in Hosting and can be moved onto the
// console's web stack. Signing in as an account owner is not offered for them.

func confMap(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[k] = strings.Trim(v, "'\"")
		}
	}
	return m
}

func (h *Host) scanDirectAdmin(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "directadmin", Product: "DirectAdmin", Accounts: []Account{}, Hostname: h.hostname(ctx)}
	if v := confMap(h.path("/usr/local/directadmin/custombuild/versions.txt")); v != nil {
		rep.Version = v["directadmin"]
	}
	if c := confMap(h.path("/usr/local/directadmin/conf/directadmin.conf")); c != nil {
		port := c["port"]
		if port == "" {
			port = "2222"
		}
		if rep.Hostname != "" {
			scheme := "https"
			if c["ssl"] == "0" {
				scheme = "http"
			}
			rep.URL = scheme + "://" + rep.Hostname + ":" + port
		}
	}
	dirs, err := os.ReadDir(h.path("/usr/local/directadmin/data/users"))
	if err != nil {
		rep.Partial = "users: " + err.Error()
		return rep, nil
	}
	for _, d := range dirs {
		if !d.IsDir() || !validUser.MatchString(d.Name()) {
			continue
		}
		c := confMap(h.path(filepath.Join("/usr/local/directadmin/data/users", d.Name(), "user.conf")))
		if c == nil || c["usertype"] == "admin" && c["domain"] == "" {
			continue
		}
		a := Account{Username: d.Name(), LoginAs: d.Name(), Domain: c["domain"], Owner: c["creator"], Plan: c["package"], Email: c["email"], IP: c["ip"], Suspended: c["suspended"] == "yes"}
		if u := confMap(h.path(filepath.Join("/usr/local/directadmin/data/users", d.Name(), "user.usage"))); u != nil {
			a.DiskUsedMB = int64(parseMB(u["quota"]))
		}
		a.DiskLimitMB = limitMB(c["quota"])
		a.Created = strings.SplitN(c["date_created"], " ", 2)[0]
		rep.Accounts = append(rep.Accounts, a)
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

func (h *Host) hestiaBin() string {
	if h.exists("/usr/local/hestia/bin/v-list-users") {
		return h.path("/usr/local/hestia/bin")
	}
	return h.path("/usr/local/vesta/bin")
}

func (h *Host) scanHestia(ctx context.Context) (*Report, error) {
	product := "HestiaCP"
	if !h.exists("/usr/local/hestia/bin/v-list-users") {
		product = "VestaCP"
	}
	rep := &Report{Panel: "hestia", Product: product, Accounts: []Account{}, Hostname: h.hostname(ctx)}
	if c := confMap(h.path("/usr/local/hestia/conf/hestia.conf")); c != nil {
		rep.Version = c["VERSION"]
		if rep.Hostname != "" {
			port := c["BACKEND_PORT"]
			if port == "" {
				port = "8083"
			}
			rep.URL = "https://" + rep.Hostname + ":" + port
		}
	}
	out, err := h.run(ctx, filepath.Join(h.hestiaBin(), "v-list-users"), "json")
	if err != nil {
		rep.Partial = "v-list-users: " + strings.TrimSpace(err.Error())
		return rep, nil
	}
	var users map[string]map[string]any
	if json.Unmarshal(out, &users) != nil {
		rep.Partial = "v-list-users: unexpected answer"
		return rep, nil
	}
	s := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	for name, u := range users {
		if !validUser.MatchString(name) || name == "admin" && s(u, "U_WEB_DOMAINS") == "0" {
			continue
		}
		a := Account{Username: name, LoginAs: name, Plan: s(u, "PACKAGE"), Email: s(u, "CONTACT"), OwnerName: s(u, "NAME"), Suspended: s(u, "SUSPENDED") == "yes", Created: s(u, "DATE")}
		a.DiskUsedMB, _ = strconv.ParseInt(s(u, "U_DISK"), 10, 64)
		a.DiskLimitMB = limitMB(s(u, "DISK_QUOTA"))
		if out, err := h.run(ctx, filepath.Join(h.hestiaBin(), "v-list-web-domains"), name, "json"); err == nil {
			var web map[string]map[string]any
			if json.Unmarshal(out, &web) == nil {
				names := make([]string, 0, len(web))
				for d := range web {
					names = append(names, d)
				}
				sort.Strings(names)
				if len(names) > 0 {
					a.Domain = names[0]
					a.Addons = names[1:]
				}
			}
		}
		rep.Accounts = append(rep.Accounts, a)
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}
