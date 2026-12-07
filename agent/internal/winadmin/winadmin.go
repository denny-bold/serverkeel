// Package winadmin manages Windows servers for the panel: services, the
// Event Log, Windows Update, IIS sites and application pools, certificates
// and installed software. The parsing lives in this file (and is tested on
// any OS); the calls into Windows are in the _windows files.
package winadmin

import (
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ServiceName is the agent's own Windows service.
const ServiceName = "ServerKeelAgent"

var (
	ErrInvalid  = errors.New("invalid")
	ErrNotFound = errors.New("not_found")

	serviceRe  = regexp.MustCompile(`^[A-Za-z0-9_.$@ -]{1,256}$`)
	logRe      = regexp.MustCompile(`^[A-Za-z0-9 ._%/()-]{1,200}$`)
	providerRe = regexp.MustCompile(`^[A-Za-z0-9 ._()-]{1,120}$`)
	iisNameRe  = regexp.MustCompile(`^[A-Za-z0-9 ._()@-]{1,200}$`)
	updateIDRe = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)
)

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---------------------------------------------------------------- Event Log

// EventQuery is what the panel asks for.
type EventQuery struct {
	Log      string
	Levels   []int // 1 critical, 2 error, 3 warning, 4 information (0 = all)
	Hours    int
	Max      int
	Provider string
	EventID  int
}

// XPath builds the wevtutil query. Every part is checked, so nothing from
// the panel reaches the query text unvalidated.
func (q EventQuery) XPath() (string, error) {
	if !logRe.MatchString(q.Log) {
		return "", fmt.Errorf("%w: bad log name", ErrInvalid)
	}
	var parts []string
	var lv []string
	for _, l := range q.Levels {
		if l < 0 || l > 5 {
			return "", fmt.Errorf("%w: levels are 1 to 5", ErrInvalid)
		}
		if l == 4 {
			lv = append(lv, "Level=4", "Level=0") // information is 0 in some logs (Security)
		} else if l > 0 {
			lv = append(lv, "Level="+strconv.Itoa(l))
		}
	}
	if len(lv) > 0 {
		parts = append(parts, "("+strings.Join(lv, " or ")+")")
	}
	if q.Hours > 0 {
		h := min(q.Hours, 24*90)
		parts = append(parts, fmt.Sprintf("TimeCreated[timediff(@SystemTime) <= %d]", int64(h)*3600*1000))
	}
	if q.Provider != "" {
		if !providerRe.MatchString(q.Provider) {
			return "", fmt.Errorf("%w: bad source name", ErrInvalid)
		}
		parts = append(parts, "Provider[@Name='"+q.Provider+"']")
	}
	if q.EventID > 0 {
		if q.EventID > 65535 {
			return "", fmt.Errorf("%w: event IDs go up to 65535", ErrInvalid)
		}
		parts = append(parts, "(EventID="+strconv.Itoa(q.EventID)+")")
	}
	if len(parts) == 0 {
		return "*", nil
	}
	return "*[System[" + strings.Join(parts, " and ") + "]]", nil
}

// Event is one Event Log entry.
type Event struct {
	Time     string `json:"time"`
	Level    string `json:"level"`
	LevelNo  int    `json:"level_no"`
	Provider string `json:"source"`
	ID       int    `json:"id"`
	Record   int64  `json:"record"`
	Computer string `json:"computer,omitempty"`
	User     string `json:"user,omitempty"`
	Message  string `json:"message"`
}

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       int    `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID int64  `xml:"EventRecordID"`
		Computer      string `xml:"Computer"`
		Security      struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []string `xml:"Data"`
	} `xml:"EventData"`
	Rendering struct {
		Message string `xml:"Message"`
		Level   string `xml:"Level"`
	} `xml:"RenderingInfo"`
}

var levelNames = map[int]string{0: "information", 1: "critical", 2: "error", 3: "warning", 4: "information", 5: "verbose"}

// ParseEvents reads wevtutil's /f:RenderedXml output (Event elements, no root).
func ParseEvents(b []byte) ([]Event, error) {
	var doc struct {
		Events []xmlEvent `xml:"Event"`
	}
	if err := xml.Unmarshal(append(append([]byte("<Events>"), b...), []byte("</Events>")...), &doc); err != nil {
		return nil, fmt.Errorf("reading the events: %w", err)
	}
	out := make([]Event, 0, len(doc.Events))
	for _, e := range doc.Events {
		id, _ := strconv.Atoi(strings.TrimSpace(e.System.EventID))
		msg := strings.TrimSpace(e.Rendering.Message)
		if msg == "" {
			msg = strings.Join(e.EventData.Data, " · ")
		}
		ts := e.System.TimeCreated.SystemTime
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			ts = t.UTC().Format(time.RFC3339)
		}
		out = append(out, Event{Time: ts, Level: levelNames[e.System.Level], LevelNo: e.System.Level, Provider: e.System.Provider.Name, ID: id,
			Record: e.System.EventRecordID, Computer: e.System.Computer, User: e.System.Security.UserID, Message: trim(msg, 4000)})
	}
	return out, nil
}

// ---------------------------------------------------------------- IIS

// Site is an IIS web site.
type Site struct {
	ID       int       `json:"id"`
	Name     string    `json:"name"`
	State    string    `json:"state"`
	Bindings []Binding `json:"bindings"`
	Path     string    `json:"path,omitempty"`
	Pool     string    `json:"pool,omitempty"`
}

// Binding is protocol, IP, port and host name.
type Binding struct {
	Protocol string `json:"protocol"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Host     string `json:"host,omitempty"`
}

// Pool is an IIS application pool.
type Pool struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Runtime  string `json:"runtime"`
	Pipeline string `json:"pipeline"`
	Apps     int    `json:"apps"`
}

// ParseBindings reads appcmd's "http/*:80:,https/10.0.0.5:443:www.example.com".
func ParseBindings(s string) []Binding {
	var out []Binding
	for _, b := range strings.Split(s, ",") {
		proto, info, ok := strings.Cut(strings.TrimSpace(b), "/")
		if !ok {
			continue
		}
		// IPv6 addresses are in brackets; split from the right.
		host := ""
		if i := strings.LastIndex(info, ":"); i >= 0 {
			host, info = info[i+1:], info[:i]
		}
		ip, port := info, ""
		if i := strings.LastIndex(info, ":"); i >= 0 {
			ip, port = info[:i], info[i+1:]
		}
		n, _ := strconv.Atoi(port)
		out = append(out, Binding{Protocol: proto, IP: ip, Port: n, Host: host})
	}
	return out
}

type appcmdDoc struct {
	Sites []struct {
		Name     string `xml:"SITE.NAME,attr"`
		ID       int    `xml:"SITE.ID,attr"`
		Bindings string `xml:"bindings,attr"`
		State    string `xml:"state,attr"`
	} `xml:"SITE"`
	Pools []struct {
		Name     string `xml:"APPPOOL.NAME,attr"`
		Runtime  string `xml:"RuntimeVersion,attr"`
		Pipeline string `xml:"PipelineMode,attr"`
		State    string `xml:"state,attr"`
	} `xml:"APPPOOL"`
	Apps []struct {
		Name string `xml:"APP.NAME,attr"`
		Pool string `xml:"APPPOOL.NAME,attr"`
		Site string `xml:"SITE.NAME,attr"`
		Path string `xml:"path,attr"`
	} `xml:"APP"`
	Vdirs []struct {
		App  string `xml:"APP.NAME,attr"`
		Path string `xml:"path,attr"`
		Phys string `xml:"physicalPath,attr"`
	} `xml:"VDIR"`
}

// ParseIIS joins appcmd's site, apppool, app and vdir listings.
func ParseIIS(sites, pools, apps, vdirs []byte) ([]Site, []Pool, error) {
	var d appcmdDoc
	for _, b := range [][]byte{sites, pools, apps, vdirs} {
		if len(b) == 0 {
			continue
		}
		var part appcmdDoc
		if err := xml.Unmarshal(b, &part); err != nil {
			return nil, nil, fmt.Errorf("reading appcmd output: %w", err)
		}
		d.Sites = append(d.Sites, part.Sites...)
		d.Pools = append(d.Pools, part.Pools...)
		d.Apps = append(d.Apps, part.Apps...)
		d.Vdirs = append(d.Vdirs, part.Vdirs...)
	}
	rootPool, rootPath, perPool := map[string]string{}, map[string]string{}, map[string]int{}
	for _, a := range d.Apps {
		perPool[a.Pool]++
		if a.Path == "/" {
			rootPool[a.Site] = a.Pool
		}
	}
	for _, v := range d.Vdirs {
		if v.Path == "/" && strings.HasSuffix(v.App, "/") {
			rootPath[strings.TrimSuffix(v.App, "/")] = v.Phys
		}
	}
	out := make([]Site, 0, len(d.Sites))
	for _, s := range d.Sites {
		out = append(out, Site{ID: s.ID, Name: s.Name, State: strings.ToLower(s.State), Bindings: ParseBindings(s.Bindings), Path: rootPath[s.Name], Pool: rootPool[s.Name]})
	}
	ps := make([]Pool, 0, len(d.Pools))
	for _, p := range d.Pools {
		rt := p.Runtime
		if rt == "" {
			rt = "No managed code"
		}
		ps = append(ps, Pool{Name: p.Name, State: strings.ToLower(p.State), Runtime: rt, Pipeline: p.Pipeline, Apps: perPool[p.Name]})
	}
	return out, ps, nil
}

// IISArgs is the appcmd command line for an action, or an error.
func IISArgs(kind, name, action string) ([]string, error) {
	if !iisNameRe.MatchString(name) {
		return nil, fmt.Errorf("%w: bad name", ErrInvalid)
	}
	switch kind {
	case "site":
		if action != "start" && action != "stop" {
			return nil, fmt.Errorf("%w: sites start or stop", ErrInvalid)
		}
		return []string{action, "site", "/site.name:" + name}, nil
	case "pool":
		if action != "start" && action != "stop" && action != "recycle" {
			return nil, fmt.Errorf("%w: application pools start, stop or recycle", ErrInvalid)
		}
		return []string{action, "apppool", "/apppool.name:" + name}, nil
	}
	return nil, fmt.Errorf("%w: site or pool", ErrInvalid)
}

// ---------------------------------------------------------------- Windows Update

// Update is a pending update.
type Update struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	KB         string `json:"kb"`
	Severity   string `json:"severity"`
	Categories string `json:"categories"`
	Size       int64  `json:"size"`
	Downloaded bool   `json:"downloaded"`
	Reboot     bool   `json:"reboot"`
	Security   bool   `json:"security"`
}

// UpdateIDs checks the update ids picked in the panel (empty = all).
func UpdateIDs(ids []string) error {
	if len(ids) > 200 {
		return fmt.Errorf("%w: at most 200 updates at a time", ErrInvalid)
	}
	for _, id := range ids {
		if !updateIDRe.MatchString(id) {
			return fmt.Errorf("%w: bad update id %q", ErrInvalid, id)
		}
	}
	return nil
}

// PowerShell scripts for Windows Update, run through the Windows Update
// Agent's COM API as LocalSystem. Inputs come in environment variables.
const (
	psUpdatesScan = `$ErrorActionPreference = 'Stop'
$s = New-Object -ComObject Microsoft.Update.Session
$r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$list = @()
foreach ($u in $r.Updates) {
  $cats = @($u.Categories | ForEach-Object { $_.Name })
  $list += [pscustomobject]@{
    id = $u.Identity.UpdateID; title = $u.Title; kb = (@($u.KBArticleIDs) -join ',')
    severity = [string]$u.MsrcSeverity; categories = ($cats -join ', '); size = [int64]$u.MaxDownloadSize
    downloaded = [bool]$u.IsDownloaded; reboot = ($u.InstallationBehavior.RebootBehavior -ne 0)
    security = [bool](($cats -match 'Security').Count -gt 0) -or ([string]$u.MsrcSeverity -ne '')
  }
}
$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$last = $null
try { $h = $s.CreateUpdateSearcher(); $n = $h.GetTotalHistoryCount(); if ($n -gt 0) { $last = $h.QueryHistory(0, 1) | Select-Object -First 1 -ExpandProperty Date } } catch {}
[pscustomobject]@{ updates = @($list); reboot_required = [bool]$reboot; last_install = $last } | ConvertTo-Json -Depth 4 -Compress
`
	psUpdatesInstall = `$ErrorActionPreference = 'Stop'
$want = @(); if ($env:FLEET_UPDATE_IDS) { $want = $env:FLEET_UPDATE_IDS -split ',' }
$s = New-Object -ComObject Microsoft.Update.Session
$r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$pick = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $r.Updates) {
  if ($want.Count -gt 0 -and $want -notcontains $u.Identity.UpdateID) { continue }
  if ($u.InstallationBehavior.CanRequestUserInput) { Write-Output "skipped (needs someone at the screen): $($u.Title)"; continue }
  if (-not $u.EulaAccepted) { $u.AcceptEula() }
  [void]$pick.Add($u)
}
if ($pick.Count -eq 0) { Write-Output 'Nothing to install.'; Write-Output ('RESULT ' + (@{installed=0; failed=0; reboot=$false} | ConvertTo-Json -Compress)); exit 0 }
Write-Output "Downloading $($pick.Count) update(s)..."
$d = $s.CreateUpdateDownloader(); $d.Updates = $pick; [void]$d.Download()
Write-Output 'Installing...'
$i = $s.CreateUpdateInstaller(); $i.Updates = $pick; $res = $i.Install()
$ok = 0; $bad = 0
for ($n = 0; $n -lt $pick.Count; $n++) {
  $code = $res.GetUpdateResult($n).ResultCode
  $t = $pick.Item($n).Title
  if ($code -eq 2 -or $code -eq 3) { $ok++; Write-Output "installed: $t" } else { $bad++; Write-Output "failed (code $code): $t" }
}
Write-Output ('RESULT ' + (@{installed=$ok; failed=$bad; reboot=[bool]$res.RebootRequired} | ConvertTo-Json -Compress))
if ($res.RebootRequired -and $env:FLEET_REBOOT -eq 'if_needed') { Write-Output 'Restarting in 2 minutes.'; shutdown.exe /r /t 120 /c "Windows updates installed from ServerKeel" /d p:2:17 }
`
	psUpdatesHistory = `$ErrorActionPreference = 'Stop'
$h = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$n = $h.GetTotalHistoryCount()
$list = @()
if ($n -gt 0) {
  foreach ($e in $h.QueryHistory(0, [Math]::Min($n, 100))) {
    if (-not $e.Title) { continue }
    $list += [pscustomobject]@{ date = $e.Date.ToUniversalTime().ToString('o'); title = $e.Title; result = [int]$e.ResultCode; operation = [int]$e.Operation }
  }
}
ConvertTo-Json -InputObject @($list) -Depth 3 -Compress
`
	psCerts = `$ErrorActionPreference = 'Stop'
$list = @()
foreach ($store in 'My', 'WebHosting') {
  if (-not (Test-Path "Cert:\LocalMachine\$store")) { continue }
  foreach ($c in Get-ChildItem "Cert:\LocalMachine\$store") {
    $list += [pscustomobject]@{ store = $store; subject = $c.Subject; issuer = $c.Issuer; thumbprint = $c.Thumbprint; friendly = $c.FriendlyName
      not_after = $c.NotAfter.ToUniversalTime().ToString('o'); not_before = $c.NotBefore.ToUniversalTime().ToString('o'); has_key = [bool]$c.HasPrivateKey
      names = (@($c.DnsNameList | ForEach-Object { $_.Unicode }) -join ',') }
  }
}
ConvertTo-Json -InputObject @($list) -Depth 3 -Compress
`
)

// UpdateResult reads the RESULT line of an install run.
type UpdateResult struct {
	Installed int  `json:"installed"`
	Failed    int  `json:"failed"`
	Reboot    bool `json:"reboot"`
}
