// Package media reads media, live video and radio servers for the panel:
// who is watching or listening, what is being transcoded (and whether on the
// GPU), library sizes, and per-station listener numbers. The agent reads them
// from the server they run on (or its network), so nothing has to be open to
// the internet. Credentials arrive with each command and are never stored.
package media

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Target is one server to read.
type Target struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	URL      string `json:"url"`                // base address, e.g. http://127.0.0.1:8096
	Insecure bool   `json:"insecure,omitempty"` // don't check the HTTPS certificate (self-signed LAN devices)
	APIKey   string `json:"api_key,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// Kinds this package reads.
var Kinds = map[string]string{
	"jellyfin": "media", "emby": "media", "plex": "media", "navidrome": "media", "audiobookshelf": "media", "immich": "media",
	"owncast": "live", "icecast": "radio", "shoutcast": "radio", "azuracast": "radio", "centova": "radio",
}

// Result is what one read found.
type Result struct {
	ID          string         `json:"id"`
	OK          bool           `json:"ok"`
	Error       string         `json:"error,omitempty"`
	MS          int64          `json:"ms"`
	Name        string         `json:"name,omitempty"`
	Version     string         `json:"version,omitempty"`
	Update      bool           `json:"update,omitempty"`
	Sessions    []Session      `json:"sessions,omitempty"`
	Streams     int            `json:"streams"`
	Transcodes  int            `json:"transcodes"`
	HWTranscode int            `json:"hw_transcodes"`
	Bandwidth   float64        `json:"bandwidth_bps,omitempty"`
	Libraries   []Library      `json:"libraries,omitempty"`
	Counts      map[string]int `json:"counts,omitempty"`
	Stations    []Station      `json:"stations,omitempty"`
	Listeners   int            `json:"listeners"`
	Live        *bool          `json:"live,omitempty"`
	Notes       []string       `json:"notes,omitempty"`
}

// Session is someone watching or listening right now.
type Session struct {
	User      string  `json:"user,omitempty"`
	Title     string  `json:"title,omitempty"`
	Client    string  `json:"client,omitempty"`
	Device    string  `json:"device,omitempty"`
	Paused    bool    `json:"paused,omitempty"`
	Transcode bool    `json:"transcode,omitempty"`
	HW        bool    `json:"hw,omitempty"`
	Bitrate   float64 `json:"bitrate,omitempty"` // bits per second
	Detail    string  `json:"detail,omitempty"`  // codec, decision
}

// Library is a media library and how much is in it.
type Library struct {
	Name  string `json:"name"`
	Kind  string `json:"kind,omitempty"`
	Count int    `json:"count"`
}

// Station is a radio stream (Icecast mount, SHOUTcast stream, AzuraCast station, Centova account).
type Station struct {
	Key       string `json:"key"`
	Name      string `json:"name,omitempty"`
	Listeners int    `json:"listeners"`
	Peak      int    `json:"peak,omitempty"`
	Max       int    `json:"max,omitempty"`
	Unique    int    `json:"unique,omitempty"`
	Bitrate   int    `json:"bitrate,omitempty"` // kbps
	Format    string `json:"format,omitempty"`
	Title     string `json:"title,omitempty"` // now playing
	Live      bool   `json:"live,omitempty"`  // a live DJ is on
	Online    bool   `json:"online"`
	URL       string `json:"url,omitempty"`
}

// Poll reads one server.
func Poll(ctx context.Context, t Target) Result {
	start := time.Now()
	r := Result{ID: t.ID}
	c, err := newClient(t)
	if err == nil {
		switch t.Kind {
		case "jellyfin":
			err = pollJellyfin(ctx, c, &r, "")
		case "emby":
			err = pollJellyfin(ctx, c, &r, "/emby")
		case "plex":
			err = pollPlex(ctx, c, &r)
		case "navidrome":
			err = pollNavidrome(ctx, c, &r)
		case "audiobookshelf":
			err = pollABS(ctx, c, &r)
		case "immich":
			err = pollImmich(ctx, c, &r)
		case "owncast":
			err = pollOwncast(ctx, c, &r)
		case "icecast":
			err = pollIcecast(ctx, c, &r)
		case "shoutcast":
			err = pollShoutcast(ctx, c, &r)
		case "azuracast":
			err = pollAzuraCast(ctx, c, &r)
		case "centova":
			err = pollCentova(ctx, c, &r)
		default:
			err = fmt.Errorf("unknown kind %q", t.Kind)
		}
	}
	r.MS = time.Since(start).Milliseconds()
	if err != nil {
		r.Error = trim(err.Error(), 400)
		return r
	}
	for _, s := range r.Stations {
		r.Listeners += s.Listeners
	}
	sort.Slice(r.Stations, func(i, j int) bool { return r.Stations[i].Key < r.Stations[j].Key })
	r.OK = true
	return r
}

type client struct {
	t    Target
	base *url.URL
	http *http.Client
}

func newClient(t Target) (*client, error) {
	if _, ok := Kinds[t.Kind]; !ok {
		return nil, fmt.Errorf("unknown kind %q", t.Kind)
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(t.URL), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the address must be like http://127.0.0.1:8096 or https://media.example.com")
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: t.Insecure, MinVersion: tls.VersionTLS12}, //nolint:gosec // opt-in for self-signed LAN servers
	}
	return &client{t: t, base: u, http: &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// HTTPError is a non-2xx answer.
type HTTPError struct {
	Status int
	Path   string
}

func (e *HTTPError) Error() string {
	switch e.Status {
	case 401, 403:
		return fmt.Sprintf("the server refused the key or password (%d)", e.Status)
	case 404:
		return "not found: " + e.Path + " (is it the right kind of server and address?)"
	}
	return fmt.Sprintf("the server answered %d for %s", e.Status, e.Path)
}

func (c *client) get(ctx context.Context, path string, q url.Values, head map[string]string) ([]byte, error) {
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	if q != nil {
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ServerKeel-agent")
	for k, v := range head {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, explain(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, explain(err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("the server redirects %s to %s: use that address instead", path, resp.Header.Get("Location"))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &HTTPError{Status: resp.StatusCode, Path: path}
	}
	return b, nil
}

func (c *client) getJSON(ctx context.Context, path string, q url.Values, head map[string]string, v any) error {
	b, err := c.get(ctx, path, q, head)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("unexpected answer from %s (not JSON)", path)
	}
	return nil
}

func explain(err error) error {
	s := err.Error()
	var ne net.Error
	switch {
	case strings.Contains(s, "connection refused"):
		return errors.New("connection refused: nothing listens on that address and port")
	case strings.Contains(s, "no such host"):
		return errors.New("the host name doesn't resolve from this server")
	case errors.As(err, &ne) && ne.Timeout():
		return errors.New("the server didn't answer in time")
	case strings.Contains(s, "certificate"):
		return fmt.Errorf("certificate problem (%s); for a self-signed certificate, tick “don't check the certificate”", trim(s, 160))
	}
	return errors.New(trim(s, 300))
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case bool:
		if x {
			return 1
		}
	}
	return 0
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }

func arr(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case map[string]any:
		return []any{x} // Icecast sends one source as an object, more as an array
	}
	return nil
}

// --- Jellyfin and Emby (the same API; Emby under /emby)

func pollJellyfin(ctx context.Context, c *client, r *Result, prefix string) error {
	if c.t.APIKey == "" {
		return errors.New("needs an API key (Dashboard › API keys)")
	}
	h := map[string]string{"X-Emby-Token": c.t.APIKey, "Authorization": `MediaBrowser Token="` + c.t.APIKey + `"`}
	var info map[string]any
	if err := c.getJSON(ctx, prefix+"/System/Info", nil, h, &info); err != nil {
		return err
	}
	r.Name, r.Version, r.Update = str(info["ServerName"]), str(info["Version"]), num(info["HasUpdateAvailable"]) > 0
	var sessions []map[string]any
	if err := c.getJSON(ctx, prefix+"/Sessions", url.Values{"activeWithinSeconds": {"960"}}, h, &sessions); err != nil {
		r.Notes = append(r.Notes, "sessions: "+trim(err.Error(), 120))
	}
	for _, s := range sessions {
		item := obj(s["NowPlayingItem"])
		if item == nil {
			continue
		}
		title := str(item["Name"])
		if sn := str(item["SeriesName"]); sn != "" {
			title = sn + " – " + title
		}
		x := Session{User: str(s["UserName"]), Title: title, Client: str(s["Client"]), Device: str(s["DeviceName"]), Paused: num(obj(s["PlayState"])["IsPaused"]) > 0}
		if ti := obj(s["TranscodingInfo"]); ti != nil {
			direct := num(ti["IsVideoDirect"]) > 0 && num(ti["IsAudioDirect"]) > 0
			x.Transcode = !direct
			hw := str(ti["HardwareAccelerationType"])
			x.HW = x.Transcode && hw != "" && hw != "none" && hw != "None"
			x.Bitrate = num(ti["Bitrate"])
			x.Detail = strings.Trim(strings.Join([]string{str(ti["VideoCodec"]), str(ti["AudioCodec"]), hw}, " "), " ")
		}
		r.add(x)
	}
	var counts map[string]any
	if c.getJSON(ctx, prefix+"/Items/Counts", nil, h, &counts) == nil {
		r.Counts = map[string]int{}
		for k, name := range map[string]string{"MovieCount": "movies", "SeriesCount": "series", "EpisodeCount": "episodes", "SongCount": "songs", "AlbumCount": "albums", "BookCount": "books", "MusicVideoCount": "music_videos"} {
			if n := int(num(counts[k])); n > 0 {
				r.Counts[name] = n
			}
		}
	}
	return nil
}

func (r *Result) add(s Session) {
	r.Sessions = append(r.Sessions, s)
	if !s.Paused {
		r.Streams++
		r.Bandwidth += s.Bitrate
	}
	if s.Transcode {
		r.Transcodes++
		if s.HW {
			r.HWTranscode++
		}
	}
}

// --- Plex

func pollPlex(ctx context.Context, c *client, r *Result) error {
	if c.t.APIKey == "" {
		return errors.New("needs a Plex token (X-Plex-Token)")
	}
	h := map[string]string{"X-Plex-Token": c.t.APIKey}
	var id struct {
		MC map[string]any `json:"MediaContainer"`
	}
	if err := c.getJSON(ctx, "/identity", nil, h, &id); err != nil {
		return err
	}
	r.Version = str(id.MC["version"])
	var root struct {
		MC map[string]any `json:"MediaContainer"`
	}
	if err := c.getJSON(ctx, "/", nil, h, &root); err != nil {
		return err // /identity answers without a token; this one doesn't
	}
	r.Name = str(root.MC["friendlyName"])
	var ses struct {
		MC struct {
			Metadata []map[string]any `json:"Metadata"`
		} `json:"MediaContainer"`
	}
	if err := c.getJSON(ctx, "/status/sessions", nil, h, &ses); err != nil {
		r.Notes = append(r.Notes, "sessions: "+trim(err.Error(), 120))
	}
	for _, m := range ses.MC.Metadata {
		title := str(m["title"])
		if g := str(m["grandparentTitle"]); g != "" {
			title = g + " – " + title
		}
		pl := obj(m["Player"])
		x := Session{User: str(obj(m["User"])["title"]), Title: title, Client: str(pl["product"]), Device: str(pl["title"]), Paused: str(pl["state"]) == "paused"}
		if ts := obj(m["TranscodeSession"]); ts != nil {
			x.Transcode = str(ts["videoDecision"]) == "transcode" || str(ts["audioDecision"]) == "transcode"
			x.HW = x.Transcode && (num(ts["transcodeHwFullPipeline"]) > 0 || num(ts["transcodeHwEncoding"]) > 0 || str(ts["transcodeHwEncoding"]) != "" && str(ts["transcodeHwEncoding"]) != "false")
			x.Detail = strings.Trim(str(ts["videoCodec"])+" "+str(ts["videoDecision"]), " ")
		}
		x.Bitrate = num(obj(m["Session"])["bandwidth"]) * 1000
		r.add(x)
	}
	var secs struct {
		MC struct {
			Directory []map[string]any `json:"Directory"`
		} `json:"MediaContainer"`
	}
	if c.getJSON(ctx, "/library/sections", nil, h, &secs) == nil {
		for i, d := range secs.MC.Directory {
			if i >= 20 {
				break
			}
			lib := Library{Name: str(d["title"]), Kind: str(d["type"])}
			var cnt struct {
				MC map[string]any `json:"MediaContainer"`
			}
			if c.getJSON(ctx, "/library/sections/"+url.PathEscape(str(d["key"]))+"/all", url.Values{"X-Plex-Container-Start": {"0"}, "X-Plex-Container-Size": {"0"}}, h, &cnt) == nil {
				lib.Count = int(num(cnt.MC["totalSize"]))
			}
			r.Libraries = append(r.Libraries, lib)
		}
	}
	return nil
}

// --- Navidrome (Subsonic API)

func pollNavidrome(ctx context.Context, c *client, r *Result) error {
	if c.t.Username == "" || c.t.Password == "" {
		return errors.New("needs a user name and password")
	}
	salt := make([]byte, 6)
	_, _ = rand.Read(salt)
	s := hex.EncodeToString(salt)
	sum := md5.Sum([]byte(c.t.Password + s)) //nolint:gosec // the Subsonic API's token scheme
	q := url.Values{"u": {c.t.Username}, "t": {hex.EncodeToString(sum[:])}, "s": {s}, "v": {"1.16.1"}, "c": {"serverkeel"}, "f": {"json"}}
	var np struct {
		R map[string]any `json:"subsonic-response"`
	}
	if err := c.getJSON(ctx, "/rest/getNowPlaying", q, nil, &np); err != nil {
		return err
	}
	if str(np.R["status"]) != "ok" {
		return fmt.Errorf("the server said: %s", str(obj(np.R["error"])["message"]))
	}
	r.Version = str(np.R["serverVersion"])
	if r.Version == "" {
		r.Version = str(np.R["version"])
	}
	r.Name = str(np.R["type"])
	for _, e := range arr(obj(np.R["nowPlaying"])["entry"]) {
		m := obj(e)
		r.add(Session{User: str(m["username"]), Title: strings.Trim(str(m["artist"])+" – "+str(m["title"]), " –"), Client: str(m["playerName"]), Bitrate: num(m["bitRate"]) * 1000})
	}
	var sc struct {
		R map[string]any `json:"subsonic-response"`
	}
	if c.getJSON(ctx, "/rest/getScanStatus", q, nil, &sc) == nil {
		if n := int(num(obj(sc.R["scanStatus"])["count"])); n > 0 {
			r.Counts = map[string]int{"songs": n}
		}
	}
	return nil
}

// --- Audiobookshelf

func pollABS(ctx context.Context, c *client, r *Result) error {
	if c.t.APIKey == "" {
		return errors.New("needs an API token (Settings › Users › your user › API token)")
	}
	h := map[string]string{"Authorization": "Bearer " + c.t.APIKey}
	var st map[string]any
	if err := c.getJSON(ctx, "/status", nil, nil, &st); err == nil {
		r.Version = str(st["serverVersion"])
	}
	var on map[string]any
	if err := c.getJSON(ctx, "/api/users/online", nil, h, &on); err != nil {
		return err
	}
	for _, s := range arr(on["openSessions"]) {
		m := obj(s)
		r.add(Session{User: str(obj(m["user"])["username"]), Title: strings.Trim(str(m["displayTitle"])+" – "+str(m["displayAuthor"]), " –"), Client: str(m["mediaPlayer"])})
	}
	var libs struct {
		Libraries []map[string]any `json:"libraries"`
	}
	if c.getJSON(ctx, "/api/libraries", nil, h, &libs) == nil {
		for _, l := range libs.Libraries {
			r.Libraries = append(r.Libraries, Library{Name: str(l["name"]), Kind: str(l["mediaType"])})
		}
	}
	return nil
}

// --- Immich

func pollImmich(ctx context.Context, c *client, r *Result) error {
	if c.t.APIKey == "" {
		return errors.New("needs an API key (Account settings › API keys)")
	}
	h := map[string]string{"x-api-key": c.t.APIKey}
	var v map[string]any
	if err := c.getJSON(ctx, "/api/server/version", nil, h, &v); err != nil {
		return err
	}
	r.Version = fmt.Sprintf("%d.%d.%d", int(num(v["major"])), int(num(v["minor"])), int(num(v["patch"])))
	var stats map[string]any
	if err := c.getJSON(ctx, "/api/server/statistics", nil, h, &stats); err != nil {
		r.Notes = append(r.Notes, "statistics need an admin's key: "+trim(err.Error(), 100))
		return nil
	}
	r.Counts = map[string]int{"photos": int(num(stats["photos"])), "videos": int(num(stats["videos"]))}
	return nil
}

// --- Owncast

func pollOwncast(ctx context.Context, c *client, r *Result) error {
	var st map[string]any
	if err := c.getJSON(ctx, "/api/status", nil, nil, &st); err != nil {
		return err
	}
	r.Version = str(st["versionNumber"])
	live := num(st["online"]) > 0
	r.Live = &live
	viewers := int(num(st["viewerCount"]))
	r.Streams = viewers
	r.Stations = []Station{{Key: "live", Name: "Live stream", Listeners: viewers, Peak: int(num(st["sessionMaxViewerCount"])), Online: live, Live: live}}
	var cfg map[string]any
	if c.getJSON(ctx, "/api/config", nil, nil, &cfg) == nil {
		r.Name = str(cfg["name"])
		r.Stations[0].Title = str(cfg["streamTitle"])
	}
	return nil
}

// --- Icecast (public JSON status)

func pollIcecast(ctx context.Context, c *client, r *Result) error {
	var st struct {
		I map[string]any `json:"icestats"`
	}
	if err := c.getJSON(ctx, "/status-json.xsl", nil, nil, &st); err != nil {
		return err
	}
	if st.I == nil {
		return errors.New("not an Icecast status page")
	}
	r.Version = strings.TrimPrefix(str(st.I["server_id"]), "Icecast ")
	r.Name = str(st.I["host"])
	for _, s := range arr(st.I["source"]) {
		m := obj(s)
		u, _ := url.Parse(str(m["listenurl"]))
		key := ""
		if u != nil {
			key = u.Path
		}
		br := int(num(m["bitrate"]))
		if br == 0 {
			br = int(num(m["ice-bitrate"]))
		}
		if br > 1000 {
			br /= 1000 // some encoders report bits per second
		}
		title := str(m["title"])
		if a := str(m["artist"]); a != "" {
			title = a + " – " + title
		}
		r.Stations = append(r.Stations, Station{Key: key, Name: str(m["server_name"]), Listeners: int(num(m["listeners"])), Peak: int(num(m["listener_peak"])),
			Bitrate: br, Format: str(m["server_type"]), Title: title, Online: true, URL: str(m["listenurl"])})
	}
	return nil
}

// --- SHOUTcast DNAS v2

func pollShoutcast(ctx context.Context, c *client, r *Result) error {
	var st map[string]any
	if err := c.getJSON(ctx, "/statistics", url.Values{"json": {"1"}}, nil, &st); err != nil {
		return err
	}
	r.Version = str(st["version"])
	for _, s := range arr(st["streams"]) {
		m := obj(s)
		key := str(m["streampath"])
		if key == "" {
			key = "/stream/" + str(m["id"])
		}
		r.Stations = append(r.Stations, Station{Key: key, Name: str(m["servertitle"]), Listeners: int(num(m["currentlisteners"])), Peak: int(num(m["peaklisteners"])),
			Max: int(num(m["maxlisteners"])), Unique: int(num(m["uniquelisteners"])), Bitrate: int(num(m["bitrate"])), Format: str(m["content"]),
			Title: str(m["songtitle"]), Online: num(m["streamstatus"]) > 0})
	}
	return nil
}

// --- AzuraCast (public now-playing API)

func pollAzuraCast(ctx context.Context, c *client, r *Result) error {
	var h map[string]string
	if c.t.APIKey != "" {
		h = map[string]string{"X-API-Key": c.t.APIKey}
	}
	var np []map[string]any
	if err := c.getJSON(ctx, "/api/nowplaying", nil, h, &np); err != nil {
		return err
	}
	for _, s := range np {
		st := obj(s["station"])
		l := obj(s["listeners"])
		x := Station{Key: str(st["shortcode"]), Name: str(st["name"]), Listeners: int(num(l["current"])), Unique: int(num(l["unique"])),
			Title: str(obj(obj(s["now_playing"])["song"])["text"]), Live: num(obj(s["live"])["is_live"]) > 0, Online: num(s["is_online"]) > 0, URL: str(st["listen_url"])}
		for _, m := range arr(st["mounts"]) {
			mm := obj(m)
			if num(mm["is_default"]) > 0 || x.Bitrate == 0 {
				x.Bitrate, x.Format = int(num(mm["bitrate"])), str(mm["format"])
			}
		}
		r.Stations = append(r.Stations, x)
	}
	var status map[string]any
	if c.getJSON(ctx, "/api/status", nil, nil, &status) == nil && num(status["online"]) == 0 {
		r.Notes = append(r.Notes, "AzuraCast reports itself offline")
	}
	return nil
}

// --- Centova Cast (L2: accounts and their limits through the XML API)

func pollCentova(ctx context.Context, c *client, r *Result) error {
	if c.t.Password == "" {
		return errors.New("needs the Centova Cast admin password")
	}
	user := c.t.Username
	if user == "" {
		user = "admin"
	}
	q := url.Values{"xm": {"system.listaccounts"}, "f": {"json"}, "a[username]": {user}, "a[password]": {c.t.Password}}
	b, err := c.get(ctx, "/api.php", q, nil)
	if err != nil {
		return err
	}
	var res struct {
		Type     string `json:"type"`
		Response struct {
			Message string           `json:"message"`
			Data    []map[string]any `json:"data"`
		} `json:"response"`
	}
	if json.Unmarshal(b, &res) != nil {
		var x struct {
			XMLName xml.Name `xml:"centovacast"`
		}
		if xml.Unmarshal(b, &x) == nil {
			return errors.New("Centova Cast answered in XML: this version's JSON API isn't available")
		}
		return errors.New("not a Centova Cast API")
	}
	if res.Type != "success" {
		return fmt.Errorf("Centova Cast said: %s", trim(res.Response.Message, 200))
	}
	for _, a := range res.Response.Data {
		r.Stations = append(r.Stations, Station{Key: str(a["username"]), Name: str(a["title"]), Max: int(num(a["maxclients"])), Bitrate: int(num(a["maxbitrate"])),
			Format: str(a["servertype"]), Online: str(a["status"]) != "disabled"})
	}
	r.Name = "Centova Cast"
	r.Notes = append(r.Notes, "listener numbers come from each account's stream: add its Icecast or SHOUTcast server too")
	return nil
}
