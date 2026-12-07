package media

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, routes map[string]string, check func(r *http.Request) bool) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if check != nil && !check(r) {
			w.WriteHeader(401)
			return
		}
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestJellyfin(t *testing.T) {
	s := serve(t, map[string]string{
		"/System/Info": `{"ServerName":"den","Version":"10.10.7","HasUpdateAvailable":false}`,
		"/Sessions": `[{"UserName":"ana","Client":"Android TV","DeviceName":"Shield","NowPlayingItem":{"Name":"Pilot","SeriesName":"Show"},"PlayState":{"IsPaused":false},
			"TranscodingInfo":{"IsVideoDirect":false,"IsAudioDirect":true,"HardwareAccelerationType":"vaapi","Bitrate":8000000,"VideoCodec":"h264","AudioCodec":"aac"}},
			{"UserName":"bo","Client":"Web","NowPlayingItem":{"Name":"Film"},"PlayState":{"IsPaused":true}},
			{"UserName":"idle","Client":"Web"}]`,
		"/Items/Counts": `{"MovieCount":120,"SeriesCount":8,"EpisodeCount":300,"SongCount":0}`,
	}, func(r *http.Request) bool { return r.Header.Get("X-Emby-Token") == "k" })
	r := Poll(context.Background(), Target{ID: "1", Kind: "jellyfin", URL: s.URL, APIKey: "k"})
	if !r.OK || r.Name != "den" || r.Version != "10.10.7" || len(r.Sessions) != 2 || r.Streams != 1 || r.Transcodes != 1 || r.HWTranscode != 1 || r.Bandwidth != 8e6 {
		t.Fatalf("%+v", r)
	}
	if r.Sessions[0].Title != "Show – Pilot" || r.Counts["movies"] != 120 || r.Counts["songs"] != 0 {
		t.Fatalf("%+v", r)
	}
	bad := Poll(context.Background(), Target{Kind: "jellyfin", URL: s.URL, APIKey: "wrong"})
	if bad.OK || !strings.Contains(bad.Error, "refused") {
		t.Fatalf("%+v", bad)
	}
	if r := Poll(context.Background(), Target{Kind: "jellyfin", URL: s.URL}); r.OK || !strings.Contains(r.Error, "API key") {
		t.Fatalf("%+v", r)
	}
}

func TestEmbyPrefix(t *testing.T) {
	s := serve(t, map[string]string{"/emby/System/Info": `{"ServerName":"e","Version":"4.8.11.0"}`, "/emby/Sessions": `[]`}, nil)
	if r := Poll(context.Background(), Target{Kind: "emby", URL: s.URL, APIKey: "k"}); !r.OK || r.Version != "4.8.11.0" {
		t.Fatalf("%+v", r)
	}
}

func TestPlex(t *testing.T) {
	s := serve(t, map[string]string{
		"/identity": `{"MediaContainer":{"version":"1.43.0.10492"}}`,
		"/":         `{"MediaContainer":{"friendlyName":"plexy"}}`,
		"/status/sessions": `{"MediaContainer":{"Metadata":[{"title":"Ep","grandparentTitle":"Show","User":{"title":"ana"},"Player":{"product":"Plex for Roku","title":"Living room","state":"playing"},
			"Session":{"bandwidth":4000},"TranscodeSession":{"videoDecision":"transcode","audioDecision":"copy","transcodeHwEncoding":"vaapi","videoCodec":"h264"}}]}}`,
		"/library/sections":       `{"MediaContainer":{"Directory":[{"key":"1","title":"Movies","type":"movie"}]}}`,
		"/library/sections/1/all": `{"MediaContainer":{"totalSize":321}}`,
	}, func(r *http.Request) bool { return r.URL.Path == "/identity" || r.Header.Get("X-Plex-Token") == "tok" })
	r := Poll(context.Background(), Target{Kind: "plex", URL: s.URL, APIKey: "tok"})
	if !r.OK || r.Name != "plexy" || r.Transcodes != 1 || r.HWTranscode != 1 || r.Bandwidth != 4e6 || len(r.Libraries) != 1 || r.Libraries[0].Count != 321 {
		t.Fatalf("%+v", r)
	}
	if r := Poll(context.Background(), Target{Kind: "plex", URL: s.URL, APIKey: "bad"}); r.OK {
		t.Fatalf("%+v", r)
	}
}

func TestNavidrome(t *testing.T) {
	s := serve(t, map[string]string{
		"/rest/getNowPlaying": `{"subsonic-response":{"status":"ok","type":"navidrome","serverVersion":"0.55.2","nowPlaying":{"entry":[{"username":"ana","artist":"A","title":"S","playerName":"Feishin","bitRate":320}]}}}`,
		"/rest/getScanStatus": `{"subsonic-response":{"status":"ok","scanStatus":{"count":4200}}}`,
	}, func(r *http.Request) bool {
		q := r.URL.Query()
		return q.Get("u") == "ana" && len(q.Get("t")) == 32 && q.Get("s") != ""
	})
	r := Poll(context.Background(), Target{Kind: "navidrome", URL: s.URL, Username: "ana", Password: "pw"})
	if !r.OK || r.Version != "0.55.2" || r.Streams != 1 || r.Sessions[0].Title != "A – S" || r.Counts["songs"] != 4200 || r.Bandwidth != 320000 {
		t.Fatalf("%+v", r)
	}
}

func TestIcecastOneAndMany(t *testing.T) {
	one := serve(t, map[string]string{"/status-json.xsl": `{"icestats":{"server_id":"Icecast 2.4.4","host":"radio.example","source":{"listenurl":"http://radio.example:8000/live","listeners":12,"listener_peak":30,"bitrate":128,"server_name":"Live","server_type":"audio/mpeg","title":"Song","artist":"Band"}}}`}, nil)
	r := Poll(context.Background(), Target{Kind: "icecast", URL: one.URL})
	if !r.OK || r.Version != "2.4.4" || len(r.Stations) != 1 || r.Stations[0].Key != "/live" || r.Listeners != 12 || r.Stations[0].Title != "Band – Song" {
		t.Fatalf("%+v", r)
	}
	many := serve(t, map[string]string{"/status-json.xsl": `{"icestats":{"server_id":"Icecast 2.4.4","source":[{"listenurl":"http://x/b","listeners":2,"ice-bitrate":"192000"},{"listenurl":"http://x/a","listeners":"3"}]}}`}, nil)
	r = Poll(context.Background(), Target{Kind: "icecast", URL: many.URL})
	if !r.OK || len(r.Stations) != 2 || r.Stations[0].Key != "/a" || r.Listeners != 5 || r.Stations[1].Bitrate != 192 {
		t.Fatalf("%+v", r)
	}
	empty := serve(t, map[string]string{"/status-json.xsl": `{"icestats":{"server_id":"Icecast 2.4.4"}}`}, nil)
	if r := Poll(context.Background(), Target{Kind: "icecast", URL: empty.URL}); !r.OK || len(r.Stations) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestShoutcastAndAzuraCast(t *testing.T) {
	sc := serve(t, map[string]string{"/statistics": `{"version":"2.6.1.777","streams":[{"id":1,"currentlisteners":40,"peaklisteners":90,"maxlisteners":100,"uniquelisteners":38,"bitrate":"128","servertitle":"Hits","songtitle":"X","streamstatus":1,"streampath":"/stream"}]}`}, nil)
	r := Poll(context.Background(), Target{Kind: "shoutcast", URL: sc.URL})
	if !r.OK || r.Listeners != 40 || r.Stations[0].Max != 100 || r.Stations[0].Bitrate != 128 || !r.Stations[0].Online {
		t.Fatalf("%+v", r)
	}
	az := serve(t, map[string]string{
		"/api/nowplaying": `[{"station":{"shortcode":"rock","name":"Rock FM","listen_url":"https://r/listen/rock/radio.mp3","mounts":[{"bitrate":64,"format":"aac"},{"bitrate":128,"format":"mp3","is_default":true}]},"listeners":{"current":7,"unique":6},"now_playing":{"song":{"text":"A - B"}},"live":{"is_live":true},"is_online":true}]`,
		"/api/status":     `{"online":true}`,
	}, nil)
	r = Poll(context.Background(), Target{Kind: "azuracast", URL: az.URL})
	if !r.OK || r.Listeners != 7 || r.Stations[0].Bitrate != 128 || r.Stations[0].Format != "mp3" || !r.Stations[0].Live || r.Stations[0].Title != "A - B" {
		t.Fatalf("%+v", r)
	}
}

func TestOwncastAndCentova(t *testing.T) {
	oc := serve(t, map[string]string{"/api/status": `{"online":true,"viewerCount":15,"sessionMaxViewerCount":20,"versionNumber":"0.2.3"}`, "/api/config": `{"name":"My stream","streamTitle":"Building"}`}, nil)
	r := Poll(context.Background(), Target{Kind: "owncast", URL: oc.URL})
	if !r.OK || r.Live == nil || !*r.Live || r.Listeners != 15 || r.Name != "My stream" {
		t.Fatalf("%+v", r)
	}
	cc := serve(t, map[string]string{"/api.php": `{"type":"success","response":{"message":"ok","data":[{"username":"jazz","title":"Jazz","maxclients":"50","maxbitrate":"128","servertype":"IceCast","status":"enabled"}]}}`},
		func(r *http.Request) bool { return r.URL.Query().Get("a[password]") == "pw" })
	r = Poll(context.Background(), Target{Kind: "centova", URL: cc.URL, Password: "pw"})
	if !r.OK || len(r.Stations) != 1 || r.Stations[0].Max != 50 || r.Stations[0].Key != "jazz" {
		t.Fatalf("%+v", r)
	}
}

func TestBadTargets(t *testing.T) {
	for _, tg := range []Target{
		{Kind: "jellyfin", URL: "ftp://x"},
		{Kind: "jellyfin", URL: "http://user:pw@x"},
		{Kind: "nope", URL: "http://x"},
		{Kind: "icecast", URL: "http://127.0.0.1:1"},
	} {
		if r := Poll(context.Background(), tg); r.OK || r.Error == "" {
			t.Errorf("%+v: %+v", tg, r)
		}
	}
}
