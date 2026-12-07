package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			w.WriteHeader(503)
			return
		}
		_, _ = w.Write([]byte("hello shop"))
	}))
	defer srv.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	p := &Prober{
		Ping: func(_ context.Context, host string) error {
			if host == "10.0.0.9" {
				return errors.New("no answer")
			}
			return nil
		},
		Resolve: func(_ context.Context, typ, name string) ([]string, error) { return []string{"203.0.113.10"}, nil },
	}
	r := p.Run(context.Background(), []Spec{
		{ID: 1, Type: "http", Target: srv.URL, TimeoutS: 5},
		{ID: 2, Type: "http", Target: srv.URL + "/down", TimeoutS: 5},
		{ID: 3, Type: "keyword", Target: srv.URL, Keyword: "shop", TimeoutS: 5},
		{ID: 4, Type: "keyword", Target: srv.URL, Keyword: "shop", Absent: true, TimeoutS: 5},
		{ID: 5, Type: "tcp", Target: "127.0.0.1", Port: port, TimeoutS: 5},
		{ID: 6, Type: "ping", Target: "10.0.0.9", TimeoutS: 5},
		{ID: 7, Type: "dns", Target: "example.com", DNSExpect: "203.0.113.10", TimeoutS: 5},
		{ID: 8, Type: "dns", Target: "example.com", DNSExpect: "198.51.100.1", TimeoutS: 5},
		{ID: 9, Type: "ping", Target: "-f evil", TimeoutS: 5},
		{ID: 10, Type: "http", Target: srv.URL + "/down", Expect: "200-299,503", TimeoutS: 5},
	})
	want := []bool{true, false, true, false, true, false, true, false, false, true}
	for i, w := range want {
		if r[i].OK != w {
			t.Errorf("check %d: ok=%v want %v (%s)", r[i].ID, r[i].OK, w, r[i].Error)
		}
	}
	if r[1].Status != 503 || r[1].Error != "answered 503" || r[3].Error != "the text is on the page" {
		t.Fatalf("details: %+v %+v", r[1], r[3])
	}
}

func TestConnectTo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "shop.example.invalid:"+strings.Split(r.Host, ":")[1] {
			w.WriteHeader(400)
			return
		}
		w.Write([]byte("hello origin"))
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	p := &Prober{}
	r := p.Run(context.Background(), []Spec{
		{ID: 1, Type: "keyword", Target: "http://shop.example.invalid:" + port + "/", Keyword: "origin", ConnectTo: "127.0.0.1", TimeoutS: 5},
		{ID: 2, Type: "http", Target: "http://shop.example.invalid:" + port + "/", ConnectTo: "not-an-ip", TimeoutS: 5},
	})
	if !r[0].OK || r[1].OK {
		t.Fatalf("got %+v", r)
	}
}
