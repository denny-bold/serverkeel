package wire

import (
	"testing"
	"time"
)

// Minted by the PHP panel's recipe (App\Fleet\TerminalLinks) with secret "k"*32.
const phpTerminalToken = "ft1.eyJzaWQiOjQyLCJ1aWQiOjcsInVzciI6IkR1xaFhbiBQIiwianRpIjoiYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4IiwiZXhwIjoxODAwMDAwMDAwfQ.dHZ-8r7sKBKHAMl7nDOrUooLnWIb1pn8lf9DUX-WMZc"

func TestTerminalTokenFromPHP(t *testing.T) {
	secret := []byte("kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk")
	tok, err := VerifyTerminalToken(secret, phpTerminalToken, time.Unix(1799999000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if tok.ServerID != 42 || tok.UserID != 7 || tok.User != "Dušan P" || tok.JTI != "abcdefghijklmnopqrstuvwx" {
		t.Fatalf("claims = %+v", tok)
	}
	if _, err := VerifyTerminalToken(secret, phpTerminalToken, time.Unix(1800000001, 0)); err != ErrTokenExpired {
		t.Fatalf("expired: %v", err)
	}
	if _, err := VerifyTerminalToken([]byte("other-secret-other-secret-other!"), phpTerminalToken, time.Unix(1799999000, 0)); err != ErrTokenInvalid {
		t.Fatalf("wrong secret: %v", err)
	}
	// An enrollment token is never accepted as a terminal token, or vice versa.
	enroll, _ := MintToken(secret, "tid", time.Unix(1800000000, 0))
	if _, err := VerifyTerminalToken(secret, enroll, time.Unix(1799999000, 0)); err != ErrTokenInvalid {
		t.Fatalf("enroll as terminal: %v", err)
	}
	if _, err := VerifyToken(secret, phpTerminalToken, time.Unix(1799999000, 0)); err != ErrTokenInvalid {
		t.Fatalf("terminal as enroll: %v", err)
	}
}

func TestTerminalTokenGuest(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Unix(1799999000, 0)
	tok, err := MintTerminalToken(secret, TerminalToken{ServerID: 3, UserID: 1, User: "D", JTI: "jti-guest", Exp: now.Unix() + 60,
		Guest: &TerminalGuest{Kind: "qemu", VMID: 300}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyTerminalToken(secret, tok, now)
	if err != nil || got.Guest == nil || got.Guest.Kind != "qemu" || got.Guest.VMID != 300 {
		t.Fatalf("guest claim not round-tripped: %+v %v", got, err)
	}
	for _, g := range []*TerminalGuest{{Kind: "docker", VMID: 300}, {Kind: "lxc", VMID: 0}, {Kind: "qemu", VMID: 1_000_000_000}} {
		bad, _ := MintTerminalToken(secret, TerminalToken{ServerID: 3, UserID: 1, JTI: "jti-bad", Exp: now.Unix() + 60, Guest: g})
		if _, err := VerifyTerminalToken(secret, bad, now); err != ErrTokenInvalid {
			t.Fatalf("guest %+v: want ErrTokenInvalid, got %v", g, err)
		}
	}
	plain, _ := MintTerminalToken(secret, TerminalToken{ServerID: 3, UserID: 1, JTI: "jti-plain", Exp: now.Unix() + 60})
	if got, err := VerifyTerminalToken(secret, plain, now); err != nil || got.Guest != nil {
		t.Fatalf("plain link must have no guest: %+v %v", got, err)
	}
}

func TestTerminalTokenContainer(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Unix(1_800_000_000, 0)
	plain, _ := MintTerminalToken(secret, TerminalToken{ServerID: 3, UserID: 1, JTI: "jti-c", Exp: now.Unix() + 60, Container: &TerminalContainer{ID: "shop-app-1", User: "www-data"}})
	got, err := VerifyTerminalToken(secret, plain, now)
	if err != nil || got.Container == nil || got.Container.ID != "shop-app-1" || got.Container.User != "www-data" {
		t.Fatal(got, err)
	}
	for _, tok := range []TerminalToken{
		{Container: &TerminalContainer{ID: "x; reboot"}}, {Container: &TerminalContainer{ID: "-it"}}, {Container: &TerminalContainer{ID: "web", User: "root --privileged"}},
		{Container: &TerminalContainer{ID: "web"}, Guest: &TerminalGuest{Kind: "lxc", VMID: 200}}, {Container: &TerminalContainer{ID: "web"}, Join: "5", Invite: 2},
	} {
		tok.ServerID, tok.UserID, tok.JTI, tok.Exp = 3, 1, "jti-x", now.Unix()+60
		bad, _ := MintTerminalToken(secret, tok)
		if _, err := VerifyTerminalToken(secret, bad, now); err == nil {
			t.Errorf("accepted %+v", tok)
		}
	}
}
