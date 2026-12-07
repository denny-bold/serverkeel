package rtcheck

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dump(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "db.sql")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type fakeDB struct {
	calls  []string
	loaded string
	admin  bool
}

func (f *fakeDB) run(_ context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		f.loaded = string(b)
	}
	if strings.Contains(line, "SELECT 1") && !f.admin {
		return nil, os.ErrPermission
	}
	if strings.Contains(line, "information_schema.tables") {
		return []byte("12\n"), nil
	}
	return nil, nil
}

func TestDumpInfoAndScratch(t *testing.T) {
	LookPath = func(n string) (string, error) { return "/usr/bin/" + n, nil }
	ok := dump(t, "-- MariaDB dump\nCREATE TABLE `a` (id int);\nCREATE TABLE `b` (id int);\nINSERT INTO a VALUES (1);\n-- Dump completed on 2026-12-01\n")
	complete, sw, tables, size, err := DumpInfo(ok)
	if err != nil || !complete || sw || tables != 2 || size == 0 {
		t.Fatalf("%v %v %d %d %v", complete, sw, tables, size, err)
	}
	f := &fakeDB{admin: true}
	r := &Result{}
	CheckDump(context.Background(), r, f.run, "database", "mariadb", ok, io.Discard)
	if r.Failed() || len(r.Checks) != 2 || r.Checks[1].Level != "ok" || !strings.Contains(r.Checks[1].Detail, "12 tables") {
		t.Fatalf("%+v", r.Checks)
	}
	if !strings.Contains(f.calls[1], "CREATE DATABASE `sk_restore_test_") || !strings.Contains(f.calls[len(f.calls)-1], "DROP DATABASE IF EXISTS `sk_restore_test_") {
		t.Fatalf("%v", f.calls)
	}
	if !strings.Contains(f.loaded, "INSERT INTO a") {
		t.Fatal("dump not loaded")
	}

	// A dump that switches databases is never loaded.
	bad := dump(t, "CREATE TABLE x (id int);\nUSE `production`;\nDROP TABLE users;\n-- Dump completed\n")
	f = &fakeDB{admin: true}
	r = &Result{}
	CheckDump(context.Background(), r, f.run, "database", "mariadb", bad, io.Discard)
	if r.Checks[1].Level != "skip" || len(f.calls) != 0 {
		t.Fatalf("%+v %v", r.Checks, f.calls)
	}

	// No admin access: skipped, and a cut-short dump is a warning.
	cut := dump(t, "CREATE TABLE x (id int);\nINSERT INTO x VALUES (1")
	f = &fakeDB{}
	r = &Result{}
	CheckDump(context.Background(), r, f.run, "database", "mariadb", cut, io.Discard)
	if r.Checks[0].Level != "warn" || r.Checks[1].Level != "skip" || r.Failed() {
		t.Fatalf("%+v", r.Checks)
	}

	// Missing or empty dumps fail.
	r = &Result{}
	CheckDump(context.Background(), r, f.run, "database", "mariadb", "/nope.sql", io.Discard)
	empty := dump(t, "")
	CheckDump(context.Background(), r, f.run, "database", "mariadb", empty, io.Discard)
	if len(r.Checks) != 2 || r.Checks[0].Level != "fail" || r.Checks[1].Level != "fail" {
		t.Fatalf("%+v", r.Checks)
	}
}
