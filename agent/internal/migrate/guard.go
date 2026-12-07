package migrate

// The receiving end of an import push. The new server's authorized_keys
// entry for the transfer user runs `fleet-agent rsync-guard <dir>`; SSH puts
// what the client asked for in SSH_ORIGINAL_COMMAND. Only an rsync receiver
// writing inside <dir> is let through, with --safe-links forced so symlinks
// that point outside the tree are dropped.

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	shortOpts = regexp.MustCompile(`^-[A-Za-z.]+$`)
	longOK    = map[string]bool{"--partial": true, "--safe-links": true, "--inplace": true, "--delete": true, "--delete-after": true, "--numeric-ids": true}
)

// GuardArgs checks an rsync server command line and returns the argv to run.
func GuardArgs(original, root string) ([]string, error) {
	f := strings.Fields(original)
	if len(f) < 4 || f[0] != "rsync" || f[1] != "--server" {
		return nil, errors.New("only rsync uploads are allowed with this key")
	}
	root = filepath.Clean(root)
	var opts, pos []string
	for _, a := range f[2:] {
		switch {
		case a == "--sender":
			return nil, errors.New("reading is not allowed with this key")
		case strings.HasPrefix(a, "--"):
			if !longOK[a] {
				return nil, errors.New("rsync option not allowed: " + a)
			}
			opts = append(opts, a)
		case strings.HasPrefix(a, "-"):
			if !shortOpts.MatchString(a) {
				return nil, errors.New("rsync option not allowed: " + a)
			}
			opts = append(opts, a)
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) != 2 || pos[0] != "." {
		return nil, errors.New("unexpected rsync arguments")
	}
	dest := pos[1]
	if !filepath.IsAbs(dest) {
		dest = filepath.Join(root, dest)
	}
	clean := filepath.Clean(dest)
	if rel, err := filepath.Rel(root, clean); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return nil, errors.New("destination outside the import folder")
	}
	if strings.HasSuffix(dest, "/") {
		clean += "/"
	}
	argv := append([]string{"rsync", "--server"}, opts...)
	if !contains(opts, "--safe-links") {
		argv = append(argv, "--safe-links")
	}
	return append(argv, ".", clean), nil
}
