package hostadmin

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Limits for one request; bigger files move in several.
const (
	MaxRead    = 2 << 20 // bytes per files.read
	MaxWrite   = 1 << 20 // bytes per files.write (uploads are chunked)
	MaxEntries = 5000
)

var (
	ErrDenied   = errors.New("denied")
	ErrConflict = errors.New("changed_on_server")
	ErrExists   = errors.New("exists")
	ErrNotFound = errors.New("not_found")
)

// Files works on the server's file system as root, within limits: paths are
// absolute and cleaned, the kernel's virtual file systems and the agent's own
// state directory are off limits, and writes are atomic.
type Files struct {
	Deny  []string // extra absolute prefixes that are refused
	Check Checker  // checks for files saved with check: true
}

func (f *Files) denied() []string {
	return append([]string{"/proc", "/sys", "/dev", "/run/credentials"}, f.Deny...)
}

// Clean checks a path from the panel and returns it cleaned.
func (f *Files) Clean(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("%w: give an absolute path", ErrDenied)
	}
	c := filepath.Clean(p)
	for _, d := range f.denied() {
		if c == d || strings.HasPrefix(c, strings.TrimRight(d, "/")+"/") {
			return "", fmt.Errorf("%w: %s is off limits", ErrDenied, d)
		}
	}
	return c, nil
}

// Entry is one item in a directory listing.
type Entry struct {
	Name   string `json:"name"`
	Type   string `json:"type"` // file | dir | link | other
	Size   int64  `json:"size"`
	Mode   string `json:"mode"` // octal, e.g. 0644
	Perm   string `json:"perm"` // -rw-r--r--
	Owner  string `json:"owner"`
	Group  string `json:"group"`
	MTime  int64  `json:"mtime"`
	Target string `json:"target,omitempty"` // symlink target
	ToDir  bool   `json:"to_dir,omitempty"` // symlink pointing at a directory
}

// List returns a directory's entries, directories first.
func (f *Files) List(p string) ([]Entry, bool, error) {
	p, err := f.Clean(p)
	if err != nil {
		return nil, false, err
	}
	ents, err := os.ReadDir(p)
	if err != nil {
		return nil, false, wrapNotFound(err)
	}
	out := make([]Entry, 0, min(len(ents), MaxEntries))
	for i, de := range ents {
		if i >= MaxEntries {
			break
		}
		full := filepath.Join(p, de.Name())
		fi, err := os.Lstat(full)
		if err != nil {
			continue
		}
		out = append(out, entry(full, fi))
	}
	sort.SliceStable(out, func(i, j int) bool {
		di, dj := out[i].Type == "dir" || out[i].ToDir, out[j].Type == "dir" || out[j].ToDir
		if di != dj {
			return di
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, len(ents) > MaxEntries, nil
}

func entry(full string, fi fs.FileInfo) Entry {
	e := Entry{Name: fi.Name(), Size: fi.Size(), Mode: fmt.Sprintf("%04o", fi.Mode().Perm()|specialBits(fi.Mode())), Perm: fi.Mode().String(), MTime: fi.ModTime().Unix()}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		e.Type = "link"
		e.Target, _ = os.Readlink(full)
		if st, err := os.Stat(full); err == nil && st.IsDir() {
			e.ToDir = true
		}
	case fi.IsDir():
		e.Type = "dir"
	case fi.Mode().IsRegular():
		e.Type = "file"
	default:
		e.Type = "other"
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		e.Owner, e.Group = userName(st.Uid), groupName(st.Gid)
	}
	return e
}

func specialBits(m fs.FileMode) fs.FileMode {
	var b fs.FileMode
	if m&fs.ModeSetuid != 0 {
		b |= 04000
	}
	if m&fs.ModeSetgid != 0 {
		b |= 02000
	}
	if m&fs.ModeSticky != 0 {
		b |= 01000
	}
	return b
}

// Stat describes one path.
func (f *Files) Stat(p string) (*Entry, error) {
	p, err := f.Clean(p)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, wrapNotFound(err)
	}
	e := entry(p, fi)
	return &e, nil
}

// Read returns up to length bytes from offset, the file's size, its sha256 (when read whole) and whether it looks binary.
func (f *Files) Read(p string, offset, length int64) (data []byte, size int64, sum string, binary bool, err error) {
	p, err = f.Clean(p)
	if err != nil {
		return
	}
	fh, err := os.Open(p)
	if err != nil {
		err = wrapNotFound(err)
		return
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return
	}
	if fi.IsDir() {
		err = fmt.Errorf("%w: %s is a directory", ErrDenied, p)
		return
	}
	size = fi.Size()
	if length <= 0 || length > MaxRead {
		length = MaxRead
	}
	if _, err = fh.Seek(offset, io.SeekStart); err != nil {
		return
	}
	data, err = io.ReadAll(io.LimitReader(fh, length))
	if err != nil {
		return
	}
	if offset == 0 && int64(len(data)) == size {
		h := sha256.Sum256(data)
		sum = hex.EncodeToString(h[:])
	}
	probe := data
	if len(probe) > 8000 {
		probe = probe[:8000]
	}
	binary = bytes.IndexByte(probe, 0) >= 0
	return
}

// Write modes.
const (
	WriteCreate  = "create"  // fail if it exists
	WriteReplace = "replace" // replace (if expect is set, only if the current content still matches it)
	WriteAppend  = "append"  // append to an existing file whose size is exactly offset (chunked uploads)
)

// Write writes content atomically (create/replace) or appends a chunk, keeping the owner and mode of a file it replaces.
func (f *Files) Write(p string, content []byte, mode, expect string, offset int64) (string, error) {
	return f.WriteChecked(context.Background(), p, content, mode, expect, offset, false)
}

// WriteChecked is Write that, with check on, runs the file's check (see Checker.For) first
// and leaves the old file in place when it fails. It returns which check ran in the error's text.
func (f *Files) WriteChecked(ctx context.Context, p string, content []byte, mode, expect string, offset int64, check bool) (string, error) {
	p, err := f.Clean(p)
	if err != nil {
		return "", err
	}
	if len(content) > MaxWrite {
		return "", fmt.Errorf("%w: at most %d bytes per write", ErrDenied, MaxWrite)
	}
	switch mode {
	case WriteAppend:
		fh, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return "", wrapNotFound(err)
		}
		defer fh.Close()
		fi, _ := fh.Stat()
		if fi.Size() != offset {
			return "", fmt.Errorf("%w: the file is %d bytes, not %d", ErrConflict, fi.Size(), offset)
		}
		_, err = fh.Write(content)
		return "", err
	case WriteCreate, WriteReplace, "":
	default:
		return "", fmt.Errorf("%w: unknown write mode %q", ErrDenied, mode)
	}
	old, statErr := os.Lstat(p)
	exists := statErr == nil
	if exists && mode == WriteCreate {
		return "", fmt.Errorf("%w: %s already exists", ErrExists, filepath.Base(p))
	}
	if exists && !old.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s is not a regular file", ErrDenied, p)
	}
	if exists && expect != "" {
		cur, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		h := sha256.Sum256(cur)
		if hex.EncodeToString(h[:]) != expect {
			return "", fmt.Errorf("%w: %s changed on the server since you opened it", ErrConflict, filepath.Base(p))
		}
	}
	dir := filepath.Dir(p)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(p)+".fleet-*")
	if err != nil {
		return "", wrapNotFound(err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	tmp.Close()
	perm := fs.FileMode(0o644)
	if exists {
		perm = old.Mode().Perm() | specialBits(old.Mode())
		if st, ok := old.Sys().(*syscall.Stat_t); ok {
			_ = os.Chown(tmp.Name(), int(st.Uid), int(st.Gid))
		}
	} else if st, err := os.Stat(dir); err == nil { // new files belong to whoever owns the folder
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			_ = os.Chown(tmp.Name(), int(sys.Uid), int(sys.Gid))
		}
	}
	if err := os.Chmod(tmp.Name(), perm); err != nil {
		return "", err
	}
	var chk *Check
	if check {
		chk = f.Check.For(p)
	}
	if chk != nil && chk.Before != nil {
		if err := chk.Before(ctx, tmp.Name()); err != nil {
			return "", fmt.Errorf("%w (%s); the file was not changed", err, chk.Name)
		}
	}
	var backup []byte
	if chk != nil && chk.After != nil && exists {
		if backup, err = os.ReadFile(p); err != nil {
			return "", err
		}
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return "", err
	}
	if chk != nil && chk.After != nil {
		if err := chk.After(ctx); err != nil {
			if exists {
				_ = writeBack(p, backup, perm)
			} else {
				_ = os.Remove(p)
			}
			return "", fmt.Errorf("%w (%s); the old file was put back", err, chk.Name)
		}
	}
	h := sha256.Sum256(content)
	return hex.EncodeToString(h[:]), nil
}

// writeBack restores a file's earlier content in place (same inode, owner and mode).
func writeBack(p string, b []byte, perm fs.FileMode) error {
	return os.WriteFile(p, b, perm)
}

// Mkdir creates a directory (and parents), owned like its parent.
func (f *Files) Mkdir(p string) error {
	p, err := f.Clean(p)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(p); err == nil {
		return fmt.Errorf("%w: %s already exists", ErrExists, filepath.Base(p))
	}
	if err := os.MkdirAll(p, 0o755); err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Dir(p)); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			_ = os.Chown(p, int(sys.Uid), int(sys.Gid))
		}
	}
	return nil
}

// Delete removes a file, a link or (recursive) a directory tree. "/" and top-level system folders are refused.
func (f *Files) Delete(p string, recursive bool) error {
	p, err := f.Clean(p)
	if err != nil {
		return err
	}
	if protected(p) {
		return fmt.Errorf("%w: %s can't be deleted from the panel", ErrDenied, p)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return wrapNotFound(err)
	}
	if fi.IsDir() && !recursive {
		return os.Remove(p) // only if empty
	}
	if fi.IsDir() {
		return os.RemoveAll(p)
	}
	return os.Remove(p)
}

// Rename moves a path; it won't replace an existing target unless overwrite is set (files only).
func (f *Files) Rename(from, to string, overwrite bool) error {
	from, err := f.Clean(from)
	if err != nil {
		return err
	}
	to, err = f.Clean(to)
	if err != nil {
		return err
	}
	if protected(from) {
		return fmt.Errorf("%w: %s can't be moved from the panel", ErrDenied, from)
	}
	if fi, err := os.Lstat(to); err == nil {
		if !overwrite || fi.IsDir() {
			return fmt.Errorf("%w: %s already exists", ErrExists, filepath.Base(to))
		}
	}
	return os.Rename(from, to)
}

// Chmod sets permissions (octal string), optionally for everything below a directory.
func (f *Files) Chmod(p, mode string, recursive bool) error {
	p, err := f.Clean(p)
	if err != nil {
		return err
	}
	m, err := strconv.ParseUint(mode, 8, 32)
	if err != nil || m > 07777 {
		return fmt.Errorf("%w: mode must be octal like 0644", ErrDenied)
	}
	perm := fs.FileMode(m & 0o777)
	if m&04000 != 0 {
		perm |= fs.ModeSetuid
	}
	if m&02000 != 0 {
		perm |= fs.ModeSetgid
	}
	if m&01000 != 0 {
		perm |= fs.ModeSticky
	}
	if !recursive {
		return os.Chmod(p, perm)
	}
	if protected(p) {
		return fmt.Errorf("%w: not recursively on %s", ErrDenied, p)
	}
	return filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		return os.Chmod(path, perm)
	})
}

// Chown sets owner and/or group by name, optionally recursively (symlinks themselves, not their targets).
func (f *Files) Chown(p, owner, group string, recursive bool) error {
	p, err := f.Clean(p)
	if err != nil {
		return err
	}
	uid, gid := -1, -1
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return fmt.Errorf("%w: no user %s", ErrDenied, owner)
		}
		uid, _ = strconv.Atoi(u.Uid)
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return fmt.Errorf("%w: no group %s", ErrDenied, group)
		}
		gid, _ = strconv.Atoi(g.Gid)
	}
	if !recursive {
		return os.Lchown(p, uid, gid)
	}
	if protected(p) {
		return fmt.Errorf("%w: not recursively on %s", ErrDenied, p)
	}
	return filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		return os.Lchown(path, uid, gid)
	})
}

// Zip packs paths (files or folders, all in one directory) into a new zip file.
func (f *Files) Zip(paths []string, dest string) (int, error) {
	dest, err := f.Clean(dest)
	if err != nil {
		return 0, err
	}
	if _, err := os.Lstat(dest); err == nil {
		return 0, fmt.Errorf("%w: %s already exists", ErrExists, filepath.Base(dest))
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	zw := zip.NewWriter(out)
	n := 0
	for _, raw := range paths {
		src, err := f.Clean(raw)
		if err != nil {
			zw.Close()
			out.Close()
			os.Remove(dest)
			return 0, err
		}
		base := filepath.Dir(src)
		err = filepath.Walk(src, func(path string, fi os.FileInfo, err error) error {
			if err != nil || path == dest {
				return nil
			}
			rel, _ := filepath.Rel(base, path)
			hdr, err := zip.FileInfoHeader(fi)
			if err != nil {
				return nil
			}
			hdr.Name = filepath.ToSlash(rel)
			if fi.IsDir() {
				hdr.Name += "/"
				_, err = zw.CreateHeader(hdr)
				return err
			}
			if !fi.Mode().IsRegular() {
				return nil
			}
			hdr.Method = zip.Deflate
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			fh, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer fh.Close()
			_, err = io.Copy(w, fh)
			n++
			return err
		})
		if err != nil {
			zw.Close()
			out.Close()
			os.Remove(dest)
			return 0, err
		}
	}
	if err := zw.Close(); err != nil {
		out.Close()
		os.Remove(dest)
		return 0, err
	}
	return n, out.Close()
}

// Extract unpacks a .zip, .tar, .tar.gz/.tgz, .tar.bz2 or .tar.xz into a directory, refusing entries that would land outside it.
func (f *Files) Extract(archive, dest string) error {
	archive, err := f.Clean(archive)
	if err != nil {
		return err
	}
	dest, err = f.Clean(dest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	lower := strings.ToLower(archive)
	if strings.HasSuffix(lower, ".zip") {
		return unzip(archive, dest)
	}
	flag := ""
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		flag = "z"
	case strings.HasSuffix(lower, ".tar.bz2"):
		flag = "j"
	case strings.HasSuffix(lower, ".tar.xz"):
		flag = "J"
	case strings.HasSuffix(lower, ".tar"):
	default:
		return fmt.Errorf("%w: unpacks .zip and .tar(.gz/.bz2/.xz) files", ErrDenied)
	}
	// GNU tar strips leading "/" and refuses ".." members by default.
	out, err := exec.Command("tar", "-x"+flag+"f", archive, "-C", dest, "--no-same-owner", "--no-overwrite-dir").CombinedOutput()
	if err != nil {
		return fmt.Errorf("tar: %s", firstLine(out))
	}
	return nil
}

func unzip(archive, dest string) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer zr.Close()
	root := filepath.Clean(dest) + string(os.PathSeparator)
	for _, zf := range zr.File {
		target := filepath.Join(dest, zf.Name)
		if !strings.HasPrefix(target+string(os.PathSeparator), root) && target != filepath.Clean(dest) {
			return fmt.Errorf("%w: %s would land outside the folder", ErrDenied, zf.Name)
		}
		if zf.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if zf.Mode()&fs.ModeSymlink != 0 {
			continue // links in uploaded archives are not followed or created
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		w, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, zf.Mode().Perm()|0o600)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(w, io.LimitReader(rc, 4<<30))
		rc.Close()
		w.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// protected paths are never deleted, moved or changed recursively from the panel.
func protected(p string) bool {
	if p == "/" {
		return true
	}
	switch p {
	case "/bin", "/boot", "/etc", "/home", "/lib", "/lib64", "/opt", "/root", "/sbin", "/srv", "/usr", "/var", "/var/lib", "/var/www", "/var/log", "/tmp":
		return true
	}
	return false
}

func wrapNotFound(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	return err
}

var (
	nameMu     sync.Mutex
	userCache  = map[uint32]string{}
	groupCache = map[uint32]string{}
)

func userName(uid uint32) string {
	nameMu.Lock()
	defer nameMu.Unlock()
	if n, ok := userCache[uid]; ok {
		return n
	}
	n := strconv.Itoa(int(uid))
	if u, err := user.LookupId(n); err == nil {
		n = u.Username
	}
	userCache[uid] = n
	return n
}

func groupName(gid uint32) string {
	nameMu.Lock()
	defer nameMu.Unlock()
	if n, ok := groupCache[gid]; ok {
		return n
	}
	n := strconv.Itoa(int(gid))
	if g, err := user.LookupGroupId(n); err == nil {
		n = g.Name
	}
	groupCache[gid] = n
	return n
}
