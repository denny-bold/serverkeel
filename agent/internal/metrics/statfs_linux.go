//go:build linux

package metrics

import "syscall"

func statfs(path string) (total, free, avail, files, ffree uint64, err error) {
	var s syscall.Statfs_t
	if err = syscall.Statfs(path, &s); err != nil {
		return
	}
	bs := uint64(s.Bsize)
	return s.Blocks * bs, s.Bfree * bs, s.Bavail * bs, s.Files, s.Ffree, nil
}
