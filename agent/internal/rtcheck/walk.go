package rtcheck

import (
	"io/fs"
	"path/filepath"
)

func walk(dir string, f func(size int64)) error {
	return filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				f(info.Size())
			}
		}
		return nil
	})
}
