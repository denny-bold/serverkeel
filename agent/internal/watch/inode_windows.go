//go:build windows

package watch

import "os"

func inode(os.FileInfo) uint64 { return 0 }
