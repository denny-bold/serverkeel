//go:build windows

package logship

import "os"

func ids(os.FileInfo) (uint64, uint64) { return 0, 0 }
