package watch

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"time"
)

// glibc struct utmp (Linux, 384 bytes; same layout on amd64, arm64 and armv7):
//
//	0  int16 ut_type (+2 pad)   4 int32 ut_pid   8 char ut_line[32]
//	40 char ut_id[4]            44 char ut_user[32]   76 char ut_host[256]
//	332 exit_status (2x int16)  336 int32 ut_session
//	340 int32 tv_sec   344 int32 tv_usec   348 int32 addr_v6[4]   364 pad[20]
const (
	utmpSize      = 384
	utUserProcess = 7
)

type utmpRec struct {
	Type int16
	Line string
	User string
	Host string
	Time time.Time
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func parseUtmp(b []byte) utmpRec {
	return utmpRec{
		Type: int16(binary.LittleEndian.Uint16(b[0:2])),
		Line: cstr(b[8:40]),
		User: cstr(b[44:76]),
		Host: cstr(b[76:332]),
		Time: time.Unix(int64(int32(binary.LittleEndian.Uint32(b[340:344]))), 0),
	}
}

// readUtmpSince returns records appended since cur. First call (cur == nil)
// starts at the end of the file: history before the agent existed isn't
// replayed into the timeline. Rotation (new inode or shrink) restarts at 0.
func readUtmpSince(path string, cur *fileCursor) ([]utmpRec, *fileCursor) {
	f, err := os.Open(path)
	if err != nil {
		if cur == nil {
			// Doesn't exist yet: when it appears, read it from the start.
			return nil, &fileCursor{}
		}
		return nil, cur
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, cur
	}
	ino := inode(fi)
	size := fi.Size() - fi.Size()%utmpSize
	h := headOf(f)
	if cur == nil {
		return nil, &fileCursor{Inode: ino, Offset: size, Head: h}
	}
	off := cur.Offset
	if rotated(cur, ino, size, h) {
		off = 0
	}
	if size == off {
		return nil, &fileCursor{Inode: ino, Offset: off, Head: h}
	}
	const maxRead = 4 << 20 // a brute-force flood can make btmp huge; cap per tick
	if size-off > maxRead {
		off = size - maxRead
	}
	buf := make([]byte, size-off)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, cur
	}
	var out []utmpRec
	for i := 0; i+utmpSize <= len(buf); i += utmpSize {
		out = append(out, parseUtmp(buf[i:i+utmpSize]))
	}
	return out, &fileCursor{Inode: ino, Offset: size, Head: h}
}

const headLen = 64

// headOf returns the hex of the file's first headLen bytes (fewer if shorter).
func headOf(f *os.File) string {
	b := make([]byte, headLen)
	n, _ := f.ReadAt(b, 0)
	return hex.EncodeToString(b[:n])
}

// rotated: a different inode, a shrink, or a head that no longer starts with
// what we saw (files only ever grow at the end between rotations).
func rotated(cur *fileCursor, ino uint64, size int64, head string) bool {
	return cur.Inode != ino || size < cur.Offset || !strings.HasPrefix(head, cur.Head)
}
