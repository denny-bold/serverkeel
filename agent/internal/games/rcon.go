package games

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Source RCON (Minecraft, Factorio, Palworld, Counter-Strike 2).
const (
	rconAuth     = 3
	rconAuthResp = 2
	rconExec     = 2
	rconValue    = 0
	maxRCONBody  = 1 << 20
)

func rconWrite(w io.Writer, id, typ int32, body string) error {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, int32(len(body)+10))
	_ = binary.Write(&b, binary.LittleEndian, id)
	_ = binary.Write(&b, binary.LittleEndian, typ)
	b.WriteString(body)
	b.Write([]byte{0, 0})
	_, err := w.Write(b.Bytes())
	return err
}

func rconRead(r io.Reader) (id, typ int32, body string, err error) {
	var size int32
	if err = binary.Read(r, binary.LittleEndian, &size); err != nil {
		return
	}
	if size < 10 || size > 64<<10 {
		return 0, 0, "", fmt.Errorf("bad RCON packet (%d bytes)", size)
	}
	buf := make([]byte, size)
	if _, err = io.ReadFull(r, buf); err != nil {
		return
	}
	id = int32(binary.LittleEndian.Uint32(buf[0:4]))
	typ = int32(binary.LittleEndian.Uint32(buf[4:8]))
	body = strings.TrimRight(string(buf[8:]), "\x00")
	return
}

// RCON logs in with password, runs command and returns the reply. Long
// replies come in several packets; an empty value packet sent after the
// command marks the end (servers that don't echo it end on a short pause).
func RCON(c net.Conn, password, command string) (string, error) {
	if err := rconWrite(c, 1, rconAuth, password); err != nil {
		return "", err
	}
	for {
		id, typ, _, err := rconRead(c)
		if err != nil {
			return "", fmt.Errorf("RCON login: %w", err)
		}
		if typ == rconAuthResp {
			if id == -1 {
				return "", errors.New("the RCON password was refused")
			}
			break
		}
	}
	if err := rconWrite(c, 2, rconExec, command); err != nil {
		return "", err
	}
	_ = rconWrite(c, 3, rconValue, "")
	var out strings.Builder
	got := false
	for {
		if got {
			_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		}
		id, _, body, err := rconRead(c)
		if err != nil {
			var ne net.Error
			if got && (errors.As(err, &ne) && ne.Timeout() || errors.Is(err, io.EOF)) {
				break
			}
			if got {
				break
			}
			return "", fmt.Errorf("RCON: %w", err)
		}
		if id == 3 {
			break
		}
		if id == 2 {
			got = true
			if out.Len()+len(body) > maxRCONBody {
				break
			}
			out.WriteString(body)
		}
	}
	return stripColors(out.String()), nil
}

// stripColors removes Minecraft § colour codes.
func stripColors(s string) string {
	if !strings.Contains(s, "§") {
		return s
	}
	var b strings.Builder
	skip := false
	for _, r := range s {
		if skip {
			skip = false
			continue
		}
		if r == '§' {
			skip = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
