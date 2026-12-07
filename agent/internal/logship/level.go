package logship

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	bracketLevel = regexp.MustCompile(`(?i)\[(?:[a-z_]+:)?(emerg|alert|crit|critical|fatal|error|err|warn|warning|notice|note|info|debug)\]`)
	wordLevel    = regexp.MustCompile(`\b(EMERG|ALERT|CRIT|CRITICAL|FATAL|PANIC|ERROR|ERR|WARN|WARNING|NOTICE|INFO|DEBUG|TRACE)\b[:\]]?`)
	kvLevel      = regexp.MustCompile(`(?i)(?:\blevel=|"level"\s*:\s*")(\w+)`)
	accessStatus = regexp.MustCompile(`" (\d{3}) (?:\d+|-)`)
	phpLevel     = regexp.MustCompile(`PHP (Fatal error|Parse error|Catchable fatal error|Recoverable fatal error|Warning|Notice|Deprecated|Strict Standards):`)
)

var levelWords = map[string]uint32{
	"emerg": 0, "panic": 0, "alert": 1, "crit": 2, "critical": 2, "fatal": 2,
	"error": 3, "err": 3, "warn": 4, "warning": 4, "notice": 5, "note": 5,
	"info": 6, "debug": 7, "trace": 7,
}

// detectLevel guesses a syslog priority from a log line's text: bracketed
// levels (nginx, Apache, MySQL), logfmt and JSON "level" keys, or an
// upper-case level word near the start (PHP-FPM, most apps), and PHP's own
// "PHP Warning:" / "PHP Fatal error:" lines.
func detectLevel(line string, fallback uint32) uint32 {
	head := line
	if len(head) > 200 {
		head = head[:200]
	}
	if m := phpLevel.FindStringSubmatch(head); m != nil {
		switch m[1] {
		case "Warning":
			return 4
		case "Notice", "Deprecated", "Strict Standards":
			return 5
		}
		return 3
	}
	if m := kvLevel.FindStringSubmatch(head); m != nil {
		if p, ok := levelWords[strings.ToLower(m[1])]; ok {
			return p
		}
	}
	if m := bracketLevel.FindStringSubmatch(head); m != nil {
		return levelWords[strings.ToLower(m[1])]
	}
	if m := wordLevel.FindStringSubmatch(head); m != nil {
		return levelWords[strings.ToLower(m[1])]
	}
	return fallback
}

// accessLevel reads the status code of a combined-format access log line:
// 5xx is an error, 4xx a warning.
func accessLevel(line string) (uint32, string) {
	m := accessStatus.FindStringSubmatch(line)
	if m == nil {
		return 6, ""
	}
	code, _ := strconv.Atoi(m[1])
	switch {
	case code >= 500:
		return 3, m[1]
	case code >= 400:
		return 4, m[1]
	}
	return 6, m[1]
}
