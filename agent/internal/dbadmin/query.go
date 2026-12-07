package dbadmin

import (
	"context"
	"encoding/xml"
	"errors"
	"html"
	"regexp"
	"strings"
)

// Result is one result set (or one statement's message).
type Result struct {
	Columns   []string    `json:"columns"`
	Rows      [][]*string `json:"rows"` // nil cell = NULL
	Total     int         `json:"total"`
	Truncated bool        `json:"truncated,omitempty"`
	Message   string      `json:"message,omitempty"`
}

// QueryOutput is everything a query run printed.
type QueryOutput struct {
	Results   []Result `json:"results"`
	Error     string   `json:"error,omitempty"`
	Truncated bool     `json:"truncated,omitempty"` // output cut off at MaxQueryOutput
}

// MaxQueryOutput is how much client output a query may print before it's stopped.
const MaxQueryOutput = 16 << 20

// Query runs SQL in db. readOnly makes the session refuse writes (a guard
// against mistakes, not a security boundary: the panel's permission is).
// Each result keeps at most limit rows.
func (a *Admin) Query(ctx context.Context, in *Instance, db, sql string, readOnly bool, limit int) (*QueryOutput, error) {
	if db != "" {
		if err := checkDB(db); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(sql) == "" {
		return nil, errors.New("invalid: no SQL")
	}
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := &capWriter{max: MaxQueryOutput, cancel: cancel}
	var c Cmd
	if in.Postgres() {
		if db == "" {
			db = "postgres"
		}
		c = a.psql(in, db, readOnly, "--html", "-P", "null=\\N", "-P", "footer=off", "-P", "pager=off")
	} else {
		args := []string{"--xml", "--batch"}
		if readOnly {
			args = append(args, "--init-command=SET SESSION TRANSACTION READ ONLY")
		}
		c = a.mysql(in, db, args...)
	}
	c.Stdin = strings.NewReader(sql)
	c.Stdout = w
	runErr := a.run(ctx, c)
	out := &QueryOutput{Truncated: w.cut}
	if in.Postgres() {
		out.Results = parsePsqlHTML(w.String(), limit)
	} else {
		out.Results = parseMySQLXML(w.String(), limit)
	}
	if runErr != nil && !w.cut {
		out.Error = cleanErr(runErr.Error())
		if low := strings.ToLower(out.Error); readOnly && (strings.Contains(low, "read-only") || strings.Contains(low, "read only")) {
			out.Error += "\nTurn off Read-only to run statements that change data."
		}
	}
	return out, nil
}

// capWriter stops the client once it has printed max bytes.
type capWriter struct {
	b      strings.Builder
	max    int
	cut    bool
	cancel func()
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.cut {
		return len(p), nil
	}
	if w.b.Len()+len(p) > w.max {
		p = p[:w.max-w.b.Len()]
		w.cut = true
		w.cancel()
	}
	w.b.Write(p)
	return len(p), nil
}

func (w *capWriter) String() string { return w.b.String() }

var xmlDeclRe = regexp.MustCompile(`<\?xml[^>]*\?>`)

func parseMySQLXML(s string, limit int) []Result {
	results := []Result{}
	s = xmlDeclRe.ReplaceAllString(s, "")
	d := xml.NewDecoder(strings.NewReader("<all>" + s + "</all>"))
	d.Strict = false
	var cur *Result
	var row []*string
	var cols []string
	var field *strings.Builder
	var isNil bool
	first := true
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "resultset":
				results = append(results, Result{Columns: []string{}, Rows: [][]*string{}})
				cur = &results[len(results)-1]
				first = true
			case "row":
				row, cols = nil, nil
			case "field":
				field = &strings.Builder{}
				isNil = false
				for _, at := range t.Attr {
					switch {
					case at.Name.Local == "name":
						cols = append(cols, at.Value)
					case at.Name.Local == "nil" && at.Value == "true":
						isNil = true
					}
				}
			}
		case xml.CharData:
			if field != nil {
				field.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "field":
				if field != nil {
					if isNil {
						row = append(row, nil)
					} else {
						v := field.String()
						row = append(row, &v)
					}
				}
				field = nil
			case "row":
				if cur == nil {
					continue
				}
				if first {
					cur.Columns, first = cols, false
				}
				cur.Total++
				if len(cur.Rows) < limit {
					cur.Rows = append(cur.Rows, row)
				} else {
					cur.Truncated = true
				}
			case "resultset":
				if cur != nil && cur.Total == 0 && len(cur.Columns) == 0 {
					cur.Message = "OK, no rows."
				}
				cur = nil
			}
		}
	}
	return results
}

var (
	tableRe = regexp.MustCompile(`(?s)<table[^>]*>(.*?)</table>`)
	trRe    = regexp.MustCompile(`(?s)<tr[^>]*>(.*?)</tr>`)
	cellRe  = regexp.MustCompile(`(?s)<t([hd])[^>]*>(.*?)</t[hd]>`)
	brRe    = regexp.MustCompile(`<br />\n?`)
)

// parsePsqlHTML reads psql --html output: one <table> per result, with the
// command tags of other statements ("CREATE TABLE", "UPDATE 3") as plain lines between.
func parsePsqlHTML(s string, limit int) []Result {
	results := []Result{}
	pos := 0
	addMessages := func(text string) {
		for _, l := range strings.Split(text, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "<") {
				continue
			}
			results = append(results, Result{Columns: []string{}, Rows: [][]*string{}, Message: html.UnescapeString(l)})
		}
	}
	for _, m := range tableRe.FindAllStringSubmatchIndex(s, -1) {
		addMessages(s[pos:m[0]])
		pos = m[1]
		r := Result{Columns: []string{}, Rows: [][]*string{}}
		for _, tr := range trRe.FindAllStringSubmatch(s[m[2]:m[3]], -1) {
			var row []*string
			header := false
			for _, c := range cellRe.FindAllStringSubmatch(tr[1], -1) {
				v := psqlCell(c[2])
				if c[1] == "h" {
					header = true
					r.Columns = append(r.Columns, *v)
					continue
				}
				row = append(row, v)
			}
			if header {
				continue
			}
			r.Total++
			if len(r.Rows) < limit {
				r.Rows = append(r.Rows, row)
			} else {
				r.Truncated = true
			}
		}
		results = append(results, r)
	}
	addMessages(s[pos:])
	return results
}

func psqlCell(raw string) *string {
	raw = strings.TrimSpace(raw)
	if raw == `\N` {
		return nil
	}
	if raw == "&nbsp;" || raw == "&nbsp; " {
		v := ""
		return &v
	}
	v := html.UnescapeString(brRe.ReplaceAllString(raw, "\n"))
	v = strings.ReplaceAll(v, " ", " ")
	return &v
}
