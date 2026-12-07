package games

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Port is one published port. The host port is the game's base port plus
// Offset. Same=true publishes host:host (the game is told its port through
// an env value using {{PORT}} / {{PORT+N}}); otherwise host:Container.
type Port struct {
	Container int    `json:"container,omitempty"`
	Proto     string `json:"proto"`
	Offset    int    `json:"offset"`
	Same      bool   `json:"same,omitempty"`
	Label     string `json:"label"`
}

// Volume is a folder under the game's directory mounted into the container.
type Volume struct {
	Dir    string `json:"dir"`
	Path   string `json:"path"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Backup bool   `json:"backup"`
}

// Field is a setting the admin picks. It becomes an env value of the same key.
type Field struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"` // text | int | enum | bool | password
	Default  string   `json:"default,omitempty"`
	Options  []string `json:"options,omitempty"`
	Min      int      `json:"min,omitempty"`
	Max      int      `json:"max,omitempty"`
	Required bool     `json:"required,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
}

// Template is one kind of game server. Templates are part of the agent, so
// the panel can only pick one and fill in its fields: it never sends compose
// files, images or arbitrary env.
type Template struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Image       string            `json:"image"`
	Ports       []Port            `json:"ports"`
	Volumes     []Volume          `json:"volumes"`
	Env         map[string]string `json:"-"` // fixed; may use {{PORT}}, {{PORT+N}}, {{RCON}}, {{HEAP}}, {{NAME}}
	Fields      []Field           `json:"fields"`
	Console     string            `json:"console"` // rcon | send-command | none
	RCONPort    int               `json:"-"`       // container port; {{PORT}} when 0 and Console is rcon
	RCONFile    string            `json:"-"`       // written with the password before start (path under the first volume)
	Query       string            `json:"query"`   // slp | a2s | raknet | palworld | none
	QueryOffset int               `json:"-"`
	SaveBefore  []string          `json:"-"` // console commands before a backup (nothing: the server is stopped instead)
	SaveAfter   []string          `json:"-"`
	MinMemoryMB int               `json:"min_memory_mb"`
	MemoryMB    int               `json:"memory_mb"` // suggested
	DefaultPort int               `json:"default_port"`
	Grace       string            `json:"-"`
	Note        string            `json:"note,omitempty"`
}

var (
	nameRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}$`)
	textRe     = regexp.MustCompile("^[^\\x00-\\x1f\\x7f\"'\\\\$`]*$")
	placeRe    = regexp.MustCompile(`\{\{(PORT(?:\+\d+)?|RCON|HEAP|NAME)\}\}`)
	listNameRe = `^[A-Za-z0-9_, .-]{0,400}$`
)

var difficulty = []string{"peaceful", "easy", "normal", "hard"}

// Templates are the game servers this agent can run.
var Templates = map[string]*Template{
	"minecraft": {
		ID: "minecraft", DefaultPort: 25565, Name: "Minecraft: Java Edition", Image: "itzg/minecraft-server:latest",
		Ports:   []Port{{Container: 25565, Proto: "tcp", Label: "Game"}},
		Volumes: []Volume{{Dir: "data", Path: "/data", UID: 1000, GID: 1000, Backup: true}},
		Env: map[string]string{"EULA": "TRUE", "ENABLE_RCON": "true", "RCON_PASSWORD": "{{RCON}}", "RCON_PORT": "25575",
			"MEMORY": "{{HEAP}}", "USE_AIKAR_FLAGS": "true", "SERVER_PORT": "25565"},
		Fields: []Field{
			{Key: "TYPE", Label: "Server type", Kind: "enum", Default: "PAPER", Options: []string{"VANILLA", "PAPER", "PURPUR", "FABRIC", "FORGE", "NEOFORGE", "QUILT"}},
			{Key: "VERSION", Label: "Minecraft version", Kind: "text", Default: "LATEST", Pattern: `^[A-Za-z0-9._-]{1,24}$`},
			{Key: "MOTD", Label: "Message of the day", Kind: "text", Default: "A Minecraft server"},
			{Key: "MAX_PLAYERS", Label: "Player slots", Kind: "int", Default: "20", Min: 1, Max: 500},
			{Key: "DIFFICULTY", Label: "Difficulty", Kind: "enum", Default: "normal", Options: difficulty},
			{Key: "MODE", Label: "Game mode", Kind: "enum", Default: "survival", Options: []string{"survival", "creative", "adventure", "spectator"}},
			{Key: "PVP", Label: "Player vs player", Kind: "bool", Default: "true"},
			{Key: "ONLINE_MODE", Label: "Check accounts with Mojang", Kind: "bool", Default: "true"},
			{Key: "ENABLE_WHITELIST", Label: "Whitelist only", Kind: "bool", Default: "false"},
			{Key: "WHITELIST", Label: "Whitelisted players (comma-separated)", Kind: "text", Pattern: listNameRe},
			{Key: "OPS", Label: "Operators (comma-separated)", Kind: "text", Pattern: listNameRe},
			{Key: "VIEW_DISTANCE", Label: "View distance", Kind: "int", Default: "10", Min: 2, Max: 32},
			{Key: "SEED", Label: "World seed (new worlds)", Kind: "text", Pattern: `^[A-Za-z0-9_-]{0,40}$`},
		},
		Console: "rcon", RCONPort: 25575, Query: "slp",
		SaveBefore: []string{"save-off", "save-all flush"}, SaveAfter: []string{"save-on"},
		MinMemoryMB: 1024, MemoryMB: 4096, Grace: "60s",
	},
	"minecraft-bedrock": {
		ID: "minecraft-bedrock", DefaultPort: 19132, Name: "Minecraft: Bedrock Edition", Image: "itzg/minecraft-bedrock-server:latest",
		Ports:   []Port{{Container: 19132, Proto: "udp", Label: "Game"}},
		Volumes: []Volume{{Dir: "data", Path: "/data", UID: 1000, GID: 1000, Backup: true}},
		Env:     map[string]string{"EULA": "TRUE"},
		Fields: []Field{
			{Key: "VERSION", Label: "Bedrock version", Kind: "text", Default: "LATEST", Pattern: `^[A-Za-z0-9._-]{1,24}$`},
			{Key: "SERVER_NAME", Label: "Server name", Kind: "text", Default: "Bedrock server"},
			{Key: "LEVEL_NAME", Label: "World name", Kind: "text", Default: "world", Pattern: `^[A-Za-z0-9 _-]{1,40}$`},
			{Key: "GAMEMODE", Label: "Game mode", Kind: "enum", Default: "survival", Options: []string{"survival", "creative", "adventure"}},
			{Key: "DIFFICULTY", Label: "Difficulty", Kind: "enum", Default: "normal", Options: difficulty},
			{Key: "MAX_PLAYERS", Label: "Player slots", Kind: "int", Default: "10", Min: 1, Max: 100},
			{Key: "ALLOW_CHEATS", Label: "Allow cheats", Kind: "bool", Default: "false"},
			{Key: "ONLINE_MODE", Label: "Require Xbox accounts", Kind: "bool", Default: "true"},
			{Key: "ALLOW_LIST", Label: "Allow-list only", Kind: "bool", Default: "false"},
			{Key: "ALLOW_LIST_USERS", Label: "Allowed players (comma-separated)", Kind: "text", Pattern: listNameRe},
		},
		Console: "send-command", Query: "raknet", MinMemoryMB: 1024, MemoryMB: 2048, Grace: "30s",
	},
	"valheim": {
		ID: "valheim", DefaultPort: 2456, Name: "Valheim", Image: "lloesche/valheim-server:latest",
		Ports: []Port{{Proto: "udp", Same: true, Label: "Game"}, {Proto: "udp", Offset: 1, Same: true, Label: "Steam query"}},
		Volumes: []Volume{{Dir: "data", Path: "/config", Backup: true},
			{Dir: "server", Path: "/opt/valheim"}},
		Env: map[string]string{"SERVER_PORT": "{{PORT}}", "BACKUPS": "false", "STATUS_HTTP": "false"},
		Fields: []Field{
			{Key: "SERVER_NAME", Label: "Server name", Kind: "text", Default: "My Valheim server", Required: true},
			{Key: "WORLD_NAME", Label: "World name", Kind: "text", Default: "Dedicated", Pattern: `^[A-Za-z0-9_-]{1,30}$`},
			{Key: "SERVER_PASS", Label: "Join password (5+ characters)", Kind: "password", Min: 5, Required: true},
			{Key: "SERVER_PUBLIC", Label: "List in the public server browser", Kind: "bool", Default: "false"},
		},
		Console: "none", Query: "a2s", QueryOffset: 1, MinMemoryMB: 2048, MemoryMB: 4096, Grace: "120s",
		Note: "The first start downloads the game (about 1 GB).",
	},
	"factorio": {
		ID: "factorio", DefaultPort: 34197, Name: "Factorio", Image: "factoriotools/factorio:stable",
		Ports:   []Port{{Proto: "udp", Same: true, Label: "Game"}},
		Volumes: []Volume{{Dir: "data", Path: "/factorio", UID: 845, GID: 845, Backup: true}},
		Env:     map[string]string{"PORT": "{{PORT}}", "RCON_PORT": "27015", "GENERATE_NEW_SAVE": "true", "LOAD_LATEST_SAVE": "true"},
		Fields: []Field{
			{Key: "SAVE_NAME", Label: "Save name", Kind: "text", Default: "world", Pattern: `^[A-Za-z0-9_-]{1,40}$`},
			{Key: "UPDATE_MODS_ON_START", Label: "Update mods on start", Kind: "bool", Default: "false"},
		},
		Console: "rcon", RCONPort: 27015, RCONFile: "config/rconpw", Query: "none",
		SaveBefore: []string{"/server-save"}, MinMemoryMB: 1024, MemoryMB: 2048, Grace: "60s",
	},
	"palworld": {
		ID: "palworld", DefaultPort: 8211, Name: "Palworld", Image: "thijsvanloef/palworld-server-docker:latest",
		Ports:   []Port{{Proto: "udp", Same: true, Label: "Game"}, {Proto: "udp", Offset: 1, Same: true, Label: "Steam query"}},
		Volumes: []Volume{{Dir: "data", Path: "/palworld", UID: 1000, GID: 1000, Backup: true}},
		Env: map[string]string{"PORT": "{{PORT}}", "QUERY_PORT": "{{PORT+1}}", "RCON_ENABLED": "true", "RCON_PORT": "25575",
			"ADMIN_PASSWORD": "{{RCON}}", "REST_API_ENABLED": "true", "REST_API_PORT": "8212", "COMMUNITY": "false",
			"MULTITHREADING": "true", "PUID": "1000", "PGID": "1000", "BACKUP_ENABLED": "false"},
		Fields: []Field{
			{Key: "SERVER_NAME", Label: "Server name", Kind: "text", Default: "Palworld server"},
			{Key: "SERVER_DESCRIPTION", Label: "Description", Kind: "text"},
			{Key: "SERVER_PASSWORD", Label: "Join password (empty: none)", Kind: "password"},
			{Key: "PLAYERS", Label: "Player slots", Kind: "int", Default: "16", Min: 1, Max: 32},
		},
		Console: "rcon", RCONPort: 25575, Query: "palworld", SaveBefore: []string{"Save"},
		MinMemoryMB: 8192, MemoryMB: 16384, Grace: "60s", Note: "The first start downloads the game (about 4 GB).",
	},
	"satisfactory": {
		ID: "satisfactory", DefaultPort: 7777, Name: "Satisfactory", Image: "wolveix/satisfactory-server:latest",
		Ports: []Port{{Proto: "udp", Same: true, Label: "Game"}, {Proto: "tcp", Same: true, Label: "Game (TCP)"},
			{Proto: "tcp", Offset: 1111, Same: true, Label: "Messaging"}},
		Volumes: []Volume{{Dir: "data", Path: "/config", UID: 1000, GID: 1000, Backup: true}},
		Env:     map[string]string{"SERVERGAMEPORT": "{{PORT}}", "SERVERMESSAGINGPORT": "{{PORT+1111}}", "STEAMBETA": "false", "PUID": "1000", "PGID": "1000"},
		Fields: []Field{
			{Key: "MAXPLAYERS", Label: "Player slots", Kind: "int", Default: "4", Min: 1, Max: 16},
			{Key: "AUTOSAVENUM", Label: "Autosaves to keep", Kind: "int", Default: "5", Min: 1, Max: 50},
		},
		Console: "none", Query: "none", MinMemoryMB: 8192, MemoryMB: 12288, Grace: "60s",
		Note: "Claim the server and set the admin password in the game (Server Manager). The first start downloads the game (about 8 GB). Backups stop the server for a moment.",
	},
	"cs2": {
		ID: "cs2", DefaultPort: 27015, Name: "Counter-Strike 2", Image: "cm2network/cs2:latest",
		Ports:   []Port{{Proto: "udp", Same: true, Label: "Game"}, {Proto: "tcp", Same: true, Label: "Game (TCP, RCON)"}},
		Volumes: []Volume{{Dir: "server", Path: "/home/steam/cs2-dedicated", UID: 1000, GID: 1000}},
		Env:     map[string]string{"CS2_PORT": "{{PORT}}", "CS2_RCONPW": "{{RCON}}", "CS2_LAN": "0"},
		Fields: []Field{
			{Key: "CS2_SERVERNAME", Label: "Server name", Kind: "text", Default: "CS2 server"},
			{Key: "CS2_PW", Label: "Join password (empty: none)", Kind: "password"},
			{Key: "CS2_MAXPLAYERS", Label: "Player slots", Kind: "int", Default: "10", Min: 2, Max: 64},
			{Key: "CS2_GAMEALIAS", Label: "Game mode", Kind: "enum", Default: "casual", Options: []string{"casual", "competitive", "deathmatch", "wingman", "custom"}},
			{Key: "CS2_STARTMAP", Label: "Start map", Kind: "text", Default: "de_inferno", Pattern: `^[a-z0-9_]{2,40}$`},
			{Key: "SRCDS_TOKEN", Label: "Game server login token (GSLT; needed to be listed publicly)", Kind: "text", Pattern: `^[A-F0-9]{0,40}$`},
		},
		Console: "rcon", Query: "a2s", MinMemoryMB: 2048, MemoryMB: 4096, Grace: "30s",
		Note: "The first start downloads the game (about 60 GB). There's no world to back up.",
	},
}

// IDs lists the template ids in order.
func IDs() []string {
	out := make([]string, 0, len(Templates))
	for id := range Templates {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// HostPorts returns the host ports for a base port: "25565/tcp", ...
func (t *Template) HostPorts(base int) []string {
	out := make([]string, 0, len(t.Ports))
	for _, p := range t.Ports {
		out = append(out, fmt.Sprintf("%d/%s", base+p.Offset, p.Proto))
	}
	return out
}

// MaxOffset is the highest port offset the template uses.
func (t *Template) MaxOffset() int {
	m := 0
	for _, p := range t.Ports {
		m = max(m, p.Offset)
	}
	return m
}

// Settings checks the given field values and fills in defaults.
func (t *Template) Settings(given map[string]string) (map[string]string, error) {
	known := map[string]bool{}
	out := map[string]string{}
	for _, f := range t.Fields {
		known[f.Key] = true
		v, ok := given[f.Key]
		if !ok {
			v = f.Default
		}
		v = strings.TrimSpace(v)
		if v == "" {
			if f.Required {
				return nil, fmt.Errorf("%w: %s is required", ErrInvalid, f.Label)
			}
			if f.Kind != "bool" && f.Kind != "int" && f.Kind != "enum" {
				out[f.Key] = ""
				continue
			}
			v = f.Default
		}
		switch f.Kind {
		case "int":
			n, err := strconv.Atoi(v)
			if err != nil || n < f.Min || n > f.Max {
				return nil, fmt.Errorf("%w: %s must be a number from %d to %d", ErrInvalid, f.Label, f.Min, f.Max)
			}
			v = strconv.Itoa(n)
		case "bool":
			switch strings.ToLower(v) {
			case "true", "1", "yes", "on":
				v = "true"
			case "false", "0", "no", "off":
				v = "false"
			default:
				return nil, fmt.Errorf("%w: %s must be true or false", ErrInvalid, f.Label)
			}
		case "enum":
			found := false
			for _, o := range f.Options {
				found = found || o == v
			}
			if !found {
				return nil, fmt.Errorf("%w: %s must be one of %s", ErrInvalid, f.Label, strings.Join(f.Options, ", "))
			}
		case "text", "password":
			limit := 100
			if f.Kind == "password" {
				limit = 64
			}
			if len(v) > limit || !textRe.MatchString(v) {
				return nil, fmt.Errorf("%w: %s can't have quotes, $, backslashes or control characters (up to %d characters)", ErrInvalid, f.Label, limit)
			}
			if f.Pattern != "" && !regexp.MustCompile(f.Pattern).MatchString(v) {
				return nil, fmt.Errorf("%w: %s has characters that aren't allowed", ErrInvalid, f.Label)
			}
			if f.Min > 0 && len(v) < f.Min {
				return nil, fmt.Errorf("%w: %s needs at least %d characters", ErrInvalid, f.Label, f.Min)
			}
		}
		out[f.Key] = v
	}
	for k := range given {
		if !known[k] {
			return nil, fmt.Errorf("%w: %s isn't a setting of %s", ErrInvalid, k, t.Name)
		}
	}
	return out, nil
}

// fill replaces the placeholders in a fixed env value.
func fill(s string, g *Game) string {
	return placeRe.ReplaceAllStringFunc(s, func(m string) string {
		k := m[2 : len(m)-2]
		switch {
		case k == "RCON":
			return g.RCON
		case k == "NAME":
			return g.Name
		case k == "HEAP":
			return strconv.Itoa(max(512, g.MemoryMB*80/100)) + "M"
		case k == "PORT":
			return strconv.Itoa(g.Port)
		case strings.HasPrefix(k, "PORT+"):
			n, _ := strconv.Atoi(k[5:])
			return strconv.Itoa(g.Port + n)
		}
		return m
	})
}
