package sysadmin

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func fakeHW(outputs map[string]string, files map[string]string, have ...string) *System {
	tools := map[string]bool{}
	for _, t := range have {
		tools[t] = true
	}
	return &System{
		Look: func(n string) bool { return tools[n] },
		Run: func(_ context.Context, c Cmd) (Result, error) {
			key := strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " "))
			out, ok := outputs[key]
			if !ok {
				return Result{Code: 1}, nil
			}
			if c.Stdout != nil {
				_, _ = io.WriteString(c.Stdout, out)
			}
			return Result{}, nil
		},
		ReadFile: func(p string) ([]byte, error) {
			if f, ok := files[p]; ok {
				return []byte(f), nil
			}
			return nil, os.ErrNotExist
		},
		Stat: func(p string) (os.FileInfo, error) { return nil, errors.New("no") },
	}
}

const smartSATA = `{"model_name":"Samsung SSD 870","serial_number":"S1","device":{"protocol":"ATA"},"smart_status":{"passed":true},
"temperature":{"current":34},"power_on_time":{"hours":12000},
"ata_smart_attributes":{"table":[{"id":5,"raw":{"value":8}},{"id":197,"raw":{"value":0}},{"id":198,"raw":{"value":0}}]}}`

const smartNVMe = `{"model_name":"WD Black","serial_number":"N1","device":{"protocol":"NVMe"},"smart_status":{"passed":false},
"temperature":{"current":51},"nvme_smart_health_information_log":{"percentage_used":97,"media_errors":3}}`

const zstatus = `  pool: tank
 state: DEGRADED
  scan: scrub repaired 0B in 01:02:03 with 2 errors on Sun Nov  9 00:24:01 2025
config:
errors: No known data errors
`

const mdstat = `Personalities : [raid1]
md0 : active raid1 sdb1[1] sda1[0]
      976630464 blocks super 1.2 [2/1] [U_]
      [==>..................]  recovery = 12.5% (1/8) finish=10min speed=1K/sec

md1 : active raid1 sdc1[1] sdd1[0]
      1000 blocks [2/2] [UU]

unused devices: <none>
`

const sensorsJSON = `{"coretemp-isa-0000":{"Adapter":"ISA adapter","Package id 0":{"temp1_input":61.0,"temp1_max":80.0,"temp1_crit":100.0}},
"nct6775-isa-0290":{"fan2":{"fan2_input":1180.0,"fan2_min":0.0}}}`

func TestHealthReadsEverything(t *testing.T) {
	s := fakeHW(map[string]string{
		"systemd-detect-virt":                                 "none\n",
		"smartctl --scan -j":                                  `{"devices":[{"name":"/dev/sda","type":"sat"},{"name":"/dev/nvme0","type":"nvme"}]}`,
		"smartctl -a -j -d sat /dev/sda":                      smartSATA,
		"smartctl -a -j -d nvme /dev/nvme0":                   smartNVMe,
		"zpool list -H -p -o name,health,size,alloc,frag,cap": "tank\tDEGRADED\t1000\t400\t12%\t40%\n",
		"zpool status tank":                                   zstatus,
		"sensors -j":                                          sensorsJSON,
		"upsc -l":                                             "eaton\n",
		"upsc eaton":                                          "battery.charge: 87\nbattery.runtime: 1260\nups.load: 23\nups.status: OB DISCHRG\ndevice.model: 5E 850i\n",
	}, map[string]string{"/proc/mdstat": mdstat}, "systemd-detect-virt", "smartctl", "zpool", "sensors", "upsc")

	h, err := s.Health(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Disks) != 2 || *h.Disks[0].Reallocated != 8 || !*h.Disks[0].Passed || *h.Disks[0].TempC != 34 {
		t.Fatalf("sata: %+v", h.Disks[0])
	}
	if *h.Disks[1].Passed || *h.Disks[1].WearPct != 97 || *h.Disks[1].MediaErrors != 3 {
		t.Fatalf("nvme: %+v", h.Disks[1])
	}
	p := h.Pools[0]
	if p.Health != "DEGRADED" || p.ScrubErrs != 2 || p.ScrubAt == 0 || p.Cap != 40 || p.DataErrors != "No known data errors" {
		t.Fatalf("pool: %+v", p)
	}
	if len(h.Raid) != 2 || !h.Raid[0].Degraded || h.Raid[0].State != "[U_]" || h.Raid[0].Syncing != "recovery 12.5%" || h.Raid[1].Degraded {
		t.Fatalf("raid: %+v", h.Raid)
	}
	if len(h.Temps) != 1 || h.Temps[0].Value != 61 || *h.Temps[0].Crit != 100 || len(h.Fans) != 1 || h.Fans[0].Value != 1180 {
		t.Fatalf("sensors: %+v %+v", h.Temps, h.Fans)
	}
	u := h.UPS[0]
	if u.Status != "OB DISCHRG" || *u.Charge != 87 || *u.Runtime != 1260 || u.Model != "5E 850i" {
		t.Fatalf("ups: %+v", u)
	}
	if len(h.Missing) != 0 {
		t.Fatalf("missing: %v", h.Missing)
	}
}

func TestHealthInAContainerSkipsTheHostParts(t *testing.T) {
	s := fakeHW(map[string]string{"systemd-detect-virt": "lxc\n"}, nil, "systemd-detect-virt")
	h, _ := s.Health(context.Background())
	if h.Virtual != "lxc" || len(h.Disks) != 0 || len(h.Missing) != 0 {
		t.Fatalf("%+v", h)
	}
	s = fakeHW(map[string]string{"systemd-detect-virt": "none\n"}, nil, "systemd-detect-virt")
	h, _ = s.Health(context.Background())
	if strings.Join(h.Missing, ",") != "smartmontools,lm-sensors" {
		t.Fatalf("missing: %v", h.Missing)
	}
}

func TestUPSNamesAreChecked(t *testing.T) {
	s := fakeHW(map[string]string{"upsc ups@10.0.0.5": "ups.status: OL\n"}, nil, "upsc")
	if u, err := s.UPSStatus(context.Background(), "ups@10.0.0.5"); err != nil || u[0].Status != "OL" {
		t.Fatalf("%v %+v", err, u)
	}
	if _, err := s.UPSStatus(context.Background(), "x; rm -rf /"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad name accepted: %v", err)
	}
	if _, err := fakeHW(nil, nil).UPSStatus(context.Background(), ""); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("no upsc: %v", err)
	}
}

func TestParseIPMI(t *testing.T) {
	r := parseIPMI("CPU Temp         | 30h | ok  |  3.1 | 45 degrees C\nFAN1             | 41h | ok  | 29.1 | 3600 RPM\nPSU    | 50h | ns | 10.1 | No Reading\n")
	if len(r) != 2 || r[0].Label != "CPU Temp" || r[0].Value != 45 || r[1].Value != 3600 {
		t.Fatalf("%+v", r)
	}
}

func TestWakeAndIPMI(t *testing.T) {
	var sent []string
	s := fakeHW(nil, nil, "ipmitool")
	s.SendUDP = func(addr string, b []byte) error {
		if len(b) != 102 || b[0] != 0xFF || b[6] != 0xaa {
			t.Fatalf("packet: % x", b[:12])
		}
		sent = append(sent, addr)
		return nil
	}
	if err := s.Wake(context.Background(), "aa:bb:cc:dd:ee:ff", "192.168.1.255"); err != nil || len(sent) != 2 || sent[0] != "192.168.1.255:9" {
		t.Fatalf("%v %v", err, sent)
	}
	if err := s.Wake(context.Background(), "nope", "192.168.1.255"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad mac accepted: %v", err)
	}
	var got Cmd
	s.Run = func(_ context.Context, c Cmd) (Result, error) {
		got = c
		_, _ = io.WriteString(c.Stdout, "Chassis Power is on\n")
		return Result{}, nil
	}
	st, err := s.IPMIPower(context.Background(), "10.0.0.50", "ADMIN", "s3cret", "status")
	if err != nil || st != "Chassis Power is on" {
		t.Fatalf("%v %q", err, st)
	}
	if strings.Contains(strings.Join(got.Args, " "), "s3cret") || got.Env[0] != "IPMI_PASSWORD=s3cret" {
		t.Fatalf("password on the command line: %v %v", got.Args, got.Env)
	}
	if _, err := s.IPMIPower(context.Background(), "-o x", "ADMIN", "p", "on"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad host accepted: %v", err)
	}
	if _, err := s.IPMIPower(context.Background(), "10.0.0.50", "ADMIN", "p", "explode"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad action accepted: %v", err)
	}
}
