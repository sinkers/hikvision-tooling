package cli

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/cameronnewman/hikvision-tooling/internal/isapi"
	"github.com/cameronnewman/hikvision-tooling/internal/sadp"
)

type fakeProv struct {
	baseURL   string
	activated bool
	gotPW     string
	dhcp      bool
	rebooted  bool
}

func (f *fakeProv) Activated(context.Context) (bool, error) { return f.activated, nil }
func (f *fakeProv) Activate(_ context.Context, pw string) error {
	f.gotPW, f.activated = pw, true
	return nil
}
func (f *fakeProv) DeviceInfo(context.Context) (*isapi.DeviceInfo, error) {
	if !f.activated {
		return nil, isapi.ErrUnauthorized
	}
	return &isapi.DeviceInfo{Model: "IPC-TEST", SerialNumber: "SN1", MacAddress: "aa:bb"}, nil
}
func (f *fakeProv) SetDHCP(context.Context) (bool, error) { f.dhcp = true; return true, nil }
func (f *fakeProv) Reboot(context.Context) error          { f.rebooted = true; return nil }

type provEnv struct {
	ipCalls []string
	provs   []*fakeProv
}

func withProvisionEnv(t *testing.T, devices []*sadp.Device, password string) *provEnv {
	t.Helper()
	env := &provEnv{}
	withScanner(t, &fakeScanner{discoverDevices: devices})
	origIP, origRoot, origOS, origNew, origIn := runIP, isRoot, goos, newProvisioner, stdin
	runIP = func(args ...string) error { env.ipCalls = append(env.ipCalls, strings.Join(args, " ")); return nil }
	isRoot = func() bool { return true }
	goos = "linux"
	newProvisioner = func(baseURL string, _ isapi.Options) provisioner {
		p := &fakeProv{baseURL: baseURL}
		env.provs = append(env.provs, p)
		return p
	}
	stdin = strings.NewReader(password + "\n")
	t.Cleanup(func() { runIP, isRoot, goos, newProvisioner, stdin = origIP, origRoot, origOS, origNew, origIn })
	return env
}

func dev(mac, ip, activated string) *sadp.Device {
	return &sadp.Device{MAC: mac, IPv4Address: ip, IPv4SubnetMask: "255.255.255.0", Activated: activated, DeviceSN: "SN-" + mac}
}

func TestProvisionPinsEachMACAndCleansUp(t *testing.T) {
	withStdout(t)
	withStderr(t)
	env := withProvisionEnv(t, []*sadp.Device{
		dev("54-8c-81-00-00-01", "192.168.1.64", "false"),
		dev("54-8c-81-00-00-02", "192.168.1.64", "false"),
		dev("54-8c-81-00-00-03", "10.0.0.5", "true"), // already active: skipped
	}, "Abcd1234")

	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin", "--dhcp"}); err != nil {
		t.Fatalf("ProvisionCmd: %v", err)
	}
	if len(env.provs) != 2 {
		t.Fatalf("provisioned %d devices, want 2", len(env.provs))
	}
	for _, p := range env.provs {
		if p.gotPW != "Abcd1234" || !p.dhcp || !p.rebooted || p.baseURL != "http://192.168.1.64" {
			t.Errorf("device state %+v", p)
		}
	}
	joined := strings.Join(env.ipCalls, "\n")
	for _, want := range []string{
		"addr add 192.168.1.253/24 dev eth0",
		"neigh replace 192.168.1.64 lladdr 54:8c:81:00:00:01 dev eth0 nud permanent",
		"neigh replace 192.168.1.64 lladdr 54:8c:81:00:00:02 dev eth0 nud permanent",
		"neigh del 192.168.1.64 dev eth0",
		"addr del 192.168.1.253/24 dev eth0",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing ip call %q in:\n%s", want, joined)
		}
	}
	if strings.Count(joined, "addr add") != 1 {
		t.Errorf("temporary address added more than once:\n%s", joined)
	}
}

func TestProvisionDryRunTouchesNothing(t *testing.T) {
	withStdout(t)
	env := withProvisionEnv(t, []*sadp.Device{dev("54-8c-81-00-00-01", "192.168.1.64", "false")}, "Abcd1234")
	if err := ProvisionCmd([]string{"--iface", "eth0", "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	if len(env.ipCalls) != 0 || len(env.provs) != 0 {
		t.Fatalf("dry run made changes: ip=%v provs=%d", env.ipCalls, len(env.provs))
	}
}

func TestProvisionRefusesWithoutRootOrLinux(t *testing.T) {
	withStdout(t)
	withProvisionEnv(t, []*sadp.Device{dev("54-8c-81-00-00-01", "192.168.1.64", "false")}, "Abcd1234")
	isRoot = func() bool { return false }
	if err := ProvisionCmd([]string{"--iface", "eth0", "--password-stdin"}); err == nil {
		t.Error("ran without root")
	}
	goos = "darwin"
	if err := ProvisionCmd([]string{"--iface", "eth0"}); err == nil {
		t.Error("ran on non-Linux")
	}
}

func TestSelectInactiveFiltersByMAC(t *testing.T) {
	ds := []*sadp.Device{dev("54-8c-81-00-00-01", "", "false"), dev("54-8c-81-00-00-02", "", "false")}
	got := selectInactive(ds, "54:8C:81:00:00:02")
	if len(got) != 1 || got[0].MAC != "54-8c-81-00-00-02" {
		t.Fatalf("got %v", got)
	}
}

func TestTempAddr(t *testing.T) {
	m := net.CIDRMask(24, 32)
	cases := []struct{ ip, override, want string }{
		{"192.168.1.64", "", "192.168.1.253/24"},
		{"192.168.1.253", "", "192.168.1.252/24"},
		{"192.168.1.64", "192.168.1.10/24", "192.168.1.10/24"},
	}
	for _, c := range cases {
		got, err := tempAddr(net.ParseIP(c.ip).To4(), m, c.override)
		if err != nil || got != c.want {
			t.Errorf("tempAddr(%s,%q) = %q, %v; want %q", c.ip, c.override, got, err, c.want)
		}
	}
}

func TestReadPasswordNeverFromEmptyStdin(t *testing.T) {
	orig := stdin
	stdin = strings.NewReader("\n")
	t.Cleanup(func() { stdin = orig })
	if _, err := readPassword(true, nil); err == nil {
		t.Error("accepted an empty password")
	}
}
