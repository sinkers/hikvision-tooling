package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cameronnewman/hikvision-tooling/internal/config"
	"github.com/cameronnewman/hikvision-tooling/internal/dahua"
)

type fakeDahuaDev struct {
	status             int
	statusErr, initErr error
	serialErr, dhcpErr error
	gotPW, gotURL      string
	dhcp               bool
}

func (f *fakeDahuaDev) InitStatus(context.Context) (int, error) { return f.status, f.statusErr }
func (f *fakeDahuaDev) Initialise(_ context.Context, pw string) error {
	f.gotPW = pw
	return f.initErr
}
func (f *fakeDahuaDev) SerialNumber(context.Context) (string, error) { return "SN9", f.serialErr }
func (f *fakeDahuaDev) SetDHCP(context.Context) error                { f.dhcp = true; return f.dhcpErr }

func withDahua(t *testing.T, f *fakeDahuaDev, pw string) {
	t.Helper()
	origNew, origIn := newDahua, stdin
	newDahua = func(baseURL, _, _ string, _ *config.Config) dahuaDevice { f.gotURL = baseURL; return f }
	stdin = strings.NewReader(pw + "\n")
	t.Cleanup(func() { newDahua, stdin = origNew, origIn })
}

func TestDahuaInitCmd(t *testing.T) {
	out := withStdout(t)
	f := &fakeDahuaDev{status: dahua.StatusUninitialised}
	withDahua(t, f, "Abcd12345")
	if err := DahuaCmd([]string{"init", "--password-stdin", "--dhcp", "192.168.1.108"}); err != nil {
		t.Fatal(err)
	}
	if f.gotPW != "Abcd12345" || !f.dhcp || f.gotURL != "http://192.168.1.108" {
		t.Fatalf("fake %+v", f)
	}
	for _, w := range []string{"Initialised", "Login OK: serial SN9", "DHCP requested"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output missing %q: %q", w, out.String())
		}
	}
}

func TestDahuaInitCmdPaths(t *testing.T) {
	cases := []struct {
		name string
		f    *fakeDahuaDev
		pw   string
		args []string
		err  bool
	}{
		{"already initialised", &fakeDahuaDev{status: dahua.StatusInitialised}, "Abcd12345", nil, false},
		{"weak password", &fakeDahuaDev{}, "aaaaaaaa", nil, true},
		{"status error", &fakeDahuaDev{statusErr: errors.New("x")}, "Abcd12345", nil, true},
		{"init error", &fakeDahuaDev{status: 1, initErr: errors.New("x")}, "Abcd12345", nil, true},
		{"login fails", &fakeDahuaDev{status: 2, serialErr: errors.New("401")}, "Abcd12345", nil, true},
		{"dhcp fails", &fakeDahuaDev{status: 2, dhcpErr: errors.New("x")}, "Abcd12345", []string{"--dhcp"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withStdout(t)
			withDahua(t, c.f, c.pw)
			args := append([]string{"init", "--password-stdin"}, c.args...)
			if err := DahuaCmd(append(args, "10.0.0.9")); (err != nil) != c.err {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestDahuaCmdUsageAndErrors(t *testing.T) {
	withStdout(t)
	if err := DahuaCmd(nil); err != nil {
		t.Error(err)
	}
	if err := DahuaCmd([]string{"bogus"}); err == nil {
		t.Error("unknown subcommand accepted")
	}
	if err := DahuaCmd([]string{"init"}); err != nil {
		t.Errorf("usage path: %v", err)
	}
	if err := DahuaCmd([]string{"init", "ftp://x"}); err == nil {
		t.Error("bad host accepted")
	}
}
