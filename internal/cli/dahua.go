package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/cameronnewman/hikvision-tooling/internal/config"
	"github.com/cameronnewman/hikvision-tooling/internal/dahua"
)

// dahuaDevice is the subset of *dahua.Client the CLI uses; tests swap it.
type dahuaDevice interface {
	InitStatus(ctx context.Context) (int, error)
	Initialise(ctx context.Context, password string) error
	SerialNumber(ctx context.Context) (string, error)
	SetDHCP(ctx context.Context) error
}

var newDahua = func(baseURL, user, pw string, cfg *config.Config) dahuaDevice {
	return dahua.New(baseURL, user, pw, cfg.HTTPTimeout)
}

// DahuaCmd dispatches `sadp dahua <subcommand>`.
func DahuaCmd(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printDahuaUsage()
		return nil
	}
	switch args[0] {
	case "init":
		return dahuaInitCmd(args[1:])
	default:
		printDahuaUsage()
		return fmt.Errorf("unknown dahua subcommand: %s", args[0])
	}
}

func printDahuaUsage() {
	out("Usage: sadp dahua init [options] <HOST>")
	out("")
	out("Initialise a factory-fresh Dahua camera (factory address 192.168.1.108):")
	out("sets the admin password with the device's own encrypted DevInit flow,")
	out("logs in to prove it, and optionally switches it to DHCP.")
	out("")
	out("The password comes from HIKVISION_PASSWORD or --password-stdin, never a flag.")
	out("Dahua passwords are 8-32 characters with at least two character types.")
	out("")
	out("Examples:")
	out("  op read op://vault/item/password | sadp dahua init --password-stdin 192.168.1.108")
	out("  HIKVISION_PASSWORD=... sadp dahua init --dhcp 192.168.1.108")
}

func dahuaInitCmd(args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	fs := flag.NewFlagSet("dahua init", flag.ExitOnError)
	df := addDeviceFlags(fs, cfg)
	dhcp := fs.Bool("dhcp", false, "Switch the device to DHCP after initialising (its address changes)")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		printDahuaUsage()
		return nil
	}
	baseURL, err := normalizeISAPIHost(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("invalid host: %w", err)
	}
	pw, err := readPassword(*df.passwordStdin, cfg)
	if err != nil {
		return err
	}
	if err := dahua.CheckPassword(pw); err != nil {
		return err
	}
	cfg.HTTPTimeout = *df.timeout
	dev := newDahua(baseURL, *df.username, pw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 6**df.timeout)
	defer cancel()

	st, err := dev.InitStatus(ctx)
	if err != nil {
		return fmt.Errorf("read init status: %w", err)
	}
	if st == dahua.StatusInitialised {
		out("Already initialised")
	} else {
		if err := dev.Initialise(ctx, pw); err != nil && !errors.Is(err, dahua.ErrAlreadyInitialised) {
			return err
		}
		out("Initialised")
	}
	sn, err := dev.SerialNumber(ctx)
	if err != nil {
		return &ExitError{Code: 2, Err: fmt.Errorf("login check: %w", err)}
	}
	outf("Login OK: serial %s\n", sn)
	if *dhcp {
		if err := dev.SetDHCP(ctx); err != nil {
			return err
		}
		out("DHCP requested; the device moves to its DHCP address now")
	}
	return nil
}
