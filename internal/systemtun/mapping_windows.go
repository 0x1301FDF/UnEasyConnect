package systemtun

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed nrpt.ps1
var nrptScript string

var mappingSequence atomic.Uint64

// Keep gateway-supplied names out of PowerShell source and the command line.
func nrpt(action, marker, server string, domains []string) error {
	data, err := json.Marshal(struct {
		Action, Marker, Server string
		Domains                []string
	}{action, marker, server, domains})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", nrptScript)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Windows mapping DNS %s: %w: %s", action, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ConfigureMappingDNS(_ string, address netip.AddrPort, domains []string, _ Plan) (func() error, error) {
	if !address.Addr().IsLoopback() || address.Port() != 53 || len(domains) == 0 {
		return nil, errors.New("invalid Windows mapping DNS configuration")
	}
	marker := fmt.Sprintf("UnEasyConnect-Hosts-%d-%d", os.Getpid(), mappingSequence.Add(1))
	cleanup := func() error { return nrpt("remove", marker, "", nil) }
	if err := nrpt("install", marker, address.Addr().String(), domains); err != nil {
		return nil, errors.Join(err, cleanup())
	}
	return cleanup, nil
}
