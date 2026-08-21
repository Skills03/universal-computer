package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Skills03/universal-computer/internal/identity"
)

// shipState records a shipped machine so `c9 ship down`, restarts, and
// cleanup can find its tunnel process and remote agent.
type shipState struct {
	Target    string `json:"target"`
	Folder    string `json:"folder"`
	LPort     int    `json:"lport"`
	RPort     int    `json:"rport"`
	RMport    int    `json:"rmport"`
	RegPort   int    `json:"regport"`
	TunnelPID int    `json:"tunnel_pid"`
	ShipPID   int    `json:"ship_pid"`
}

func shipDir() string {
	return filepath.Join(identity.Home(), ".c9", "ships")
}

func shipFile(folder string) string {
	return filepath.Join(shipDir(), folder+".json")
}

func loadShipState(folder string) (*shipState, bool) {
	b, err := os.ReadFile(shipFile(folder))
	if err != nil {
		return nil, false
	}
	var st shipState
	if json.Unmarshal(b, &st) != nil {
		return nil, false
	}
	return &st, true
}

func saveShipState(st *shipState) error {
	if err := os.MkdirAll(shipDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(shipFile(st.Folder), b, 0o600)
}

func removeShipState(folder string) {
	os.Remove(shipFile(folder))
}

func listShipStates() []shipState {
	entries, err := os.ReadDir(shipDir())
	if err != nil {
		return nil
	}
	var out []shipState
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".json")
		if st, ok := loadShipState(name); ok {
			out = append(out, *st)
		}
	}
	return out
}

// killProcess terminates a local pid (the tunnel ssh child).
func killProcess(pid int) {
	if pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		p.Kill()
	}
}

// pidOnPort finds the process listening on a local port (best effort).
func pidOnPort(port int) int {
	out, err := exec.Command("netstat", "-ano", "-p", "tcp").Output()
	if err != nil {
		return 0
	}
	marker := ":" + strconv.Itoa(port)
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, marker) || !strings.Contains(line, "LISTENING") {
			continue
		}
		f := strings.Fields(line)
		if len(f) > 0 {
			if pid, err := strconv.Atoi(f[len(f)-1]); err == nil {
				return pid
			}
		}
	}
	return 0
}
