// Command stoneos serves a synthetic StoneOS, NX-OS or H3C wireless fixture on loopback SSH.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// The Fabric acceptance lab can disconnect exactly one synthetic CDP read.
var disconnectCDP atomic.Bool

func main() {
	responses, err := loadOutputs(os.Args[1:])
	if err != nil {
		panic(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		panic(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if c.User() != "fixture" || string(pass) != "fixture" {
			return nil, fmt.Errorf("unexpected fixture credentials")
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	address := netip.MustParseAddrPort("127.0.0.1:0")
	if configured := os.Getenv("NET_MCP_FIXTURE_LISTEN"); configured != "" {
		address, err = netip.ParseAddrPort(configured)
		if err != nil || !address.Addr().IsLoopback() {
			panic("fixture listener requires a loopback address")
		}
	}
	listener, err := net.Listen("tcp", address.String())
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s %s", listener.Addr(), ssh.MarshalAuthorizedKey(signer.PublicKey()))
	device := &fixtureDevice{outputs: responses, wiring: len(os.Args) == 3 && os.Args[1] == "--nxos-wiring",
		wireless: len(os.Args) == 3 && os.Args[1] == "--wireless"}
	device.hostname = "LAB"
	disconnectCDP.Store(device.wiring && os.Getenv("FIXTURE_DISCONNECT_CDP_ONCE") == "1")
	if len(os.Args) == 3 && os.Args[1] == "--nxos" {
		device.hostname = "LAB-EDGE"
	}
	if len(os.Args) == 3 && os.Args[1] == "--baseline" {
		device.baselineDir = os.Args[2]
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go serve(conn, config, device)
	}
}

func loadOutputs(args []string) (map[string]string, error) {
	if len(args) == 2 && args[0] == "--baseline" {
		return nil, nil
	}
	if len(args) == 1 {
		raw, err := os.ReadFile(args[0])
		return map[string]string{
			"show version":               "Hillstone Networks StoneOS software, SG-6000",
			"show configuration running": strings.TrimPrefix(string(raw), "show configuration\n") + "end",
			"show policy":                "rule id 21 hit count 0\nrule id 22 hit count 8\nrule id 23 hit count 1",
		}, err
	}
	if len(args) != 2 || (args[0] != "--nxos" && args[0] != "--nxos-wiring" && args[0] != "--wireless") {
		return nil, fmt.Errorf("usage: stoneos CONFIG | (--nxos | --nxos-wiring | --wireless) CAPTURE_DIR | --baseline STATE_DIR")
	}
	outputs := map[string]string{"show version": "Cisco Nexus Operating System (NX-OS) Software, Version 10.4(2)"}
	files, err := filepath.Glob(filepath.Join(args[1], "*.json"))
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("no command recordings in %s", args[1])
	}
	for _, file := range files {
		var record struct{ Command string }
		meta, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(meta, &record); err != nil {
			return nil, err
		}
		body, err := os.ReadFile(strings.TrimSuffix(file, ".json") + ".txt")
		if err != nil {
			return nil, err
		}
		outputs[record.Command] = string(body)
	}
	return outputs, nil
}

func serve(raw net.Conn, config *ssh.ServerConfig, device *fixtureDevice) {
	defer raw.Close()
	conn, sessions, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for session := range sessions {
		if session.ChannelType() != "session" {
			_ = session.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, requests, err := session.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for request := range requests {
				accepted := request.Type == "pty-req" || request.Type == "shell"
				_ = request.Reply(accepted, nil)
				if request.Type == "shell" {
					dialog(ch, device)
					return
				}
			}
		}()
	}
}

func dialog(terminal io.ReadWriter, device *fixtureDevice) {
	if device.baselineDir != "" {
		device.baselineDialog(terminal)
		return
	}
	if device.wireless {
		device.wirelessDialog(terminal)
		return
	}
	mode := ""
	scanner := bufio.NewScanner(terminal)
	fmt.Fprint(terminal, device.hostname+"# ")
	for scanner.Scan() {
		command := strings.TrimSpace(scanner.Text())
		fmt.Fprintf(os.Stderr, "received %q\n", command)
		if command == "show cdp neighbors detail" && disconnectCDP.CompareAndSwap(true, false) {
			return
		}
		fmt.Fprintf(terminal, "%s\r\n", command)
		switch command {
		case "", "terminal length 0", "terminal width 511":
		case "quit":
			return
		case "exit":
			if mode == "" {
				return
			}
			mode = "(config)"
		default:
			if text, ok := device.respond(command, &mode); ok {
				fmt.Fprint(terminal, strings.ReplaceAll(strings.TrimRight(text, "\n"), "\n", "\r\n"), "\r\n")
			} else if device.wiring {
				fmt.Fprint(terminal, "% Invalid command at '^' marker\r\n")
			} else {
				fmt.Fprint(terminal, "Unknown command\r\n")
			}
		}
		fmt.Fprintf(terminal, "%s%s# ", device.hostname, mode)
	}
}
