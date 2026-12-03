package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

const fixtureStation = "0200-5e10-0001"

func (d *fixtureDevice) wirelessDialog(terminal io.ReadWriter) {
	prompt := "<AC-1>"
	fmt.Fprint(terminal, "\r\n", prompt)
	scanner := bufio.NewScanner(terminal)
	for scanner.Scan() {
		command := strings.TrimSpace(scanner.Text())
		fmt.Fprintf(os.Stderr, "received %q\n", command)
		fmt.Fprintf(terminal, "%s\r\n", command)
		if command == "quit" {
			return
		}
		body := d.wirelessReply(command, &prompt)
		if body != "" {
			fmt.Fprint(terminal, strings.ReplaceAll(body, "\n", "\r\n"), "\r\n")
		}
		fmt.Fprint(terminal, prompt)
	}
}

func (d *fixtureDevice) wirelessReply(command string, prompt *string) string {
	d.mu.Lock()
	defer d.mu.Unlock()

	switch command {
	case "", "screen-length disable":
		return ""
	case "display version":
		return "H3C Comware Software, Version 7.1\nH3C WX3520H uptime is 1 week"
	case "display wlan blacklist static":
		if d.blocked {
			return "Total entries: 1\n" + fixtureStation + " permanent"
		}
		return "Total entries: 0"
	case "system-view":
		*prompt = "[AC-1]"
		return "System View: return to User View with Ctrl+Z."
	case "return":
		*prompt = "<AC-1>"
		return ""
	case "wlan static-blacklist mac-address " + fixtureStation, "undo wlan static-blacklist mac-address " + fixtureStation:
		if *prompt == "[AC-1]" {
			d.blocked = !strings.HasPrefix(command, "undo ")
			return ""
		}
	case "reset wlan client mac-address " + fixtureStation:
		d.kicked = true
		return ""
	case "save force":
		return "Saved the current configuration to mainboard device successfully."
	case "display wlan client mac-address " + fixtureStation + " verbose", "display wlan client ap AP-1F-01 radio 1 verbose":
		if d.kicked {
			return "Total number of clients: 0"
		}
		return "Total number of clients: 1\n MAC address: " + fixtureStation + "\n Username: alice\n IPv4 address: 192.0.2.10\n AP name: AP-1F-01\n Radio ID: 1\n Online time: 0days 1hours 33minutes 43seconds"
	case "display dot1x connection user-mac " + fixtureStation:
		command = "display dot1x connection"
	case "display mac-authentication connection user-mac " + fixtureStation:
		return "Total connections: 0"
	case "display wlan mobility roam-track mac-address " + fixtureStation:
		return "Total entries: 0"
	}
	if reply, ok := d.outputs[command]; ok {
		reply = strings.TrimPrefix(reply, command+"\n")
		reply = strings.TrimSuffix(strings.TrimSpace(reply), "<AC-1>")
		return strings.TrimSpace(reply)
	}
	return "% Unrecognized command found at '^' position."
}
