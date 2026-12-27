package main

import (
	"strings"
	"sync"
)

// The wiring fixture models the one port in the synthetic assignment sheet.
type fixtureDevice struct {
	hostname                  string
	mu                        sync.Mutex
	wiring                    bool
	wireless, blocked, kicked bool
	baselineDir               string
	outputs                   map[string]string
}

func (d *fixtureDevice) respond(command string, mode *string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if body, ok := d.outputs[command]; ok {
		return body, true
	}
	if !d.wiring {
		return "", false
	}
	switch {
	case strings.HasPrefix(command, "checkpoint "):
		return "Done.", true
	case command == "configure terminal" && *mode == "":
		*mode = "(config)"
	case command == "interface Ethernet1/8" && *mode == "(config)":
		*mode = "(config-if)"
	case command == "end":
		*mode = ""
	case *mode == "(config-if)":
		switch command {
		case "switchport", "switchport mode access", "switchport access vlan 100", "no shutdown":
			key := "show running-config"
			// The fixture appends Ethernet1/8 as the last interface in the capture.
			if command == "no shutdown" {
				d.outputs[key] = strings.Replace(d.outputs[key], "interface Ethernet1/8\n  shutdown\n",
					"interface Ethernet1/8\n", 1)
			}
			d.outputs[key] += "  " + command + "\n"
		default:
			return "", false
		}
	default:
		return "", false
	}
	return "", true
}
