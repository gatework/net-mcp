package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// This fixture models the NTP remediation of one isolated Comware switch.
func (d *fixtureDevice) baselineDialog(terminal io.ReadWriter) {
	const hostname = "LAB1-10-SW01"
	prompt := "<" + hostname + ">"
	fmt.Fprint(terminal, "\r\n", prompt)
	scanner := bufio.NewScanner(terminal)
	for scanner.Scan() {
		command := strings.TrimSpace(scanner.Text())
		fmt.Fprintf(os.Stderr, "received %q\n", command)
		fmt.Fprintf(terminal, "%s\r\n", command)
		if command == "quit" {
			return
		}
		body := ""
		switch command {
		case "", "screen-length disable":
		case "system-view":
			prompt = "[" + hostname + "]"
		case "return":
			prompt = "<" + hostname + ">"
		default:
			body = d.baselineReply(command, prompt[0] == '[')
		}
		if body != "" {
			fmt.Fprint(terminal, strings.ReplaceAll(strings.TrimRight(body, "\n"), "\n", "\r\n"), "\r\n")
		}
		fmt.Fprint(terminal, prompt)
	}
}

func (d *fixtureDevice) baselineReply(command string, configMode bool) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(d.baselineDir, name))
		if err != nil {
			panic(err)
		}
		return string(data)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(d.baselineDir, name), []byte(body), 0600); err != nil {
			panic(err)
		}
	}
	const add = "ntp-service unicast-server 198.51.100.50"
	switch command {
	case "display version":
		return "H3C Comware Software, Version 7.1.070, Release 6351P06"
	case "display current-configuration":
		return read("running.txt")
	case "display saved-configuration":
		return read("startup.txt")
	case "display ntp-service status":
		return read("clock.txt")
	case add:
		if configMode {
			write("running.txt", strings.Replace(read("running.txt"), " ntp-service enable\n", " ntp-service enable\n "+add+"\n", 1))
			write("clock.txt", "Clock status: synchronized\nReference clock ID: 198.51.100.50\n")
			return ""
		}
	case "save force":
		write("startup.txt", read("running.txt"))
		return "Saved the current configuration to mainboard device successfully."
	}
	return "% Unrecognized command found at '^' position."
}
