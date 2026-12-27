package netdisco

import (
	"context"
	"net/netip"

	"github.com/gatework/netops/v2/operator"
)

// On a link, detail and peer_detail are the duplex values or the VLANs
// missing from the opposite end. Keep the upstream VLAN text intact.
type portIssue struct {
	Kind       string `json:"kind"`
	Device     string `json:"device"`
	Port       string `json:"port"`
	Detail     string `json:"detail"`
	PeerDevice string `json:"peer_device,omitempty"`
	PeerPort   string `json:"peer_port,omitempty"`
	PeerDetail string `json:"peer_detail,omitempty"`
}

func field(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func (s *Service) issues(ctx context.Context, a scope, args object) (object, error) {
	var target netip.Addr
	if raw := value(args, "device"); raw != "" {
		ip, err := a.target(raw)
		if err != nil {
			return nil, err
		}
		target = ip
	}
	p := newPage[portIssue](args)
	kind := value(args, "kind")
	add := func(r portIssue) bool {
		left, right := addr(r.Device), addr(r.PeerDevice)
		if !a.permits(left) || r.Port == "" {
			return true
		}
		if (kind == "vlan_mismatch" || kind == "duplex_mismatch") && (!a.permits(right) || r.PeerPort == "") {
			return true
		}
		if target.IsValid() && left != target && right != target {
			return true
		}
		r.Kind = kind
		return p.add(r)
	}
	if err := s.report(ctx, kind, add); err != nil {
		return nil, err
	}
	if p.Count == 0 {
		return observation(p), nil
	}
	first := p.Rows[0]
	if target.IsValid() && target != addr(first.Device) {
		return portObservation(p, first.PeerDevice, first.PeerPort), nil
	}
	return portObservation(p, first.Device, first.Port), nil
}

func (s *Service) report(ctx context.Context, kind string, add func(portIssue) bool) error {
	reports := s.reader.Reports
	switch kind {
	case "error_disabled":
		rows, err := reports.ErrorDisabledPorts(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if !add(portIssue{Device: r.IP, Port: r.Port, Detail: r.Reason}) {
				break
			}
		}
	case "stp_blocking":
		rows, err := reports.BlockingPorts(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if !add(portIssue{Device: r.IP, Port: r.Port, Detail: field(r.STP)}) {
				break
			}
		}
	case "duplex_mismatch":
		rows, err := reports.DuplexMismatches(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if !add(portIssue{Device: r.LeftIP, Port: r.LeftPort, Detail: field(r.LeftDuplex),
				PeerDevice: r.RightIP, PeerPort: r.RightPort, PeerDetail: field(r.RightDuplex)}) {
				break
			}
		}
	case "vlan_mismatch":
		rows, err := reports.VLANMismatches(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if !add(portIssue{Device: field(r.LeftIP), Port: field(r.LeftPort), Detail: r.OnlyLeftVLANs,
				PeerDevice: field(r.RightIP), PeerPort: field(r.RightPort), PeerDetail: r.OnlyRightVLANs}) {
				break
			}
		}
	default:
		return operator.ErrArguments
	}
	return nil
}
