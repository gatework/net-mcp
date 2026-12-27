package netdisco

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"time"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// PortState omits topology, arbitrary device fields and unrelated endpoints.
type PortState struct {
	Address      string  `json:"address"`
	Port         string  `json:"port"`
	IfIndex      *int64  `json:"if_index"`
	Admin        *string `json:"admin"`
	Oper         *string `json:"oper"`
	PVID         *int64  `json:"pvid"`
	Uplink       *bool   `json:"uplink"`
	LastDiscover *string `json:"last_discover"`
}

// ReadPort rechecks the device grant at the provider boundary.
func (s *Service) ReadPort(ctx context.Context, address netip.Addr, name string) (PortState, error) {
	a, err := s.scope(ctx)
	if err != nil || !a.permits(address) {
		return PortState{}, operator.ErrDenied
	}
	ref, err := sdk.NewPortRef(address, name)
	if err != nil {
		return PortState{}, operator.ErrArguments
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return PortState{}, ctx.Err()
	}
	d, err := s.reader.Devices.Get(ctx, address)
	if err != nil {
		return PortState{}, err
	}
	p, err := s.reader.Ports.Get(ctx, ref)
	if err != nil {
		return PortState{}, err
	}
	props, err := s.reader.Ports.Properties(ctx, ref)
	if err != nil && !sdk.IsNotFound(err) {
		return PortState{}, err
	}
	return PortState{Address: address.String(), Port: p.Port, IfIndex: props.IfIndex, Admin: p.UpAdmin, Oper: p.Up, PVID: p.PVID, Uplink: p.IsUplink, LastDiscover: d.LastDiscover}, nil
}

// Installation identifies an evidence source without persisting credentials.
func (s *Service) Installation() (environment, inventoryPath, source string) {
	return s.environment, s.inventory, fmt.Sprintf("%x", sha256.Sum256([]byte(s.endpoint+"\x00"+s.tenant)))
}

// PersonalAllows matches the read-only inventory selection.
func (s *Service) PersonalAllows(d device.Device) bool {
	return s.personal != nil && s.personal.Match(d)
}

// Close releases idle connections for every configured account.
func (s *Service) Close() {
	s.reader.CloseIdleConnections()
	if s.writer != nil {
		s.writer.CloseIdleConnections()
	}
	for c := range s.management.names {
		c.CloseIdleConnections()
	}
}

// DiscoveredAt is zero when the supplied timestamp has no reliable offset.
func (p PortState) DiscoveredAt() time.Time { return observedAt(p.LastDiscover) }
