package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/url"
	"sync"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
)

// A relay generation is scoped to one transport. If it reconnects, callers
// discard existing peer sessions instead of continuing on an ambiguous route.
type relayDERPLink struct {
	c          *derphttp.Client
	local      [32]byte
	generation int // one Receive goroutine owns this field
	closeOnce  sync.Once
}

func openRelayDERP(ctx context.Context, address string, tlsConfig *tls.Config) (*relayDERPLink, error) {
	u, e := url.Parse(address)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Path != "/derp" || u.Fragment != "" || u.RawQuery != "" {
		return nil, errors.New("invalid trusted HTTPS relay endpoint")
	}
	if tlsConfig != nil && tlsConfig.InsecureSkipVerify {
		return nil, errors.New("relay TLS verification must be enabled")
	}
	priv := key.NewNode()
	c, e := derphttp.NewClient(priv, address, func(string, ...any) {}, netmon.NewStatic())
	if e != nil {
		return nil, e
	}
	c.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if tlsConfig != nil {
		c.TLSConfig = tlsConfig.Clone()
	}
	c.TLSConfig.NextProtos = []string{"http/1.1"}
	c.AppName = "tailcat-pq-chat"
	c.SetCanAckPings(true)
	if e = c.Connect(ctx); e != nil {
		c.Close()
		return nil, e
	}
	return &relayDERPLink{c: c, local: priv.Public().Raw32()}, nil
}
func (d *relayDERPLink) LocalKey() [32]byte { return d.local }
func (d *relayDERPLink) Send(ctx context.Context, peer [32]byte, data []byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if peer == [32]byte{} || len(data) < 56 || len(data) > 1080 {
		return errors.New("invalid relay stream packet")
	}
	return d.c.Send(key.NodePublicFromRaw32(mem.B(peer[:])), data)
}
func (d *relayDERPLink) Receive(ctx context.Context) ([32]byte, []byte, error) {
	for {
		if e := ctx.Err(); e != nil {
			return [32]byte{}, nil, e
		}
		msg, gen, e := d.c.RecvDetail()
		if e != nil {
			return [32]byte{}, nil, e
		}
		if d.generation != 0 && d.generation != gen {
			return [32]byte{}, nil, errors.New("relay connection changed")
		}
		d.generation = gen
		switch m := msg.(type) {
		case derp.ReceivedPacket:
			if len(m.Data) >= 56 && len(m.Data) <= 1080 {
				return m.Source.Raw32(), append([]byte(nil), m.Data...), nil
			}
		case derp.PingMessage:
			if e := d.c.SendPong([8]byte(m)); e != nil {
				return [32]byte{}, nil, e
			}
		}
	}
}
func (d *relayDERPLink) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() { _ = d.c.Close() })
	return nil
}

var _ io.Closer = (*relayDERPLink)(nil)
