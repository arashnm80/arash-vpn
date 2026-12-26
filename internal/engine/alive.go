package engine

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/miekg/dns"
)

const (
	probeName   = "tunnel-check.arash-vpn.invalid"
	probeAnswer = "192.0.2.53"
	// An address that belongs to nobody. Windows sends it into the tunnel like
	// any other, where DNS questions are answered whatever server they are for.
	probeServer = "192.0.2.1:53"
)

// Alive tells whether traffic of this computer still enters the tunnel. It
// asks a question that only the tunnel can answer, and that needs neither the
// proxy nor the internet.
func Alive(ctx context.Context) error {
	q := new(dns.Msg)
	q.SetQuestion(probeName+".", dns.TypeA)
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second, Dialer: &net.Dialer{Timeout: 2 * time.Second}}
	m, _, err := c.ExchangeContext(ctx, q, probeServer)
	if err != nil {
		return err
	}
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.String() == probeAnswer {
			return nil
		}
	}
	return errors.New("the answer did not come from the tunnel")
}
