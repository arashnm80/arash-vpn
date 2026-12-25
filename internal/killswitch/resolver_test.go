package killswitch

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestResolverAnswersOnlyItsNames(t *testing.T) {
	asked := make(chan string, 10)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		asked <- q.Question[0].Name
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.1")
		m.Answer = []dns.RR{rr}
		w.WriteMsg(m)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()

	probe, _ := net.ListenPacket("udp", "127.0.0.1:0")
	address := probe.LocalAddr().String()
	probe.Close()
	r, err := startResolver(address, func() []netip.AddrPort {
		return []netip.AddrPort{netip.MustParseAddrPort(pc.LocalAddr().String())}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.SetNames([]string{"proxy.example", ".wild.example"})
	for name, want := range map[string]int{
		"proxy.example.": dns.RcodeSuccess, "PROXY.example.": dns.RcodeSuccess, "a.wild.example.": dns.RcodeSuccess,
		"wild.example.": dns.RcodeRefused, "sub.proxy.example.": dns.RcodeRefused, "other.example.": dns.RcodeRefused, "notproxy.example.": dns.RcodeRefused,
	} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		m, _, err := new(dns.Client).Exchange(q, address)
		if err != nil || m.Rcode != want {
			t.Errorf("%s: %v %v, want code %d", name, m, err, want)
		}
	}
	if len(asked) != 3 {
		t.Errorf("%d names were passed on, want 3", len(asked))
	}
}
