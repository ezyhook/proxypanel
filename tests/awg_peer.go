// Local AWG peer for test_awg_import.py. HTTP and DNS listen only inside the userspace tunnel.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/miekg/dns"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	server, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	client, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	addr := netip.MustParseAddr("10.77.0.1")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1408)
	check(err)
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "test: "))
	defer dev.Close()
	check(dev.IpcSet(fmt.Sprintf(`private_key=%x
listen_port=0
jc=4
jmin=40
jmax=70
s1=52
s2=76
h1=1820461437
h2=512371092
h3=1137802413
h4=2063945151
public_key=%x
allowed_ip=10.77.0.2/32
`, server.Bytes(), client.PublicKey().Bytes())))
	check(dev.Up())
	udp, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(addr, 53))
	check(err)
	tcp, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(addr, 80))
	check(err)
	go http.Serve(tcp, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "awg-ok") }))
	cfg, err := dev.IpcGet()
	check(err)
	var port int
	for _, line := range strings.Split(cfg, "\n") {
		fmt.Sscanf(line, "listen_port=%d", &port)
	}
	fmt.Printf("%d %s %s\n", port, base64.StdEncoding.EncodeToString(client.Bytes()), base64.StdEncoding.EncodeToString(server.PublicKey().Bytes()))
	buf := make([]byte, 4096)
	for {
		n, src, err := udp.ReadFrom(buf)
		check(err)
		msg := new(dns.Msg)
		if msg.Unpack(buf[:n]) != nil || len(msg.Question) == 0 {
			continue
		}
		res := new(dns.Msg)
		res.SetReply(msg)
		a, _ := dns.NewRR(msg.Question[0].Name + " 60 IN A 10.77.0.1")
		res.Answer = []dns.RR{a}
		out, _ := res.Pack()
		_, err = udp.WriteTo(out, src)
		check(err)
	}
}
