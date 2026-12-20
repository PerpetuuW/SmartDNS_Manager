package coretest

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"github.com/miekg/dns"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBootstrapTCPWhenUDPDoesNotRespond(t *testing.T) {
	binary := nativeBinary(t)
	dir := t.TempDir()
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(wire) != nil {
			w.WriteHeader(400)
			return
		}
		a := new(dns.Msg).SetReply(q)
		a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.9")}}
		wire, _ = a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer https.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	// UDP socket deliberately never responds; TCP serves an out-of-order alias chain.
	var calls atomic.Int64
	server := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		calls.Add(1)
		a := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			a.Answer = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: "terminal.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("127.0.0.1")},
				&dns.CNAME{Hdr: dns.RR_Header{Name: "alias.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 5}, Target: "terminal.example."},
				&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30}, Target: "alias.example."},
			}
		}
		w.WriteMsg(a)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := port.Addr().String()
	port.Close()
	hosts := filepath.Join(dir, "hosts")
	conf := filepath.Join(dir, "dns.conf")
	ca := filepath.Join(dir, "ca.pem")
	os.WriteFile(hosts, []byte("1.1.1.1 local.test\n"), 0600)
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.TLS.Certificates[0].Certificate[0]}), 0600)
	endpoint := strings.Replace(https.URL, "127.0.0.1", "example.com", 1) + "/dns-query"
	os.WriteFile(conf, []byte(fmt.Sprintf("listen %s\nhosts %s\nupstream %s\nbootstrap %s\nca_file %s\n", address, hosts, endpoint, listener.Addr(), ca)), 0600)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var log bytes.Buffer
	command := exec.CommandContext(ctx, binary, "-c", conf)
	command.Stderr = &log
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { command.Process.Signal(os.Interrupt); command.Wait() }()
	client := &dns.Client{Timeout: 200 * time.Millisecond}
	for i := 0; i < 50; i++ {
		r, _, e := client.Exchange(new(dns.Msg).SetQuestion("local.test.", dns.TypeA), address)
		if e == nil && len(r.Answer) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	client.Timeout = 8 * time.Second
	r, _, err := client.Exchange(new(dns.Msg).SetQuestion("tcp-bootstrap.test.", dns.TypeA), address)
	if err != nil || r == nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || calls.Load() == 0 {
		t.Fatalf("TCP bootstrap: %v %v calls=%d log=%s", r, err, calls.Load(), log.String())
	}
}

func TestNTPBootstrapDeadline(t *testing.T) {
	conf := "ntp_bootstrap time.deadline.test\nupstream tls://127.0.0.1:1\n"
	for i := 0; i < 5; i++ {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		conf += "bootstrap " + udp.LocalAddr().String() + "\n"
	}
	addr, _ := testResolver(t, "192.0.2.1 local.test\n", conf)
	client := dns.Client{Timeout: 6 * time.Second}
	response, elapsed, err := client.Exchange(new(dns.Msg).SetQuestion("time.deadline.test.", dns.TypeA), addr)
	if err != nil || response.Rcode != dns.RcodeServerFailure || elapsed > 3500*time.Millisecond {
		t.Fatalf("exhausted bootstrap list: elapsed=%v reply=%v err=%v", elapsed, response, err)
	}
	t.Logf("five silent bootstrap addresses: client received SERVFAIL in %v", elapsed)
}
