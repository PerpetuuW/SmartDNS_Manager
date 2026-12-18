// SPDX-License-Identifier: MIT
package coretest

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// Reset one response stream, then serve a valid DNS response on the same connection.
func TestDoQStreamReset(t *testing.T) {
	nativeBinary(t)
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var refused atomic.Int32
	var reused atomic.Bool
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go func(conn *quic.Conn) {
				reset := false
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					var length uint16
					if binary.Read(stream, binary.BigEndian, &length) != nil {
						return
					}
					wire := make([]byte, length)
					if _, err := io.ReadFull(stream, wire); err != nil {
						return
					}
					q := new(dns.Msg)
					if q.Unpack(wire) != nil || len(q.Question) != 1 {
						return
					}
					name := q.Question[0].Name
					if name == "reset.test." {
						refused.Add(1)
						reset = true
						stream.CancelWrite(3)
						continue
					}
					if reset && strings.HasPrefix(name, "after-") {
						reused.Store(true)
					}
					r := new(dns.Msg).SetReply(q)
					wire, err = r.Pack()
					if err != nil || binary.Write(stream, binary.BigEndian, uint16(len(wire))) != nil {
						return
					}
					if _, err := stream.Write(wire); err != nil {
						return
					}
					stream.Close()
				}
			}(conn)
		}
	}()
	addr, _ := testResolver(t, "192.0.2.1 local.test\n", "ca_file "+ca+"\nupstream quic://"+listener.Addr().String()+"\n")
	client := dns.Client{Timeout: 3 * time.Second}
	ask := func(name string, code int) {
		t.Helper()
		r, _, err := client.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), addr)
		if err != nil || r.Rcode != code {
			t.Fatalf("%s: %v %v", name, r, err)
		}
	}
	ask("reset.test.", dns.RcodeServerFailure)
	for i := 0; i < 24 && !reused.Load(); i++ {
		ask(fmt.Sprintf("after-%d.test.", i), dns.RcodeSuccess)
	}
	if refused.Load() != 1 || !reused.Load() {
		t.Fatalf("reset requests=%d reused=%v", refused.Load(), reused.Load())
	}
}
