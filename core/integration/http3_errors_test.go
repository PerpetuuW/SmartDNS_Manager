// SPDX-License-Identifier: MIT
package coretest

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Count connections and HTTP requests at the upstream, including retries.
func TestHTTP3ErrorConnections(t *testing.T) {
	nativeBinary(t)
	for _, status := range []int{200, 403, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			cert := httptest.NewTLSServer(nil)
			defer cert.Close()
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			var connections, requests atomic.Int64
			type rejectedKey struct{}
			var recovered atomic.Bool
			srv := http3.Server{TLSConfig: &tls.Config{Certificates: cert.TLS.Certificates},
				ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
					connections.Add(1)
					return context.WithValue(ctx, rejectedKey{}, new(atomic.Bool))
				},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					data, _ := io.ReadAll(r.Body)
					q := new(dns.Msg)
					if err := q.Unpack(data); err != nil || len(q.Question) != 1 {
						http.Error(w, "bad query", 400)
						return
					}
					if strings.HasPrefix(q.Question[0].Name, "measure-") {
						requests.Add(1)
						if status != 200 {
							r.Context().Value(rejectedKey{}).(*atomic.Bool).Store(true)
							http.Error(w, "upstream error", status)
							return
						}
					}
					if strings.HasPrefix(q.Question[0].Name, "after-error-") && r.Context().Value(rejectedKey{}).(*atomic.Bool).Load() {
						recovered.Store(true)
					}
					reply := new(dns.Msg).SetReply(q)
					reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 42)}}
					data, _ = reply.Pack()
					w.Header().Set("Content-Type", "application/dns-message")
					w.Write(data)
				})}
			go srv.Serve(pc)
			defer srv.Close()
			addr, _ := testResolver(t, "192.0.2.1 local.test\n", "ca_file "+ca+"\nupstream h3://"+pc.LocalAddr().String()+"/dns-query\n")
			client := dns.Client{Timeout: 4 * time.Second}
			ask := func(name string, want int) {
				r, _, err := client.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), addr)
				if err != nil || r.Rcode != want {
					t.Fatalf("%s: %v %v", name, r, err)
				}
			}
			ask("warm.test.", dns.RcodeSuccess)
			before := connections.Load()
			want := dns.RcodeSuccess
			if status != 200 {
				want = dns.RcodeServerFailure
			}
			for i := 0; i < 12; i++ {
				ask(fmt.Sprintf("measure-%d.test.", i), want)
			}
			t.Logf("12 client queries: %d HTTP requests for those names, %d additional QUIC connections", requests.Load(), connections.Load()-before)
			if requests.Load() != 12 {
				t.Fatalf("duplicate or missing HTTP requests: %d", requests.Load())
			}
			if status != 200 {
				// Workers own separate connections. Observe a good response on a
				// connection which actually returned an error during this batch.
				for i := 0; i < 12 && !recovered.Load(); i++ {
					ask(fmt.Sprintf("after-error-%d.test.", i), dns.RcodeSuccess)
				}
				if !recovered.Load() {
					t.Fatal("no successful query reused a rejected stream's connection")
				}
			}
		})
	}
}
