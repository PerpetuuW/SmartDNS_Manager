package coretest

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestPeerClose(t *testing.T) {
	for _, proto := range []string{"tls", "quic", "h3"} {
		for _, mode := range []string{"once", "always", "error"} {
			if proto == "tls" && mode == "error" {
				continue
			}
			t.Run(proto+"/"+mode, func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cert := httptest.NewTLSServer(nil)
				defer cert.Close()
				conf := cert.TLS.Clone()
				ca := filepath.Join(t.TempDir(), "ca.pem")
				if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}), 0600); err != nil {
					t.Fatal(err)
				}
				var hits atomic.Int32
				// Close after receiving the query. Only the "once" fixture recovers.
				respond := func(b []byte) []byte {
					q := new(dns.Msg)
					if q.Unpack(b) != nil || len(q.Question) != 1 {
						t.Error("bad request")
						return nil
					}
					if hits.Add(1) == 1 || mode != "once" {
						return nil
					}
					a := new(dns.Msg).SetReply(q)
					a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
					data, _ := a.Pack()
					return data
				}
				framed := func(c io.ReadWriter) bool {
					var n uint16
					if binary.Read(c, binary.BigEndian, &n) != nil {
						return false
					}
					b := make([]byte, n)
					if _, err := io.ReadFull(c, b); err != nil {
						return false
					}
					data := respond(b)
					if data == nil {
						return false
					}
					binary.Write(c, binary.BigEndian, uint16(len(data)))
					c.Write(data)
					return true
				}
				var endpoint string
				code := quic.ApplicationErrorCode(0)
				if proto == "h3" {
					code = 0x100
				}
				if mode == "error" {
					code++
				}
				switch proto {
				case "tls":
					conf.NextProtos = []string{"dot"}
					l, err := tls.Listen("tcp", "127.0.0.1:0", conf)
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
					endpoint = "tls://" + l.Addr().String()
					go func() {
						for {
							c, err := l.Accept()
							if err != nil {
								return
							}
							go func() { defer c.Close(); framed(c) }()
						}
					}()
				case "quic":
					conf.NextProtos = []string{"doq"}
					l, err := quic.ListenAddr("127.0.0.1:0", conf, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
					endpoint = "quic://" + l.Addr().String()
					go func() {
						for {
							c, err := l.Accept(ctx)
							if err != nil {
								return
							}
							go func() {
								st, err := c.AcceptStream(ctx)
								if err != nil {
									return
								}
								if framed(st) {
									st.Close()
									time.Sleep(15 * time.Millisecond)
								}
								c.CloseWithError(code, "")
							}()
						}
					}()
				case "h3":
					l, err := net.ListenPacket("udp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
					endpoint = "h3://" + l.LocalAddr().String() + "/dns-query"
					type key struct{}
					h := &http3.Server{TLSConfig: conf, ConnContext: func(ctx context.Context, c *quic.Conn) context.Context { return context.WithValue(ctx, key{}, c) },
						Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							c := r.Context().Value(key{}).(*quic.Conn)
							b, _ := io.ReadAll(r.Body)
							data := respond(b)
							if data == nil {
								c.CloseWithError(code, "")
								return
							}
							w.Header().Set("Content-Type", "application/dns-message")
							w.Write(data)
							time.AfterFunc(15*time.Millisecond, func() { c.CloseWithError(code, "") })
						})}
					go h.Serve(l)
					defer h.Close()
				}
				addr, control := testResolver(t, "", "ca_file "+ca+"\nupstream "+endpoint+"\n")
				until := time.Now().Add(7 * time.Second)
				for {
					res, err := control.Get("http://localhost/snapshot?summary=1")
					if err != nil {
						t.Fatal(err)
					}
					var snap struct {
						Upstreams []struct {
							State    string
							Failures int
						}
					}
					err = json.NewDecoder(res.Body).Decode(&snap)
					res.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					if len(snap.Upstreams) == 1 && snap.Upstreams[0].State != "unknown" {
						s := snap.Upstreams[0]
						want := int32(2)
						if mode == "error" {
							want = 1
						}
						if (s.State == "up") != (mode == "once") || hits.Load() != want || (mode == "once" && s.Failures != 0) {
							t.Fatalf("requests=%d health=%+v", hits.Load(), s)
						}
						break
					}
					if time.Now().After(until) {
						t.Fatal("no probe")
					}
					time.Sleep(50 * time.Millisecond)
				}
				if mode != "once" {
					return
				}
				for i := 0; i < 10; i++ {
					time.Sleep(45 * time.Millisecond)
					q := new(dns.Msg).SetQuestion(fmt.Sprintf("idle%d.test.", i), dns.TypeA)
					a, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(q, addr)
					if err != nil || a.Rcode != 0 || len(a.Answer) != 1 {
						t.Fatalf("after idle %d %v %v", i, a, err)
					}
				}
			})
		}
	}
}
