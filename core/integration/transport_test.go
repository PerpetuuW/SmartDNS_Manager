package coretest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestNativeEncryptedDNS(t *testing.T) {
	testNativeEncryptedDNS(t, "127.0.0.1")
}

func TestNativeIPv6EncryptedDNS(t *testing.T) {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	probe.Close()
	testNativeEncryptedDNS(t, "::1")
}

func testNativeEncryptedDNS(t *testing.T, host string) {
	binaryPath := os.Getenv("SMARTDNS_C11_BINARY")
	if binaryPath == "" {
		t.Skip("set SMARTDNS_C11_BINARY to test the C11 development executable")
	}
	binaryPath, _ = filepath.Abs(binaryPath)
	for _, protocol := range []string{"https", "tls", "quic", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			dir := t.TempDir()
			var h3Exchanges, h3Connections atomic.Int64
			reply := func(query *dns.Msg) *dns.Msg {
				answer := new(dns.Msg).SetReply(query)
				answer.Answer = []dns.RR{&dns.A{
					Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.5"),
				}}
				return answer
			}
			cert := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire, _ := io.ReadAll(r.Body)
				query := new(dns.Msg)
				if query.Unpack(wire) != nil {
					w.WriteHeader(400)
					return
				}
				answer := reply(query)
				w.Header().Set("Content-Type", "application/dns-message")
				if r.ProtoMajor == 3 {
					h3Exchanges.Add(1)
					switch query.Question[0].Name {
					case "bad-http.test.":
						w.WriteHeader(http.StatusBadGateway)
						return
					case "bad-mime.test.":
						w.Header().Set("Content-Type", "text/plain")
					case "broken-wire.test.":
						_, _ = w.Write([]byte{0, 0, 1})
						return
					case "missing.test.":
						answer.SetRcode(query, dns.RcodeNameError)
						answer.Answer = nil
					case "reset.test.":
						panic(http.ErrAbortHandler)
					case "timeout.test.":
						<-r.Context().Done()
						return
					}
				}
				wire, _ = answer.Pack()
				_, _ = w.Write(wire)
			}))
			cert.Listener.Close()
			listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			cert.Listener = listener
			cert.StartTLS()
			defer cert.Close()
			ca := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: cert.TLS.Certificates[0].Certificate[0],
			}), 0600); err != nil {
				t.Fatal(err)
			}
			transport := cert.TLS.Clone()
			endpoint := cert.URL + "/dns-query"
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			if protocol == "h3" {
				packet, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
				if err != nil {
					t.Fatal(err)
				}
				defer packet.Close()
				server := &http3.Server{TLSConfig: transport, Handler: cert.Config.Handler,
					ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
						h3Connections.Add(1)
						return ctx
					},
				}
				go server.Serve(packet)
				defer server.Close()
				endpoint = "h3://" + packet.LocalAddr().String() + "/dns-query"
			}
			if protocol == "tls" {
				// The cloned HTTPS fixture advertises HTTP, but this listener speaks DoT.
				transport.NextProtos = []string{"dot"}
				listener, err := tls.Listen("tcp", net.JoinHostPort(host, "0"), transport)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				server := &dns.Server{Listener: listener, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
					_ = w.WriteMsg(reply(q))
				})}
				go server.ActivateAndServe()
				defer server.Shutdown()
				endpoint = "tls://" + listener.Addr().String()
			}
			if protocol == "quic" {
				transport.NextProtos = []string{"doq"}
				listener, err := quic.ListenAddr(net.JoinHostPort(host, "0"), transport, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				endpoint = "quic://" + listener.Addr().String()
				go func() {
					for {
						conn, err := listener.Accept(ctx)
						if err != nil {
							return
						}
						go func(conn *quic.Conn) {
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
								if q.Unpack(wire) != nil || q.Id != 0 {
									return
								}
								wire, _ = reply(q).Pack()
								_ = binary.Write(stream, binary.BigEndian, uint16(len(wire)))
								_, _ = stream.Write(wire)
								stream.Close()
							}
						}(conn)
					}
				}()
			}
			if host == "127.0.0.1" {
				for _, primary := range []string{"tls", "https", "quic", "h3"} {
					t.Run("timeout-"+primary+"-to-"+protocol, func(t *testing.T) {
						var socket string
						if primary == "quic" || primary == "h3" {
							sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
							if err != nil {
								t.Fatal(err)
							}
							defer sink.Close()
							socket = sink.LocalAddr().String()
						} else {
							sink, err := net.Listen("tcp4", "127.0.0.1:0")
							if err != nil {
								t.Fatal(err)
							}
							defer sink.Close()
							socket = sink.Addr().String()
						}
						if primary == "https" || primary == "h3" {
							socket += "/dns-query"
						}
						addr, control := testResolver(t, "192.0.2.1 local.test\n",
							"upstream "+primary+"://"+socket+"\nfallback "+endpoint+"\nca_file "+ca+"\n")
						for _, name := range []string{"first.test.", "second.test."} {
							r, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), addr)
							if err != nil || len(r.Answer) != 1 || r.Answer[0].String() != name+"\t60\tIN\tA\t203.0.113.5" {
								t.Fatalf("%s: %v %v", name, r, err)
							}
						}
						if count := readNetwork(t, control)["reserve_priority_queries"]; count != float64(1) {
							t.Fatalf("expected second request to start at reserve, got %v", count)
						}
					})
				}
			}
			probe, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			address := probe.Addr().String()
			probe.Close()
			hosts := filepath.Join(dir, "active.hosts")
			config := filepath.Join(dir, "dns.conf")
			if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"query_log_enabled":true}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(hosts, []byte("1.1.1.1 local.test\n"), 0600); err != nil {
				t.Fatal(err)
			}
			upstreams := "upstream " + endpoint
			if protocol == "h3" && host == "::1" {
				upstreams = "upstream tls://[::1]:1\nfallback " + endpoint
			}
			content := fmt.Sprintf("listen %s\nhosts %s\n%s\nca_file %s\n", address, hosts, upstreams, ca)
			if err := os.WriteFile(config, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			// A fresh panel worker must initialize TLS independently of the DNS role.
			data := filepath.Join(dir, "panel")
			if output, err := exec.CommandContext(ctx, binaryPath, "init", "--data", data).CombinedOutput(); err != nil {
				t.Fatalf("panel init: %v %s", err, output)
			}
			payload, _ := json.Marshal(map[string]string{"action": "engine", "command": "test", "argument": endpoint})
			request := filepath.Join(dir, "request")
			if err := os.WriteFile(request, append([]byte("POST /api/action\n"), payload...), 0600); err != nil {
				t.Fatal(err)
			}
			worker := exec.CommandContext(ctx, binaryPath, "rpc-task", "--data", data, "--dns-config", config, "--request", request)
			worker.Env = append(os.Environ(), "SSL_CERT_FILE="+ca)
			output, err := worker.CombinedOutput()
			first, _, _ := bytes.Cut(output, []byte("\n"))
			var header struct {
				Status int `json:"status"`
			}
			if err != nil || json.Unmarshal(first, &header) != nil || header.Status != 200 {
				t.Fatalf("isolated %s panel probe: %v %s", protocol, err, output)
			}
			command := exec.CommandContext(ctx, binaryPath, "-c", config)
			command.Stderr = os.Stderr
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { command.Process.Signal(os.Interrupt); command.Wait() }()
			client := &dns.Client{Timeout: 500 * time.Millisecond}
			ready := false
			for i := 0; i < 30; i++ {
				r, _, err := client.Exchange(new(dns.Msg).SetQuestion("local.test.", dns.TypeA), address)
				if err == nil && len(r.Answer) == 1 {
					ready = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !ready {
				t.Fatal("C11 resolver did not start")
			}
			client.Timeout = 5 * time.Second
			answer, _, err := client.Exchange(new(dns.Msg).SetQuestion("remote.test.", dns.TypeA), address)
			if err != nil || answer == nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) != 1 ||
				answer.Answer[0].(*dns.A).A.String() != "203.0.113.5" {
				t.Fatalf("%s C11 upstream failed: %v, %v", protocol, answer, err)
			}
			for _, domain := range []string{"second.test.", "third.test."} {
				response, _, err := client.Exchange(new(dns.Msg).SetQuestion(domain, dns.TypeA), address)
				if err != nil || response == nil || len(response.Answer) != 1 {
					t.Fatalf("persistent %s exchange failed: %v, %v", protocol, response, err)
				}
			}
			var concurrent sync.WaitGroup
			connection, err := dns.DialTimeout("tcp", address, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			connection.SetDeadline(time.Now().Add(3 * time.Second))
			for _, name := range []string{"local.test.", "remote.test."} {
				if err := connection.WriteMsg(new(dns.Msg).SetQuestion(name, dns.TypeA)); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 2; i++ {
				answer, err := connection.ReadMsg()
				if err != nil || answer == nil || len(answer.Answer) != 1 {
					t.Fatalf("TCP pipeline: %v %v", answer, err)
				}
			}
			connection.Close()
			failures := make(chan error, 8)
			for i := 0; i < 8; i++ {
				concurrent.Add(1)
				go func(worker int) {
					defer concurrent.Done()
					dnsClient := &dns.Client{Timeout: 5 * time.Second}
					for j := 0; j < 10; j++ {
						q := new(dns.Msg).SetQuestion(fmt.Sprintf("load-%d-%d.test.", worker, j), dns.TypeA)
						response, _, err := dnsClient.Exchange(q, address)
						if err != nil || response == nil || len(response.Answer) != 1 {
							failures <- fmt.Errorf("concurrent %s: %v, %v", protocol, response, err)
							return
						}
					}
				}(i)
			}
			concurrent.Wait()
			close(failures)
			for failure := range failures {
				t.Error(failure)
			}

			if protocol == "h3" {
				if h3Exchanges.Load() < 80 || h3Connections.Load() >= h3Exchanges.Load()/2 {
					t.Fatalf("HTTP/3 connections weren't reused: %d connections for %d queries",
						h3Connections.Load(), h3Exchanges.Load())
				}
				cases := map[string]int{
					"missing.test.":     dns.RcodeNameError,
					"bad-http.test.":    dns.RcodeServerFailure,
					"bad-mime.test.":    dns.RcodeServerFailure,
					"broken-wire.test.": dns.RcodeServerFailure,
					"reset.test.":       dns.RcodeServerFailure,
					"timeout.test.":     dns.RcodeServerFailure,
				}
				for name, expected := range cases {
					r, _, err := client.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), address)
					if err != nil || r == nil || r.Rcode != expected {
						t.Fatalf("HTTP/3 %s: got %v, %v, want rcode %d", name, r, err, expected)
					}
					recovery := "recovered-after-" + name
					r, _, err = client.Exchange(new(dns.Msg).SetQuestion(recovery, dns.TypeA), address)
					if err != nil || r == nil || len(r.Answer) != 1 {
						t.Fatalf("HTTP/3 did not recover after %s: %v, %v", name, r, err)
					}
				}
			}

			httpTransport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", config+".sock")
			}}
			defer httpTransport.CloseIdleConnections()
			control := &http.Client{Transport: httpTransport, Timeout: 5 * time.Second}
			res, err := control.Get("http://localhost/snapshot?limit=50")
			if err != nil {
				t.Fatal(err)
			}
			var runtime struct {
				Total int
				Rows  []json.RawMessage
			}
			err = json.NewDecoder(res.Body).Decode(&runtime)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || runtime.Total < 2 || len(runtime.Rows) < 2 {
				t.Fatalf("native telemetry failed: %+v, %v", runtime, err)
			}
			res, err = control.Post("http://localhost/explain", "application/json", bytes.NewBufferString(
				`{"domain":"local.test","type":"A"}`))
			if err != nil {
				t.Fatal(err)
			}
			var explanation struct {
				Path       string
				Diagnostic bool
			}
			err = json.NewDecoder(res.Body).Decode(&explanation)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || explanation.Path != "hosts" || !explanation.Diagnostic {
				t.Fatalf("native explain failed: %+v, %v", explanation, err)
			}
			if protocol == "h3" || protocol == "quic" {
				content := "# smartdns-disable-local\n# smartdns-group routed.test quic-group\n" +
					"# smartdns-group-dns quic-group " + endpoint + "\n"
				if err := os.WriteFile(hosts, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
				res, err := control.Post("http://localhost/reload", "application/json", http.NoBody)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				var group struct {
					Path, Group, Upstream string
					Attempts              []struct{ Reused *bool }
				}
				for i := 0; i < 30; i++ {
					res, err := control.Post("http://localhost/explain", "application/json", bytes.NewBufferString(
						`{"domain":"routed.test","type":"A"}`))
					if err != nil {
						t.Fatal(err)
					}
					err = json.NewDecoder(res.Body).Decode(&group)
					res.Body.Close()
					if err != nil {
						t.Fatal(err)
					}
					if group.Group == "quic-group" {
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
				if group.Group != "quic-group" || group.Upstream != endpoint || group.Path != "group" || len(group.Attempts) != 1 || group.Attempts[0].Reused == nil {
					t.Fatalf("%s group route or transport telemetry missing: %+v", protocol, group)
				}
			}
		})
	}
}

func TestNativeHTTP3RejectsBadHandshake(t *testing.T) {
	binaryPath := nativeBinary(t)
	for _, test := range []string{"wrong-alpn", "wrong-name", "expired-certificate"} {
		t.Run(test, func(t *testing.T) {
			dir := t.TempDir()
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			certificate := &x509.Certificate{
				SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "HTTP/3 fixture"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			}
			if test == "wrong-name" {
				certificate.IPAddresses = []net.IP{net.ParseIP("127.0.0.2")}
			}
			if test == "expired-certificate" {
				certificate.NotAfter = now.Add(-time.Minute)
			}
			der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
			if err != nil {
				t.Fatal(err)
			}
			ca := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
				t.Fatal(err)
			}
			tlsConfig := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}
			packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			if test == "wrong-alpn" {
				tlsConfig.NextProtos = []string{"doq"}
				listener, err := quic.Listen(packet, tlsConfig, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
			} else {
				server := &http3.Server{TLSConfig: tlsConfig, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					t.Error("HTTP/3 request arrived despite invalid certificate")
					w.WriteHeader(http.StatusBadRequest)
				})}
				go server.Serve(packet)
				defer server.Close()
			}
			probe, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := probe.Addr().String()
			probe.Close()
			config := filepath.Join(dir, "dns.conf")
			endpoint := "h3://" + packet.LocalAddr().String() + "/dns-query"
			content := fmt.Sprintf("listen %s\nupstream %s\nca_file %s\n", address, endpoint, ca)
			if err := os.WriteFile(config, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			control, stop := launchNative(t, binaryPath, config)
			defer stop()
			client := &dns.Client{Timeout: 5 * time.Second}
			response, _, err := client.Exchange(new(dns.Msg).SetQuestion("invalid-handshake.test.", dns.TypeA), address)
			if err != nil || response == nil || response.Rcode != dns.RcodeServerFailure {
				t.Fatalf("expected SERVFAIL after invalid handshake; got %v, %v", response, err)
			}
			if test != "wrong-alpn" {
				r, err := control.Get("http://localhost/upstreams")
				if err != nil {
					t.Fatal(err)
				}
				defer r.Body.Close()
				body, err := io.ReadAll(r.Body)
				want := map[string]string{"expired-certificate": "X509=10 ", "wrong-name": "X509=64 "}[test]
				if err != nil || !bytes.Contains(body, []byte(want)) || !bytes.Contains(body, []byte("OpenSSL QUIC")) {
					t.Fatalf("missing QUIC verification reason %s: %s (%v)", want, body, err)
				}
			}
		})
	}
}
