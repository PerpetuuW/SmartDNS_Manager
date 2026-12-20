package coretest

import (
	"crypto/tls"
	"encoding/json"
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
)

func TestProfileRetryBudget(t *testing.T) {
	binary := nativeBinary(t)
	for _, tc := range []struct {
		test                    string
		typ                     uint16
		primary, attempts, code int
		network                 string
	}{
		{"formerr", dns.TypeA, 2, 3, dns.RcodeSuccess, "udp"},
		{"formerr-all", dns.TypeA, 2, 8, dns.RcodeFormatError, "tcp"},
		{"negative", dns.TypePTR, 2, 1, dns.RcodeNameError, "udp"},
		{"refused", dns.TypePTR, 2, 3, dns.RcodeRefused, "tcp"},
		{"servfail", dns.TypeA, 2, 8, dns.RcodeServerFailure, "udp"},
		{"servfail", dns.TypePTR, 2, 3, dns.RcodeServerFailure, "udp"},
		{"reserve", dns.TypePTR, 4, 3, dns.RcodeSuccess, "udp"},
		{"reserve", dns.TypeA, 2, 3, dns.RcodeSuccess, "tcp"},
		{"silent", dns.TypePTR, 2, 3, dns.RcodeServerFailure, "udp"},
		{"silent", dns.TypeA, 2, 8, dns.RcodeServerFailure, "tcp"},
	} {
		t.Run(tc.test+"-"+dns.TypeToString[tc.typ], func(t *testing.T) {
			var hits [8]atomic.Int32
			name := "budget.test."
			if tc.typ == dns.TypePTR {
				name = "8.2.0.192.in-addr.arpa."
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				packet, _ := io.ReadAll(r.Body)
				q := new(dns.Msg)
				var i int
				if q.Unpack(packet) != nil || len(q.Question) != 1 {
					t.Error("bad question")
					return
				}
				if _, err := fmt.Sscanf(r.URL.Path, "/dns/%d", &i); err != nil || i < 0 || i >= len(hits) {
					t.Error("bad server")
					return
				}
				reply := new(dns.Msg).SetReply(q)
				if q.Question[0].Name == name {
					hits[i].Add(1)
					if tc.test == "silent" || (tc.test == "reserve" && i < tc.primary) {
						select {
						case <-r.Context().Done():
						case <-time.After(5 * time.Second):
						}
						return
					}
					reply.SetRcode(q, tc.code)
					if tc.test == "formerr" && i < tc.primary {
						if i == 0 {
							reply.SetRcode(q, dns.RcodeRefused)
						} else {
							reply.SetRcode(q, dns.RcodeFormatError)
						}
					} else if tc.code == dns.RcodeSuccess {
						h := dns.RR_Header{Name: name, Rrtype: tc.typ, Class: dns.ClassINET, Ttl: 60}
						if tc.typ == dns.TypePTR {
							reply.Answer = []dns.RR{&dns.PTR{Hdr: h, Ptr: "ok.test."}}
						} else {
							reply.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(192, 0, 2, 8)}}
						}
					}
				}
				wire, err := reply.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(wire)
			}))
			defer srv.Close()
			dir := t.TempDir()
			put := func(n, v string) string {
				path := filepath.Join(dir, n)
				if err := os.WriteFile(path, []byte(v), 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			port, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := port.Addr().String()
			port.Close()
			put("config.json", `{"query_log_enabled":true}`)
			ca := put("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
			config := fmt.Sprintf("listen %s\nhosts %s\nca_file %s\n", address, put("hosts", "192.0.2.9 local.test\n"), ca)
			for i := range hits {
				pool := "upstream"
				if i >= tc.primary {
					pool = "fallback"
				}
				config += fmt.Sprintf("%s %s/dns/%d\n", pool, srv.URL, i)
			}
			control, stop := launchNative(t, binary, put("dns.conf", config))
			defer stop()
			client := &dns.Client{Net: tc.network, Timeout: 10 * time.Second}
			q := new(dns.Msg).SetQuestion(name, tc.typ)
			reply, elapsed, err := client.Exchange(q, address)
			count := 0
			for i := range hits {
				if hits[i].Load() > 1 {
					t.Fatalf("duplicate attempt at server %d", i)
				}
				count += int(hits[i].Load())
			}
			t.Logf("%s %v, %d exchanges", tc.network, elapsed, count)
			limit := 3 * time.Second
			if tc.typ == dns.TypePTR {
				limit = 1500 * time.Millisecond
			}
			if err != nil || reply.Rcode != tc.code || count != tc.attempts || elapsed > limit+100*time.Millisecond {
				t.Fatalf("want rcode %d in %d attempts within %v, got %v (%v)", tc.code, tc.attempts, limit, reply, err)
			}
			if tc.code == dns.RcodeSuccess {
				if len(reply.Answer) != 1 || hits[tc.primary].Load() != 1 {
					t.Fatalf("missing reserve answer: %v", reply)
				}
				if tc.typ == dns.TypePTR && reply.Answer[0].(*dns.PTR).Ptr != "ok.test." {
					t.Fatal("wrong PTR")
				}
				if tc.typ == dns.TypeA && reply.Answer[0].(*dns.A).A.String() != "192.0.2.8" {
					t.Fatal("wrong A")
				}
			}
			res, err := control.Get("http://localhost/journal")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			var journal []struct {
				Path     string
				Attempts []json.RawMessage
			}
			if err := json.NewDecoder(res.Body).Decode(&journal); err != nil {
				t.Fatal(err)
			}
			if len(journal) != 1 || len(journal[0].Attempts) != count || (tc.code == dns.RcodeSuccess && journal[0].Path != "fallback") {
				t.Fatalf("journal disagrees with wire: %+v", journal)
			}
			if tc.test == "formerr" && !strings.Contains(string(journal[0].Attempts[1]), "FORMERR") {
				t.Fatal("FORMERR missing from trace")
			}
			if tc.code == dns.RcodeServerFailure && tc.typ == dns.TypePTR {
				q.Id++
				client.Net = "tcp"
				again, wait, err := client.Exchange(q, address)
				if err != nil || again.Id != q.Id || again.Rcode != dns.RcodeServerFailure || wait > 500*time.Millisecond {
					t.Fatalf("repeated PTR: %v, %v, %v", again, wait, err)
				}
				for i := range hits {
					count -= int(hits[i].Load())
				}
				if count != 0 {
					t.Fatal("repeated PTR made another upstream request")
				}
				t.Logf("repeat over TCP in %v, no new exchanges", wait)
				res, err := control.Get("http://localhost/runtime?summary=1")
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				var stats struct {
					Errors int
					Counts map[string]int `json:"error_counts"`
					Cached int            `json:"cached_ptr_errors"`
				}
				if err := json.NewDecoder(res.Body).Decode(&stats); err != nil {
					t.Fatal(err)
				}
				if stats.Errors != 2 || stats.Cached != 1 || len(stats.Counts) != 3 || stats.Counts["ptr"] != 2 || stats.Counts["dns_ai"]+stats.Counts["other"] != 0 {
					t.Fatalf("wrong failure breakdown: %+v", stats)
				}
			}
		})
	}
}

func TestNamedProfiles(t *testing.T) {
	binary := nativeBinary(t)
	var fallback, leaks, primary, spareProbes atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(wire) != nil || len(q.Question) != 1 {
			t.Error("bad question")
			return
		}
		answer := new(dns.Msg).SetReply(q)
		name := q.Question[0].Name
		last := byte(1)
		if name == "example.com." {
			if r.URL.Path == "/backup" {
				spareProbes.Add(1)
			}
		} else {
			switch r.URL.Path {
			case "/main":
				primary.Add(1)
				if name == "bogus.media.test." {
					answer.SetRcode(q, dns.RcodeServerFailure)
					answer.SetEdns0(1232, true)
					answer.IsEdns0().Option = append(answer.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: 6})
				} else if name == "missing.media.test." {
					answer.SetRcode(q, dns.RcodeNameError)
				} else {
					answer.SetRcode(q, dns.RcodeRefused)
				}
			case "/backup":
				fallback.Add(1)
				last = 2
				if name == "broken.media.test." {
					answer.SetRcode(q, dns.RcodeRefused)
				}
			case "/global":
				if name != "outside.test." {
					leaks.Add(1)
				}
				last = 3
			}
		}
		if answer.Rcode == 0 {
			answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, last)}}
		}
		wire, _ = answer.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer srv.Close()
	dir := t.TempDir()
	put := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ca := put("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	hosts := put("hosts", fmt.Sprintf(`# smartdns-profile media ordered 1 %[1]s/main %[1]s/backup
# smartdns-profile games fastest 2 %[1]s/backup %[1]s/main
# smartdns-group-profile video media
# smartdns-group-profile audio media
# smartdns-group-profile games games
# smartdns-group *media.test video
# smartdns-group sound.test audio
# smartdns-group play.test games
192.0.2.9 local.media.test
`, srv.URL))
	conf := put("dns.conf", fmt.Sprintf("listen %s\nhosts %s\nca_file %s\nupstream %s/global\n", addr, hosts, ca, srv.URL))
	control, stop := launchNative(t, binary, conf)
	defer stop()
	for _, tc := range []struct {
		name string
		code int
		ip   string
	}{
		{"local.media.test.", 0, "192.0.2.9"}, {"media.test.", 0, "192.0.2.2"}, {"media.test.", 0, "192.0.2.2"},
		{"sound.test.", 0, "192.0.2.2"}, {"play.test.", 0, "192.0.2.2"}, {"outside.test.", 0, "192.0.2.3"},
		{"missing.media.test.", dns.RcodeNameError, ""}, {"bogus.media.test.", dns.RcodeServerFailure, ""},
		{"broken.media.test.", dns.RcodeRefused, ""},
	} {
		c := &dns.Client{Timeout: 4 * time.Second}
		if tc.name == "sound.test." {
			c.Net = "tcp"
		}
		resp, _, err := c.Exchange(new(dns.Msg).SetQuestion(tc.name, dns.TypeA), addr)
		if err != nil || resp.Rcode != tc.code || (tc.ip != "" && (len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != tc.ip)) {
			t.Fatalf("%s: expected %d %s, got %v %v", tc.name, tc.code, tc.ip, resp, err)
		}
	}
	for start := time.Now(); spareProbes.Load() == 0 && time.Since(start) < 4*time.Second; {
		time.Sleep(50 * time.Millisecond)
	}
	if leaks.Load() != 0 || fallback.Load() != 4 || primary.Load() != 5 || spareProbes.Load() != 1 {
		t.Fatalf("global leaks %d, backup %d, primary %d, shared probes %d", leaks.Load(), fallback.Load(), primary.Load(), spareProbes.Load())
	}

	// Change the shared endpoint without changing either group. Both cached
	// answers must disappear once the new generation is active.
	put("hosts", fmt.Sprintf(`# smartdns-profile media fastest 2 %[1]s/replaced %[1]s/backup
# smartdns-group-profile video media
# smartdns-group-profile audio media
# smartdns-group *media.test video
# smartdns-group sound.test audio
`, srv.URL))
	response, err := control.Post("http://localhost/reload", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("profile reload status %d", response.StatusCode)
	}
	for _, domain := range []string{"media.test.", "sound.test."} {
		client := &dns.Client{Timeout: 2 * time.Second}
		until := time.Now().Add(4 * time.Second)
		for {
			reply, _, err := client.Exchange(new(dns.Msg).SetQuestion(domain, dns.TypeA), addr)
			if err == nil && reply.Rcode == 0 && len(reply.Answer) == 1 && reply.Answer[0].(*dns.A).A.String() == "192.0.2.1" {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("stale profile after reload for %s: %v %v", domain, reply, err)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	if leaks.Load() != 0 {
		t.Fatal("group queries escaped to global DNS during reload")
	}
}

func testResolver(t *testing.T, hosts, conf string) (string, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	put := func(n, v string) string {
		path := filepath.Join(dir, n)
		if err := os.WriteFile(path, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := port.Addr().String()
	port.Close()
	put("config.json", `{"query_log_enabled":true}`)
	client, _ := launchNative(t, nativeBinary(t), put("dns.conf", fmt.Sprintf("listen %s\nhosts %s\n%s", addr, put("hosts", hosts), conf)))
	return addr, client
}
func readNetwork(t *testing.T, c *http.Client) map[string]any {
	t.Helper()
	r, err := c.Get("http://localhost/snapshot?summary=1")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var data map[string]any
	if err = json.NewDecoder(r.Body).Decode(&data); err != nil {
		t.Fatal(err)
	}
	return data
}
func TestPrivateReverse(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := new(dns.Msg)
		body, _ := io.ReadAll(r.Body)
		if q.Unpack(body) != nil {
			t.Error("bad request")
			return
		}
		reply := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypePTR {
			hits.Add(1)
			if (q.Question[0].Name == "1.0.0.10.in-addr.arpa.") != (r.URL.Path == "/explicit") {
				t.Error("wrong route")
			}
			reply.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: "ok.test."}}
		}
		b, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(b)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	hosts := "# smartdns-group 1.0.0.10.in-addr.arpa explicit\n# smartdns-group-dns explicit " + srv.URL + "/explicit\n"
	addr, _ := testResolver(t, hosts, "ca_file "+ca+"\nupstream "+srv.URL+"/general\n")
	for i, ip := range []string{"172.16.14.2", "172.31.0.1", "10.0.0.2", "192.168.1.1", "fd00::1", "fc00::2", "172.15.0.1", "172.32.0.1", "110.0.0.1", "10.0.0.1"} {
		name, _ := dns.ReverseAddr(ip)
		q := new(dns.Msg).SetQuestion(name, dns.TypePTR)
		q.SetEdns0(1232, true)
		q.AuthenticatedData = true
		r, _, err := (&dns.Client{Net: []string{"udp", "tcp"}[i%2], Timeout: 3 * time.Second}).Exchange(q, addr)
		if err != nil || (i < 6 && (r.Rcode != dns.RcodeNameError || r.AuthenticatedData || hits.Load() != 0)) || (i >= 6 && len(r.Answer) != 1) {
			t.Fatalf("%s %v %v", ip, r, err)
		}
	}
	if hits.Load() != 4 {
		t.Fatal(hits.Load())
	}
}

func TestDoQTimeoutAndNetwork(t *testing.T) {
	for _, scenario := range []string{"offline-false", "offline-true", "starter-second-dot"} {
		t.Run(scenario, func(t *testing.T) {
			down, starter := scenario == "offline-true", scenario == "starter-second-dot"
			conf := ""
			primaries := 2
			if starter {
				primaries = 1
			}
			for i := 1; i <= primaries; i++ {
				sink, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.%d:0", i))
				if err != nil {
					t.Fatal(err)
				}
				defer sink.Close()
				conf += "upstream quic://" + sink.LocalAddr().String() + "\n"
				if !down && i == 2 {
					conf += "fallback quic://" + sink.LocalAddr().String() + "\n"
				}
			}
			if down || starter {
				stall, err := net.Listen("tcp4", "127.0.0.3:0")
				if err != nil {
					t.Fatal(err)
				}
				defer stall.Close()
				conf += "fallback tls://" + stall.Addr().String() + "\n"
			}
			if !down {
				cert := httptest.NewTLSServer(http.NotFoundHandler())
				defer cert.Close()
				ca := filepath.Join(t.TempDir(), "ca.pem")
				if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}), 0600); err != nil {
					t.Fatal(err)
				}
				ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates})
				if err != nil {
					t.Fatal(err)
				}
				dot := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
					r := new(dns.Msg).SetReply(q)
					r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
					w.WriteMsg(r)
				})}
				go dot.ActivateAndServe()
				defer dot.Shutdown()
				conf += "ca_file " + ca + "\nfallback tls://" + ln.Addr().String() + "\n"
				if starter {
					// Keep all six trailing DoQ reserves silent as well.
					for i := 4; i < 10; i++ {
						sink, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.%d:0", i))
						if err != nil {
							t.Fatal(err)
						}
						defer sink.Close()
						conf += "fallback quic://" + sink.LocalAddr().String() + "\n"
					}
				}
			}
			addr, control := testResolver(t, "192.0.2.1 local.test\n", conf)
			for i := 0; i < 2; i++ {
				r, elapsed, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(new(dns.Msg).SetQuestion(fmt.Sprintf("probe-%d.test.", i), dns.TypeA), addr)
				t.Log(i, elapsed, err)
				if err != nil || (!down && (len(r.Answer) != 1 || (i == 1 && elapsed > 900*time.Millisecond))) || (down && r.Rcode != dns.RcodeServerFailure) {
					t.Fatalf("%v %v", r, err)
				}
				if down {
					break
				}
			}
			if !down {
				res, err := control.Get("http://localhost/journal")
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				var rows []struct {
					Attempts []struct {
						Server   string
						Reused   bool
						Connect  *float64 `json:"connect_ms"`
						Wait     *float64 `json:"socket_wait_ms"`
						Exchange *float64 `json:"exchange_ms"`
					}
				}
				if err := json.NewDecoder(res.Body).Decode(&rows); err != nil {
					t.Fatal(err)
				}
				if len(rows) != 2 || len(rows[0].Attempts)+len(rows[1].Attempts) != 4 {
					t.Fatalf("expected 2 timeouts and 2 DoT replies: %+v", rows)
				}
				for _, row := range rows {
					if starter && len(row.Attempts) != 1 && (len(row.Attempts) != 3 || !strings.HasPrefix(row.Attempts[0].Server, "quic://") ||
						!strings.HasPrefix(row.Attempts[1].Server, "tls://127.0.0.3:") ||
						!strings.HasPrefix(row.Attempts[2].Server, "tls://127.0.0.1:")) {
						t.Fatalf("wrong starter fallback order: %+v", row)
					}
					if len(row.Attempts) == 1 {
						a := row.Attempts[0]
						if !a.Reused || a.Connect == nil || *a.Connect != 0 || a.Wait == nil || a.Exchange == nil {
							t.Fatalf("cold DoT or missing trace: %+v", a)
						}
					}
					if len(row.Attempts) == 0 || !strings.HasPrefix(row.Attempts[len(row.Attempts)-1].Server, "tls://") {
						t.Fatalf("wrong reserve: %+v", row)
					}
				}
			}
			snap := readNetwork(t, control)
			if down {
				h := snap["network_history"].([]any)
				if len(h) != 1 {
					t.Fatal(h)
				}
				transports := h[0].(map[string]any)["transports"].(map[string]any)
				for _, proto := range []string{"DoQ", "DoT"} {
					if transports[proto].(map[string]any)["failure"] != "timeout" {
						t.Fatal(transports)
					}
				}
				if len(h[0].(map[string]any)["hosts"].([]any)) != 3 {
					t.Fatal(h)
				}
			}
			if snap["network_incident_active"] != down || (down && snap["network_incidents"] != float64(1)) ||
				(!down && (snap["network_incidents"] != float64(0) || (!starter && snap["dot_priority_queries"] == float64(0)))) {
				t.Fatalf("incident %v count %v dot %v", snap["network_incident_active"], snap["network_incidents"], snap["dot_priority_queries"])
			}
		})
	}
}

func TestNormalStale(t *testing.T) {
	var outage atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(wire) != nil {
			t.Error("bad request")
			return
		}
		name := q.Question[0].Name
		reply := new(dns.Msg).SetReply(q)
		if outage.Load() && name != "example.com." {
			switch name {
			case "refuse.test.":
				reply.Rcode = dns.RcodeRefused
			case "bogus.test.":
				reply.Rcode = dns.RcodeServerFailure
				reply.SetEdns0(1232, true)
				reply.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeDNSBogus}}
			default:
				<-r.Context().Done()
				return
			}
		} else {
			reply.AuthenticatedData = name == "signed.test."
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(192, 0, 2, 7)}}
		}
		out, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	addr, control := testResolver(t, "", fmt.Sprintf("ca_file %s\nupstream %s/dns-query\n", ca, srv.URL))
	ask := func(name string, code int) *dns.Msg {
		r, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(new(dns.Msg).SetQuestion(name+".test.", dns.TypeA), addr)
		if err != nil || r.Rcode != code || r.AuthenticatedData {
			t.Fatalf("%s: %v %v", name, r, err)
		}
		return r
	}
	// Complete the initial background check before counting consecutive
	// client failures. A successful check resets the profile pause.
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		pool := readNetwork(t, control)["upstreams"].([]any)
		if pool[0].(map[string]any)["successes"].(float64) > 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("initial check did not complete")
		}
	}
	for _, name := range []string{"plain", "signed", "refuse", "bogus"} {
		ask(name, 0)
	}
	time.Sleep(1200 * time.Millisecond)
	outage.Store(true)
	ask("refuse", dns.RcodeRefused)
	ask("bogus", dns.RcodeServerFailure)
	r := ask("plain", 0)
	if len(r.Answer) != 1 || r.Answer[0].Header().Ttl != 0 {
		t.Fatal(r)
	}
	ask("signed", dns.RcodeServerFailure)
	if readNetwork(t, control)["normal_stale"] != float64(1) {
		t.Fatal("wrong stale count")
	}
	// The profile is now paused after two complete timeouts. Its last good
	// address may be used, but clients must never receive a renewed TTL.
	if r := ask("plain", 0); len(r.Answer) != 1 || r.Answer[0].Header().Ttl != 0 {
		t.Fatal(r)
	}
	// The first stale hit precedes confirmation of the outage.
	snap := readNetwork(t, control)
	event := snap["network_history"].([]any)[0].(map[string]any)
	if snap["normal_stale"].(float64) != 2 || event["stale"].(float64) != 1 || event["stale_misses"].(float64) != 1 {
		t.Fatal(event)
	}
	res, err := control.Get("http://localhost/journal")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var rows []struct {
		Stale string `json:"stale_status"`
	}
	if err := json.NewDecoder(res.Body).Decode(&rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) < 3 || rows[0].Stale != "hit" || rows[1].Stale != "ineligible" || rows[2].Stale != "hit" {
		t.Fatal(rows)
	}
	// Let a recovery exchange hang while 32 unrelated clients wait.
	time.Sleep(300 * time.Millisecond)
	type sample struct {
		elapsed time.Duration
		ok      bool
	}
	results := make(chan sample, 32)
	for i := 0; i < cap(results); i++ {
		go func(i int) {
			q := new(dns.Msg).SetQuestion(fmt.Sprintf("missing-%d.test.", i), dns.TypeA)
			msg, d, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(q, addr)
			results <- sample{d, err == nil && msg.Rcode == dns.RcodeServerFailure}
		}(i)
	}
	var slowest time.Duration
	for i := 0; i < cap(results); i++ {
		s := <-results
		if !s.ok || s.elapsed > 1300*time.Millisecond {
			t.Fatal(s)
		}
		if s.elapsed > slowest {
			slowest = s.elapsed
		}
	}
	snap = readNetwork(t, control)
	t.Logf("silent DoH, 32 clients, slowest %v, skipped %v", slowest, snap["normal_skipped"])
	if snap["normal_skipped"].(float64) != 31 {
		t.Fatal("expected a single recovery owner")
	}
	if r := ask("plain", 0); len(r.Answer) != 1 || r.Answer[0].Header().Ttl != 0 {
		t.Fatal(r)
	}
	outage.Store(false)
	time.Sleep(800 * time.Millisecond)
	if r := ask("plain", 0); len(r.Answer) != 1 || r.Answer[0].Header().Ttl == 0 {
		t.Fatal("stale answer recached")
	}
}

func TestNormalPersistentOutage(t *testing.T) {
	var count atomic.Int32
	var healthy atomic.Bool
	healthy.Store(true)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if healthy.Load() {
			wire, _ := io.ReadAll(r.Body)
			q := new(dns.Msg)
			if err := q.Unpack(wire); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(50 * time.Millisecond)
			reply, _ := new(dns.Msg).SetReply(q).Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(reply)
			return
		}
		io.Copy(io.Discard, r.Body)
		count.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	addr, control := testResolver(t, "", fmt.Sprintf("ca_file %s\nupstream %s/dns-query\n", ca, srv.URL))
	ask := func(i int) time.Duration {
		q := new(dns.Msg).SetQuestion(fmt.Sprintf("out-%d.test.", i), dns.TypeA)
		reply, d, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(q, addr)
		if err != nil || reply.Rcode != dns.RcodeServerFailure {
			return 0
		}
		return d
	}
	// Grow the real pool immediately before an outage, with both client transports.
	done := make(chan error, 32)
	for i := 0; i < cap(done); i++ {
		go func(i int) {
			q := new(dns.Msg).SetQuestion(fmt.Sprintf("healthy-%d.test.", i), dns.TypeA)
			a, _, err := (&dns.Client{Net: []string{"tcp", "udp"}[i%2]}).Exchange(q, addr)
			if err == nil && a.Rcode != 0 {
				err = fmt.Errorf("rcode %d", a.Rcode)
			}
			done <- err
		}(i)
	}
	for i := 0; i < cap(done); i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	pool := readNetwork(t, control)["worker_pool"].(map[string]any)
	// Linux-user QEMU may reject SO_TIMESTAMPNS with ENOPROTOOPT.
	// Native Linux still has to exercise both receive timestamp paths.
	qemuUser := os.Getenv("SDM_TEST_QEMU_USER_MODE") == "1"
	if pool["peak"].(float64) <= 4 || pool["udp_received"].(float64) != 16 || pool["tcp_received"].(float64) != 16 ||
		(!qemuUser && pool["prequeue_samples"].(float64) < 32) {
		t.Fatal(pool)
	}
	if qemuUser && pool["prequeue_samples"].(float64) < 32 {
		t.Logf("QEMU receive timestamp coverage: UDP %v/16, TCP %v/16", pool["udp_timestamped"], pool["tcp_timestamped"])
	}
	healthy.Store(false)
	if ask(0) == 0 || ask(1) == 0 {
		t.Fatal("failed to prime outage")
	}
	before := count.Load()
	answers := make(chan time.Duration, 32)
	for i := 0; i < cap(answers); i++ {
		go func(i int) { answers <- ask(10 + i) }(i)
	}
	var slowest time.Duration
	for i := 0; i < cap(answers); i++ {
		d := <-answers
		if d == 0 || d > 1300*time.Millisecond {
			t.Fatal(d)
		}
		if d > slowest {
			slowest = d
		}
	}
	t.Logf("32 clients, slowest %v", slowest)
	snap := readNetwork(t, control)
	skipped := snap["normal_skipped"].(float64)
	n := count.Load() - before
	if n < 1 || n > 10 || skipped < 25 || skipped >= 32 {
		t.Fatalf("requests %d skipped %.0f", n, skipped)
	}
	history := snap["network_history"].([]any)
	if len(history) != 1 || history[0].(map[string]any)["skipped"] != skipped {
		t.Fatal(history)
	}
	t.Logf("persistent outage: %d exchanges, %.0f skipped", n, skipped)
	event := history[0].(map[string]any)
	for _, sample := range []map[string]any{pool, event} {
		udp := sample["udp_timestamped"].(float64)
		tcp := sample["tcp_timestamped"].(float64)
		if udp > sample["udp_received"].(float64) || tcp > sample["tcp_received"].(float64) ||
			udp+tcp != sample["prequeue_samples"].(float64) {
			t.Fatal("inconsistent timestamp coverage", sample)
		}
	}
	t.Logf("growth %v us, offset %v ms, socket max %v us, prequeue max %v us, samples %v", event["growth_us"], event["growth_offset_ms"], event["max_socket_us"], event["max_prequeue_us"], event["prequeue_samples"])
	if event["growth_us"] == nil || event["growth_offset_ms"].(float64) > 0 {
		t.Fatal(event)
	}
	if (!qemuUser || pool["udp_timestamped"].(float64) == 16) && event["prequeue_samples"].(float64) < 32 {
		t.Fatal("missing receive timestamps in incident", event)
	}
	if event["prequeue_samples"].(float64) > 0 && event["max_socket_us"].(float64) > event["max_prequeue_us"].(float64) {
		t.Fatal("inconsistent receive timestamps in incident", event)
	}
	t.Logf("queue %v ms, deferred %v ms, samples %v", event["max_queue_ms"], event["max_deferred_ms"], event["queue_samples"])
	if event["queue_samples"].(float64) < 32 {
		t.Fatal(event)
	}
	if event["max_deferred_ms"].(float64) > 900 || event["max_deferred_ms"].(float64) == 0 ||
		event["stale_misses"].(float64) < skipped || event["transports"].(map[string]any)["DoH"] == nil {
		t.Fatal(event)
	}
}

func TestNonrecursiveRefusal(t *testing.T) {
	var fallback atomic.Int32
	var truncated atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(b) != nil || len(q.Question) != 1 {
			t.Error("bad request")
			return
		}
		a := new(dns.Msg).SetReply(q)
		if q.Truncated {
			truncated.Add(1)
		}
		if r.URL.Path == "/main" {
			if q.Question[0].Name == "rd-slow.test." {
				select {
				case <-r.Context().Done():
				case <-time.After(4 * time.Second):
				}
				return
			}
			a.Rcode = dns.RcodeRefused
		} else {
			if q.Question[0].Name == "rd-check.test." {
				fallback.Add(1)
			}
			a.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
		}
		out, _ := a.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	addr, ctl := testResolver(t, "", "ca_file "+ca+"\nupstream "+srv.URL+"/main\nfallback "+srv.URL+"/reserve\n")
	t.Run("truncated_query", func(t *testing.T) {
		for _, network := range []string{"tcp", "udp"} {
			for _, rd := range []bool{false, true} {
				q := new(dns.Msg).SetQuestion("truncated.test.", dns.TypeA)
				q.RecursionDesired, q.Truncated = rd, true
				q.SetEdns0(1232, false)
				a, _, err := (&dns.Client{Net: network}).Exchange(q, addr)
				if err != nil || a.Rcode != dns.RcodeFormatError || a.Truncated ||
					a.RecursionDesired != rd || !a.RecursionAvailable || a.Id != q.Id ||
					len(a.Question) != 1 || a.Question[0] != q.Question[0] || len(a.Answer) != 0 || a.IsEdns0() == nil {
					t.Fatalf("%s RD=%v: reply=%v err=%v", network, rd, a, err)
				}
			}
		}
		if n := truncated.Load(); n != 0 {
			t.Fatalf("upstream received %d truncated queries", n)
		}
		snap := readNetwork(t, ctl)
		if snap["rd0_replies"].(map[string]any)["FORMERR"] != float64(2) ||
			snap["paths"].(map[string]any)["truncated_query"] != float64(4) || snap["errors"] != float64(0) {
			t.Fatalf("unexpected counters: %v %v", snap["rd0_replies"], snap["paths"])
		}
	})
	for i, rd := range []bool{false, true} {
		q := new(dns.Msg).SetQuestion("rd-check.test.", dns.TypeA)
		q.RecursionDesired = rd
		a, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(q, addr)
		if err != nil || a.Rcode != []int{dns.RcodeRefused, dns.RcodeSuccess}[i] || fallback.Load() != int32(i) {
			t.Fatalf("RD=%v: reply=%v reserve=%d err=%v", rd, a, fallback.Load(), err)
		}
	}
	before := readNetwork(t, ctl)
	q := new(dns.Msg).SetQuestion("rd-slow.test.", dns.TypeA)
	q.RecursionDesired = false
	a, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(q, addr)
	if err != nil || a.Rcode != dns.RcodeSuccess {
		t.Fatalf("reserve reply: %v %v", a, err)
	}
	after := readNetwork(t, ctl)
	if before["rd0_replies"].(map[string]any)["REFUSED"] != float64(1) ||
		after["rd0_replies"].(map[string]any)["NOERROR"] != float64(1) ||
		after["attempt_timeouts"].(float64)-before["attempt_timeouts"].(float64) != 1 ||
		after["rd0_attempt_timeouts"].(float64)-before["rd0_attempt_timeouts"].(float64) != 1 {
		t.Fatalf("RD=0: %v, attempt timeouts: %v/%v", after["rd0_replies"], after["rd0_attempt_timeouts"], after["attempt_timeouts"])
	}
	res, err := ctl.Get("http://localhost/journal")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var entries []map[string]any
	if err = json.NewDecoder(res.Body).Decode(&entries); err != nil {
		t.Fatal(err)
	}
	for _, row := range entries {
		if row["domain"] == "rd-slow.test" && row["rd"] == false && row["rcode"] == "NOERROR" {
			return
		}
	}
	t.Fatal("missing successful RD=0 journal row")

}
