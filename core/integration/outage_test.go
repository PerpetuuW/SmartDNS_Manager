package coretest

import (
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
)

func TestHealthyReserveAfterPrimaryTimeout(t *testing.T) {
	binary := nativeBinary(t)
	var primarySilent atomic.Bool
	primarySilent.Store(true)
	var primaryHits atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(wire) != nil {
			t.Error("bad question")
			return
		}
		ip := net.IPv4(192, 0, 2, 2)
		if r.URL.Path == "/main" {
			primaryHits.Add(1)
			if primarySilent.Load() {
				<-r.Context().Done()
				return
			}
			ip = net.IPv4(192, 0, 2, 1)
		}
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: ip}}
		wire, _ = reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer upstream.Close()
	dir := t.TempDir()
	put := func(name, contents string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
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
	ca := put("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})))
	config := put("dns.conf", fmt.Sprintf("listen %s\nhosts %s\nca_file %s\nupstream %s/main\nfallback %s/reserve\n",
		address, put("hosts", "192.0.2.9 local.test\n"), ca, upstream.URL, upstream.URL))
	_, stop := launchNative(t, binary, config)
	defer stop()
	lookup := func(network, name string) (string, time.Duration) {
		client := &dns.Client{Net: network, Timeout: 7 * time.Second}
		res, elapsed, err := client.Exchange(new(dns.Msg).SetQuestion(name+".", dns.TypeA), address)
		if err != nil || len(res.Answer) != 1 {
			t.Fatalf("%s %s: %v %v", network, name, res, err)
		}
		return res.Answer[0].(*dns.A).A.String(), elapsed
	}
	for i, network := range []string{"udp", "tcp", "udp"} {
		ip, elapsed := lookup(network, fmt.Sprintf("uncached-%d.test", i))
		t.Logf("%s via %s in %v", network, ip, elapsed)
		if ip != "192.0.2.2" || (i > 0 && elapsed >= 2*time.Second) {
			t.Fatalf("working reserve delayed: %v", elapsed)
		}
	}
	if primaryHits.Load() == 0 {
		t.Fatal("primary never tried")
	}
	primarySilent.Store(false)
	end := time.Now().Add(45 * time.Second)
	for i := 0; time.Now().Before(end); i++ {
		ip, _ := lookup("udp", fmt.Sprintf("restore-%d.test", i))
		if ip == "192.0.2.1" {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("primary did not regain precedence")
}

func TestProfileOutageRecovery(t *testing.T) {
	binary := nativeBinary(t)
	dir := t.TempDir()
	var offline atomic.Bool
	var reserveReady atomic.Bool
	probeStarted := make(chan struct{}, 1)
	releaseProbe := make(chan struct{})
	groupStarted := make(chan struct{}, 1)
	releaseGroup := make(chan struct{})
	var groupRecovery atomic.Bool
	var requests [3]atomic.Int64
	var proofs atomic.Int64
	servfail := map[string][]uint16{
		"opaque.ordinary.test.":  nil,
		"bogus.ordinary.test.":   {dns.ExtendedErrorCodeDNSBogus},
		"expired.ordinary.test.": {dns.ExtendedErrorCodeSignatureExpired},
		"missing.ordinary.test.": {dns.ExtendedErrorCodeRRSIGsMissing},
		"mixed.ordinary.test.":   {dns.ExtendedErrorCodeNetworkError, dns.ExtendedErrorCodeDNSBogus},
		"network.ordinary.test.": {dns.ExtendedErrorCodeNetworkError},
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(wire) != nil || len(q.Question) != 1 {
			http.Error(w, "bad DNS", 400)
			return
		}
		var i int
		if _, err := fmt.Sscanf(r.URL.Path, "/dns/%d", &i); err != nil || i < 0 || i >= len(requests) {
			http.NotFound(w, r)
			return
		}
		if q.Question[0].Name == "example.com." {
			// Periodic health checks must not unlock the profile in this test.
			w.WriteHeader(503)
			return
		}
		if q.Question[0].Qtype == dns.TypeDS {
			proofs.Add(1)
			if !q.AuthenticatedData || q.CheckingDisabled || q.IsEdns0() == nil || !q.IsEdns0().Do() {
				t.Error("DS lookup requires DO and AD without CD")
			}
			name := q.Question[0].Name
			reply := new(dns.Msg).SetReply(q)
			reply.AuthenticatedData = true
			proof := &dns.NSEC{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: 1, Ttl: 17}, NextDomain: "next.test.", TypeBitMap: []uint16{dns.TypeNS}}
			reply.Ns = []dns.RR{proof}
			switch name {
			case "www.plain.test.":
				reply.AuthenticatedData = false
				reply.Ns = nil
			case "plain.test.":
				if i != 2 {
					t.Error("wrong proof resolver")
				}
			case "hash.test.", "wrong.test.":
				hash := dns.HashName("hash.test.", 1, 2, "A1")
				reply.Ns = []dns.RR{&dns.NSEC3{Hdr: dns.RR_Header{Name: hash + ".test.", Rrtype: dns.TypeNSEC3, Class: 1, Ttl: 17}, Hash: 1, Iterations: 2, SaltLength: 1, Salt: "A1", HashLength: 20, NextDomain: hash, TypeBitMap: []uint16{dns.TypeNS}}}
			case "signed.test.":
				proof.TypeBitMap = []uint16{dns.TypeNS, dns.TypeDS}
			case "secure.test.":
				reply.Ns = nil
				reply.Answer = []dns.RR{&dns.DS{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeDS, Class: 1, Ttl: 17}, KeyTag: 123, Algorithm: 13, DigestType: 2, Digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}
			case "apex.test.":
				proof.TypeBitMap = []uint16{dns.TypeNS, dns.TypeSOA}
			case "host.test.":
				proof.TypeBitMap = []uint16{dns.TypeA}
			case "unauth.test.":
				reply.AuthenticatedData = false
			default:
				reply.Ns = nil
			}
			wire, err := reply.Pack()
			if err != nil {
				t.Error(err)
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(wire)
			return
		}
		requests[i].Add(1)
		switch q.Question[0].Name {
		case "slow.chat.test.":
			time.Sleep(1900 * time.Millisecond)
		case "silent.chat.test.", "silent.gem.test.":
			<-r.Context().Done()
			return
		}
		if i == 0 && groupRecovery.CompareAndSwap(true, false) {
			groupStarted <- struct{}{}
			select {
			case <-releaseGroup:
			case <-r.Context().Done():
			}
		}
		if q.Question[0].Name == "recovery-0.test." && i == 0 {
			select {
			case probeStarted <- struct{}{}:
			default:
			}
			select {
			case <-releaseProbe:
			case <-r.Context().Done():
			}
		}
		if offline.Load() && !(i == 2 && reserveReady.Load()) {
			w.WriteHeader(503)
			return
		}
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name,
			Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
		name := q.Question[0].Name
		switch name {
		case "www.plain.test.", "hash.test.", "wrong.test.", "signed.test.", "host.test.", "unauth.test.", "secure.test.", "apex.test.",
			"chain.ordinary.test.", "unsigned.ordinary.test.", "negative.ordinary.test.", "unsigned-negative.ordinary.test.":
			switch i {
			case 0:
				reply.SetRcode(q, dns.RcodeRefused)
				reply.Answer = nil
			case 1:
				reply.SetRcode(q, dns.RcodeServerFailure)
				reply.Answer = nil
			case 2:
				if !q.AuthenticatedData || q.CheckingDisabled {
					t.Error("reserve must be asked for authenticated data")
				}
				if name == "negative.ordinary.test." || name == "unsigned-negative.ordinary.test." {
					reply.SetRcode(q, dns.RcodeNameError)
					reply.Answer = nil
				}
				if name == "chain.ordinary.test." || name == "negative.ordinary.test." {
					reply.AuthenticatedData = true
				}
			}
		}
		if codes, found := servfail[name]; found && (i == 0 || (i == 1 && name == "network.ordinary.test.")) {
			reply.SetRcode(q, dns.RcodeServerFailure)
			reply.Answer = nil
			if edns := q.IsEdns0(); edns != nil && len(codes) != 0 {
				reply.SetEdns0(edns.UDPSize(), edns.Do())
				opt := reply.IsEdns0()
				for _, code := range codes {
					opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: code})
				}
			}
		}
		switch q.Question[0].Name {
		case "denied.chat.test.", "denied.ordinary.test.":
			reply.SetRcode(q, dns.RcodeRefused)
			reply.Answer = nil
		case "broken.gem.test.":
			reply.SetRcode(q, dns.RcodeServerFailure)
			reply.Answer = nil
		}
		wire, _ = reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(wire)
	}))
	defer upstream.Close()
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := write("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})))
	hosts := write("hosts", "192.0.2.1 local.test\n")
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := port.Addr().String()
	port.Close()
	config := write("dns.conf", fmt.Sprintf("listen %s\nhosts %s\nca_file %s\nupstream %[4]s/dns/0\nupstream %[4]s/dns/1\nfallback %[4]s/dns/2\n",
		address, hosts, ca, upstream.URL))
	_, stop := launchNative(t, binary, config)
	defer stop()
	lookup := func(name string) int {
		client := &dns.Client{Timeout: 2 * time.Second}
		answer, _, err := client.Exchange(new(dns.Msg).SetQuestion(name+".", dns.TypeA), address)
		if err != nil || (answer.Rcode == dns.RcodeSuccess && len(answer.Answer) != 1) {
			return -1
		}
		return answer.Rcode
	}
	if lookup("cached.test") != dns.RcodeSuccess {
		t.Fatal("warm-up failed")
	}
	counts := func() [3]int64 { return [3]int64{requests[0].Load(), requests[1].Load(), requests[2].Load()} }
	beforeReplies := counts()
	if got := lookup("denied.ordinary.test"); got != dns.RcodeRefused || counts() != [3]int64{
		beforeReplies[0] + 1, beforeReplies[1] + 1, beforeReplies[2] + 1,
	} {
		t.Fatalf("ordinary failover: rcode=%d, exchanges %v -> %v", got, beforeReplies, counts())
	}
	for _, tc := range []struct {
		name      string
		edns, cd  bool
		rcode     int
		exchanges [3]int64
	}{
		{"opaque.ordinary.test.", false, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"chain.ordinary.test.", false, false, dns.RcodeSuccess, [3]int64{1, 1, 1}},
		{"www.plain.test.", false, false, dns.RcodeSuccess, [3]int64{1, 1, 1}},
		{"hash.test.", false, false, dns.RcodeSuccess, [3]int64{1, 1, 1}},
		{"wrong.test.", false, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"signed.test.", false, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"secure.test.", true, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"apex.test.", false, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"host.test.", false, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"unauth.test.", false, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"unsigned.ordinary.test.", false, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"negative.ordinary.test.", true, false, dns.RcodeNameError, [3]int64{2, 2, 2}},
		{"unsigned-negative.ordinary.test.", true, false, dns.RcodeServerFailure, [3]int64{2, 2, 2}},
		{"bogus.ordinary.test.", true, false, dns.RcodeServerFailure, [3]int64{2, 0, 0}},
		{"expired.ordinary.test.", true, false, dns.RcodeServerFailure, [3]int64{2, 0, 0}},
		{"missing.ordinary.test.", true, false, dns.RcodeServerFailure, [3]int64{2, 0, 0}},
		{"mixed.ordinary.test.", true, false, dns.RcodeServerFailure, [3]int64{2, 0, 0}},
		{"network.ordinary.test.", true, false, dns.RcodeSuccess, [3]int64{1, 1, 1}},
		{"opaque.ordinary.test.", false, true, dns.RcodeSuccess, [3]int64{1, 1, 0}},
	} {
		before := counts()
		dsBefore := proofs.Load()
		client := &dns.Client{Timeout: 3 * time.Second}
		for i := 0; i < 2; i++ {
			query := new(dns.Msg).SetQuestion(tc.name, dns.TypeA)
			query.CheckingDisabled = tc.cd
			if tc.edns {
				query.SetEdns0(1232, true)
			}
			reply, _, err := client.Exchange(query, address)
			if err == nil && (tc.name == "www.plain.test." || tc.name == "hash.test.") && len(reply.Answer) > 0 && reply.Answer[0].Header().Ttl > 17 {
				t.Fatal("answer outlives delegation proof")
			}
			if err == nil && !tc.edns && reply.AuthenticatedData {
				t.Fatalf("%s: internal AD request leaked into reply", tc.name)
			}
			if err != nil || reply.Rcode != tc.rcode || (len(reply.Answer) != 0) != (tc.rcode == dns.RcodeSuccess) {
				t.Fatalf("%s CD=%t: expected rcode %d, got %v (%v)", tc.name, tc.cd, tc.rcode, reply, err)
			}
		}
		after := counts()
		if n := proofs.Load() - dsBefore; (tc.name == "www.plain.test." && n != 2) || (tc.name == "hash.test." && n != 1) || (tc.name == "chain.ordinary.test." && n != 0) {
			t.Fatalf("%s: unexpected DS queries %d", tc.name, n)
		}
		for i, want := range tc.exchanges {
			if after[i]-before[i] != want {
				t.Fatalf("%s CD=%t: exchanges %v -> %v, want %v", tc.name, tc.cd, before, after, tc.exchanges)
			}
		}
	}
	beforeOutage := counts()
	offline.Store(true)
	if lookup("outage.test") != dns.RcodeServerFailure || lookup("confirm.test") != dns.RcodeServerFailure {
		t.Fatal("expected a transport failure")
	}
	before := counts()
	if before[0] <= beforeOutage[0] || before[1] <= beforeOutage[1] || before[2] <= beforeOutage[2] {
		t.Fatalf("incomplete initial failover: %v", before)
	}
	burst := func(t *testing.T, suffixes ...string) {
		t.Helper()
		results := make(chan int, 32)
		for i := 0; i < cap(results); i++ {
			go func(i int) { results <- lookup(fmt.Sprintf("burst-%d.%s", i, suffixes[i%len(suffixes)])) }(i)
		}
		for i := 0; i < cap(results); i++ {
			if code := <-results; code != dns.RcodeServerFailure {
				t.Fatalf("burst query returned %d", code)
			}
		}
	}
	burst(t, "test")
	localCode, cachedCode := lookup("local.test"), lookup("cached.test")
	if after := counts(); localCode != dns.RcodeSuccess || cachedCode != dns.RcodeSuccess || after != before {
		t.Fatalf("outage: local rcode=%d, cached rcode=%d, exchanges %v -> %v", localCode, cachedCode, before, after)
	}
	reserveReady.Store(true)
	for i := range requests {
		time.Sleep(2100 * time.Millisecond)
		before = counts()
		result := make(chan int, 1)
		go func(i int) { result <- lookup(fmt.Sprintf("recovery-%d.test", i)) }(i)
		if i == 0 {
			select {
			case <-probeStarted:
			case <-time.After(2 * time.Second):
				t.Fatal("first recovery probe did not start")
			}
			during := counts()
			burst(t, "test")
			afterBurst := counts()
			close(releaseProbe)
			if afterBurst != during {
				t.Fatal("clients made extra attempts during in-flight recovery")
			}
		}
		rc := <-result
		after := counts()
		for j := range after {
			if (j == i && after[j] == before[j]) || (j != i && after[j] != before[j]) {
				t.Fatalf("recovery %d contacted wrong endpoints: %v -> %v", i, before, after)
			}
		}
		if (i < 2 && rc != dns.RcodeServerFailure) || (i == 2 && rc != dns.RcodeSuccess) {
			t.Fatalf("recovery %d returned %d", i, rc)
		}
	}
	if lookup("after-recovery.test") != dns.RcodeSuccess {
		t.Fatal("profile did not reopen immediately after the reserve recovered")
	}
	stop()

	t.Run("GroupSharedEndpoint", func(t *testing.T) {
		write("hosts", fmt.Sprintf("# smartdns-disable-local\n"+
			"# smartdns-group *.chat.test chatgpt\n# smartdns-group *.gem.test gemini\n"+
			"# smartdns-group *.claude.test claude\n"+
			"# smartdns-group-dns chatgpt %[1]s/dns/0\n# smartdns-group-dns gemini %[1]s/dns/0\n"+
			"# smartdns-group-dns claude %[1]s/dns/2\n", upstream.URL))
		write("dns.conf", fmt.Sprintf("listen %s\nhosts %s\nca_file %s\nupstream %s/dns/2\n",
			address, hosts, ca, upstream.URL))
		control, stopGroups := launchNative(t, binary, config)
		defer stopGroups()
		// Let the initial scheduled probes finish before we measure client I/O.
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			res, err := control.Get("http://localhost/snapshot?summary=1")
			if err != nil {
				t.Fatal(err)
			}
			var state struct {
				Upstreams []struct {
					Pool   string
					Checks int
				}
			}
			err = json.NewDecoder(res.Body).Decode(&state)
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			ready := 0
			for _, row := range state.Upstreams {
				if row.Pool == "group" && row.Checks > 0 {
					ready++
				}
			}
			if ready == 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("group probes did not finish")
			}
		}
		offline.Store(false)
		// The first client exchange has a cold group connection and one IP.
		// A delayed reply should use the group's budget, still bounded at 4s.
		client := &dns.Client{Timeout: 6 * time.Second}
		delayed, _, err := client.Exchange(new(dns.Msg).SetQuestion("slow.chat.test.", dns.TypeA), address)
		if err != nil || delayed.Rcode != dns.RcodeSuccess || len(delayed.Answer) != 1 {
			t.Fatalf("slow group reply: %v, %v", delayed, err)
		}
		if lookup("warm.chat.test") != dns.RcodeSuccess {
			t.Fatal("group warm-up failed")
		}
		beforeReplies := counts()
		for _, tc := range []struct {
			name string
			code int
		}{
			{"denied.chat.test", dns.RcodeRefused},
			{"broken.gem.test", dns.RcodeServerFailure},
			{"healthy.gem.test", dns.RcodeSuccess},
		} {
			if got := lookup(tc.name); got != tc.code {
				t.Fatalf("%s: got %d, want %d", tc.name, got, tc.code)
			}
		}
		if got := counts(); got != [3]int64{beforeReplies[0] + 3, beforeReplies[1], beforeReplies[2]} {
			t.Fatalf("group DNS replies triggered retries or failover: %v -> %v", beforeReplies, got)
		}
		for i := 0; i < 2; i++ {
			reply, elapsed, err := client.Exchange(new(dns.Msg).SetQuestion("silent.chat.test.", dns.TypeA), address)
			if err != nil || reply.Rcode != dns.RcodeServerFailure || elapsed < 3500*time.Millisecond || elapsed > 5500*time.Millisecond {
				t.Fatalf("silent resolver: %v after %v, %v", reply, elapsed, err)
			}
		}
		before := counts()
		groupRecovery.Store(true)
		const requestsDuringRecovery = 40
		results := make(chan error, requestsDuringRecovery)
		for i := 0; i < cap(results); i++ {
			go func(i int) {
				name := fmt.Sprintf("wait-%d.%s.", i, []string{"chat.test", "gem.test"}[i%2])
				dnsClient := &dns.Client{Timeout: 5 * time.Second}
				if i%3 == 0 {
					dnsClient.Net = "tcp"
				}
				reply, _, err := dnsClient.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), address)
				if err == nil && (reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1) {
					err = fmt.Errorf("%s: %s (%d answers)", name, dns.RcodeToString[reply.Rcode], len(reply.Answer))
				}
				results <- err
			}(i)
		}
		select {
		case <-groupStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("group recovery did not start")
		}
		if lookup("alive.claude.test") != dns.RcodeSuccess || lookup("ordinary.test") != dns.RcodeSuccess {
			t.Fatal("unrelated endpoint or ordinary DNS was blocked")
		}
		select {
		case err := <-results:
			t.Fatalf("group request finished before recovery: %v", err)
		case <-time.After(250 * time.Millisecond):
		}
		if got := counts()[0]; got != before[0]+1 {
			t.Fatalf("expected one recovery exchange for both groups, got %d", got-before[0])
		}
		close(releaseGroup)
		for i := 0; i < cap(results); i++ {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		if got := counts()[0]; got != before[0]+requestsDuringRecovery {
			t.Fatalf("expected one upstream exchange per distinct request, got %d", got-before[0])
		}
		if lookup("restored.gem.test") != dns.RcodeSuccess || lookup("restored.chat.test") != dns.RcodeSuccess {
			t.Fatal("both groups must resume immediately")
		}
		timeouts := make(chan bool, 2)
		// Two independent timeouts on the shared endpoint. Identical questions
		// now share one exchange and must count as only one transport failure.
		for _, name := range []string{"silent.chat.test.", "silent.gem.test."} {
			go func(name string) {
				reply, _, err := client.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), address)
				timeouts <- err == nil && reply.Rcode == dns.RcodeServerFailure
			}(name)
		}
		for i := 0; i < cap(timeouts); i++ {
			if !<-timeouts {
				t.Fatal("persistent outage did not start")
			}
		}
		offline.Store(true)
		before = counts()
		const persistentRequests = 16
		durations := make(chan time.Duration, persistentRequests)
		for i := 0; i < persistentRequests; i++ {
			go func(i int) {
				name := fmt.Sprintf("persistent-%d.chat.test.", i)
				reply, elapsed, err := client.Exchange(new(dns.Msg).SetQuestion(name, dns.TypeA), address)
				if err != nil || reply.Rcode != dns.RcodeServerFailure {
					durations <- 0
					return
				}
				durations <- elapsed
			}(i)
		}
		longest := time.Duration(0)
		for i := 0; i < persistentRequests; i++ {
			elapsed := <-durations
			if elapsed == 0 || elapsed > 5*time.Second {
				t.Fatalf("persistent outage must return SERVFAIL within its budget, got %v", elapsed)
			}
			longest = max(longest, elapsed)
		}
		// An HTTPS exchange can reconnect once after a failed reused session.
		if retries := counts()[0] - before[0]; retries < 1 || retries > 6 || longest < 3500*time.Millisecond {
			t.Fatalf("persistent outage: %d recovery exchanges, longest query %v", retries, longest)
		}
	})
}
