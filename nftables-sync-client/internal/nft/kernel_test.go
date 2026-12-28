package nft

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/endzyme/the-tyler/nftables-sync-client/internal/config"
)

const kernelTestEnv = "TYLER_NFT_KERNEL_TESTS"

// privateNetns moves the test into a new, empty network namespace so it cannot
// touch the host ruleset, even when run as root. Run these tests with:
//
//	go test -c ./internal/nft && TYLER_NFT_KERNEL_TESTS=1 unshare -rn ./nft.test
func privateNetns(t *testing.T) *nftables.Conn {
	t.Helper()
	if os.Getenv(kernelTestEnv) == "" {
		t.Skipf("set %s=1 to run tests against the real kernel", kernelTestEnv)
	}
	// Never unlocked: the runtime then discards the thread, and the namespace
	// with it, when the test goroutine exits.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skipf("cannot create a network namespace: %v", err)
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ListTables(); errors.Is(err, unix.EPERM) {
		t.Skipf("no nftables permission: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
	return conn
}

func addInputChain(t *testing.T, conn *nftables.Conn) (*nftables.Table, *nftables.Chain) {
	t.Helper()
	table := conn.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: "filter"})
	input := conn.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
	})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	return table, input
}

func newTestManager(t *testing.T, alwaysAllow ...string) *Manager {
	t.Helper()
	cfg := &config.Config{NFTTable: "inet filter", Ports: []config.PortRange{{Start: 8920, End: 8920}}}
	for _, s := range alwaysAllow {
		cfg.StaticNets = append(cfg.StaticNets, mustCIDR(t, s))
	}
	return NewManager(cfg)
}

type tylerState struct {
	sets  map[string][]string
	rules []string
	jumps int
	// lastHandle changes whenever a rule is deleted and re-added.
	lastHandle uint64
}

func readState(t *testing.T, conn *nftables.Conn, table *nftables.Table, input *nftables.Chain) tylerState {
	t.Helper()
	st := tylerState{sets: map[string][]string{}}
	sets, err := conn.GetSets(table)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sets {
		elements, err := conn.GetSetElements(s)
		if err != nil {
			t.Fatal(err)
		}
		st.sets[s.Name] = []string{}
		for _, e := range elements {
			if e.IntervalEnd {
				continue
			}
			key := string(e.Key)
			if addr, ok := netip.AddrFromSlice(e.Key); ok {
				key = addr.String()
			} else if len(e.Key) == 2 {
				key = strconv.Itoa(int(binary.BigEndian.Uint16(e.Key)))
			}
			st.sets[s.Name] = append(st.sets[s.Name], key)
		}
		slices.Sort(st.sets[s.Name])
	}

	chain, err := newTestManager(t).findChain(conn, table, tylerChainName)
	if err != nil {
		t.Fatal(err)
	}
	if chain != nil {
		rules, err := conn.GetRules(table, chain)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			st.lastHandle = max(st.lastHandle, r.Handle)
			name := "drop"
			for _, e := range r.Exprs {
				if l, ok := e.(*expr.Lookup); ok {
					name = l.SetName
				}
			}
			st.rules = append(st.rules, name)
		}
	}
	rules, err := conn.GetRules(table, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if ruleJumpsTo(r, tylerChainName) {
			st.jumps++
		}
	}
	return st
}

func wantSet(t *testing.T, st tylerState, name string, want ...string) {
	t.Helper()
	if got := st.sets[name]; !slices.Equal(got, want) {
		t.Errorf("set %s = %v, want %v", name, got, want)
	}
}

func wantProtected(t *testing.T, st tylerState, accepts ...string) {
	t.Helper()
	if st.jumps != 1 {
		t.Errorf("jump rules = %d, want 1", st.jumps)
	}
	if want := append(accepts, "drop"); !slices.Equal(st.rules, want) {
		t.Errorf("chain rules = %v, want %v", st.rules, want)
	}
	wantSet(t, st, tylerPortSetName, "8920")
}

func TestKernelStartupFreshBoot(t *testing.T) {
	conn := privateNetns(t)
	m := newTestManager(t, "192.0.2.0/24")

	if err := m.EnsureStartup(); err == nil {
		t.Fatal("EnsureStartup succeeded without a table; the failure would not be reported")
	}

	table, input := addInputChain(t, conn)
	if err := m.EnsureStartup(); err != nil {
		t.Fatal(err)
	}
	st := readState(t, conn, table, input)
	wantProtected(t, st, tylerStaticSetName, tylerIPSetName, tylerIPSetNameV6)
	wantSet(t, st, tylerStaticSetName, "192.0.2.0")
	wantSet(t, st, tylerIPSetName)
	wantSet(t, st, tylerIPSetNameV6)
}

// previousRun leaves behind the rules of an earlier client that had received
// user IPs and a server-assigned CIDR.
func previousRun(t *testing.T, conn *nftables.Conn) (*nftables.Table, *nftables.Chain) {
	t.Helper()
	table, input := addInputChain(t, conn)
	m := newTestManager(t, "192.0.2.0/24")
	m.SetServerCIDRs([]string{"198.51.100.0/24"})
	if err := m.Ensure([]string{"203.0.113.7", "2001:db8::/64"}); err != nil {
		t.Fatal(err)
	}
	return table, input
}

func wantPreviousRunIntact(t *testing.T, st tylerState) {
	t.Helper()
	wantProtected(t, st, tylerStaticSetName, tylerIPSetName, tylerIPSetNameV6)
	wantSet(t, st, tylerStaticSetName, "192.0.2.0", "198.51.100.0")
	wantSet(t, st, tylerIPSetName, "203.0.113.7")
	wantSet(t, st, tylerIPSetNameV6, "2001:db8::")
}

func TestKernelStartupClientRestartChangesNothing(t *testing.T) {
	conn := privateNetns(t)
	table, input := previousRun(t, conn)
	before := readState(t, conn, table, input)

	m := newTestManager(t)
	m.ports = []config.PortRange{{Start: 9999, End: 9999}}
	if err := m.EnsureStartup(); err != nil {
		t.Fatal(err)
	}
	after := readState(t, conn, table, input)
	wantPreviousRunIntact(t, after)
	if after.lastHandle != before.lastHandle {
		t.Error("chain rules were rebuilt")
	}
}

func TestKernelStartupRepairKeepsPopulatedSets(t *testing.T) {
	for _, tc := range []struct {
		name        string
		deleteChain bool
	}{
		{"jump missing", false},
		{"jump and chain missing", true},
	} {
		// No subtest: its goroutine would run outside the private namespace.
		t.Log(tc.name)
		conn := privateNetns(t)
		table, input := previousRun(t, conn)
		conn.FlushChain(input)
		if tc.deleteChain {
			conn.DelChain(&nftables.Chain{Name: tylerChainName, Table: table})
		}
		if err := conn.Flush(); err != nil {
			t.Fatal(err)
		}
		if st := readState(t, conn, table, input); st.jumps != 0 || (len(st.rules) == 0) != tc.deleteChain {
			t.Fatalf("bad test setup: %+v", st)
		}

		// No ALWAYS_ALLOW_IPS: only the server had granted static access.
		if err := newTestManager(t).EnsureStartup(); err != nil {
			t.Fatal(err)
		}
		wantPreviousRunIntact(t, readState(t, conn, table, input))
	}
}

// Pins the kernel behaviour that config.parsePortSpecs relies on.
func TestKernelPortIntervals(t *testing.T) {
	conn := privateNetns(t)
	addInputChain(t, conn)
	for _, tc := range []struct {
		ports []config.PortRange
		ok    bool
	}{
		{[]config.PortRange{{Start: 22, End: 25}, {Start: 26, End: 30}}, true},
		{[]config.PortRange{{Start: 22, End: 22}, {Start: 22, End: 22}}, true},
		{[]config.PortRange{{Start: 22, End: 30}, {Start: 22, End: 30}}, true},
		{[]config.PortRange{{Start: 65534, End: 65534}, {Start: 65535, End: 65535}}, true},
		{[]config.PortRange{{Start: 1, End: 65535}}, true},
		{[]config.PortRange{{Start: 22, End: 30}, {Start: 25, End: 25}}, false},
		{[]config.PortRange{{Start: 22, End: 22}, {Start: 22, End: 30}}, false},
	} {
		m := newTestManager(t)
		m.ports = tc.ports
		if err := m.Ensure(nil); (err == nil) != tc.ok {
			t.Errorf("ports %v: err = %v, want ok = %v", tc.ports, err, tc.ok)
		}
	}
}
