// Package nft manages the nftables structure required by the allowlist system.
//
// IPv4 addresses arrive as single hosts and live in a plain (non-interval) set;
// IPv6 authorizations arrive as /64 CIDR prefixes and live in a separate
// interval set (a /128 key length is incompatible with the 4-byte IPv4 set, so
// the two families cannot share one set).
package nft

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"go4.org/netipx"
	"golang.org/x/sys/unix"

	"github.com/endzyme/the-tyler/nftables-sync-client/internal/config"
)

// These are intentionally unusual to avoid collisions with operator-defined
// objects and to make ownership obvious in `nft list ruleset`.
const (
	tylerChainName       = "the_tyler_allowlist"
	tylerIPSetName       = "the_tyler_allowed_ips"
	tylerIPSetNameV6     = "the_tyler_allowed_ips_v6"
	tylerPortSetName     = "the_tyler_ports"
	tylerStaticSetName   = "the_tyler_always_allowed"
	tylerStaticSetNameV6 = "the_tyler_always_allowed_v6"
)

type Manager struct {
	tableName   string
	tableFamily nftables.TableFamily
	ports       []config.PortRange

	baseNets4 []*net.IPNet
	baseNets6 []*net.IPNet

	// mu guards the effective (merged) static nets, which SetServerCIDRs can
	// replace concurrently with Ensure reading them.
	mu          sync.RWMutex
	staticNets4 []*net.IPNet
	staticNets6 []*net.IPNet
}

func NewManager(cfg *config.Config) *Manager {
	family, name := parseTableConfig(cfg.NFTTable)
	v4, v6 := splitNetsByFamily(cfg.StaticNets)
	m := &Manager{
		tableName:   name,
		tableFamily: family,
		ports:       cfg.Ports,
		baseNets4:   v4,
		baseNets6:   v6,
	}
	// Consolidate the config-only nets up front (dedup/merge any overlaps the
	// operator may have configured).
	m.SetServerCIDRs(nil)
	return m
}

func (m *Manager) SetServerCIDRs(cidrs []string) {
	sv4, sv6 := parseServerCIDRs(cidrs)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.staticNets4 = consolidateNets(concatNets(m.baseNets4, sv4))
	m.staticNets6 = consolidateNets(concatNets(m.baseNets6, sv6))
}

func (m *Manager) staticNetsSnapshot() (v4, v6 []*net.IPNet) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.staticNets4, m.staticNets6
}

func parseTableConfig(tableStr string) (nftables.TableFamily, string) {
	parts := strings.SplitN(tableStr, " ", 2)
	if len(parts) != 2 {
		return nftables.TableFamilyINet, tableStr
	}
	var family nftables.TableFamily
	switch parts[0] {
	case "ip":
		family = nftables.TableFamilyIPv4
	case "ip6":
		family = nftables.TableFamilyIPv6
	case "inet":
		family = nftables.TableFamilyINet
	default:
		log.Printf("[nft] WARNING: unknown table family %q, defaulting to inet", parts[0])
		family = nftables.TableFamilyINet
	}
	return family, parts[1]
}

func (m *Manager) supportsV4() bool {
	return m.tableFamily == nftables.TableFamilyINet || m.tableFamily == nftables.TableFamilyIPv4
}

func (m *Manager) supportsV6() bool {
	return m.tableFamily == nftables.TableFamilyINet || m.tableFamily == nftables.TableFamilyIPv6
}

type acceptRule struct {
	set    *nftables.Set
	family byte
}

func (m *Manager) Ensure(ips []string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables conn: %w", err)
	}

	table, err := m.findTable(conn)
	if err != nil {
		return fmt.Errorf("find table: %w", err)
	}
	if table == nil {
		log.Printf("[nft] WARNING: table %q (family %d) not found; ensure skipped — operator must create it", m.tableName, m.tableFamily)
		return nil
	}

	if err := m.ensureStructure(conn, table, false); err != nil {
		return err
	}
	return m.ApplySnapshot(ips)
}

// EnsureStartup creates the structure before any snapshot has arrived, so the
// ports are not left open after a reboot. If the rules survived (a client
// restart) it changes nothing: the server-assigned CIDRs are not known yet, and
// rebuilding without them would cut off their access.
func (m *Manager) EnsureStartup() error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables conn: %w", err)
	}

	table, err := m.findTable(conn)
	if err != nil {
		return fmt.Errorf("find table: %w", err)
	}
	if table == nil {
		return fmt.Errorf("table %q (family %d) not found; operator must create it", m.tableName, m.tableFamily)
	}

	// The kernel refuses to delete a chain that is still jumped to, so the jump
	// existing implies the chain does too.
	jumpExists, err := m.jumpRuleExists(conn, table)
	if err != nil {
		return err
	}
	if jumpExists {
		log.Printf("[nft] rules already in place; leaving them unchanged until the first snapshot")
		return nil
	}

	return m.ensureStructure(conn, table, true)
}

// ensureStructure creates or repairs everything except the contents of the
// dynamic IP sets. keepStatic preserves static sets that already have entries,
// for callers that do not know the server-assigned CIDRs yet.
func (m *Manager) ensureStructure(conn *nftables.Conn, table *nftables.Table, keepStatic bool) error {
	var err error
	var ipSet4, ipSet6 *nftables.Set
	if m.supportsV4() {
		ipSet4, err = m.findOrCreateSet(conn, table, tylerIPSetName, nftables.TypeIPAddr, false)
		if err != nil {
			return fmt.Errorf("ensure IPv4 set: %w", err)
		}
	}
	if m.supportsV6() {
		ipSet6, err = m.findOrCreateSet(conn, table, tylerIPSetNameV6, nftables.TypeIP6Addr, true)
		if err != nil {
			return fmt.Errorf("ensure IPv6 set: %w", err)
		}
	}

	portSet, err := m.findOrCreateSet(conn, table, tylerPortSetName, nftables.TypeInetService, true)
	if err != nil {
		return fmt.Errorf("ensure port set: %w", err)
	}
	if err := m.applyPortSet(conn, portSet); err != nil {
		return fmt.Errorf("apply port set: %w", err)
	}

	staticNets4, staticNets6 := m.staticNetsSnapshot()
	staticSet4, err := m.ensureStaticSet(conn, table, tylerStaticSetName, nftables.TypeIPAddr, staticNets4, m.supportsV4(), keepStatic)
	if err != nil {
		return fmt.Errorf("ensure IPv4 static set: %w", err)
	}
	staticSet6, err := m.ensureStaticSet(conn, table, tylerStaticSetNameV6, nftables.TypeIP6Addr, staticNets6, m.supportsV6(), keepStatic)
	if err != nil {
		return fmt.Errorf("ensure IPv6 static set: %w", err)
	}

	var accepts []acceptRule
	if staticSet4 != nil {
		accepts = append(accepts, acceptRule{staticSet4, unix.NFPROTO_IPV4})
	}
	if staticSet6 != nil {
		accepts = append(accepts, acceptRule{staticSet6, unix.NFPROTO_IPV6})
	}
	if ipSet4 != nil {
		accepts = append(accepts, acceptRule{ipSet4, unix.NFPROTO_IPV4})
	}
	if ipSet6 != nil {
		accepts = append(accepts, acceptRule{ipSet6, unix.NFPROTO_IPV6})
	}

	chain, err := m.findChain(conn, table, tylerChainName)
	if err != nil {
		return fmt.Errorf("find allowlist chain: %w", err)
	}
	if chain == nil {
		log.Printf("[nft] creating allowlist chain %q", tylerChainName)
		chain = conn.AddChain(&nftables.Chain{
			Name:  tylerChainName,
			Table: table,
		})
		for _, a := range accepts {
			conn.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: allowRuleExprs(a.set, a.family),
			})
		}
		conn.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}},
		})
		if err := conn.Flush(); err != nil {
			return fmt.Errorf("flush chain creation: %w", err)
		}
	} else {
		if err := m.ensureChainRules(conn, table, chain, accepts); err != nil {
			return fmt.Errorf("ensure chain rules: %w", err)
		}
	}

	if err := m.ensureJumpRule(conn, table, portSet); err != nil {
		return fmt.Errorf("ensure jump rule: %w", err)
	}
	return nil
}

func (m *Manager) ApplySnapshot(ips []string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables conn: %w", err)
	}

	table, err := m.findTable(conn)
	if err != nil {
		return fmt.Errorf("find table: %w", err)
	}
	if table == nil {
		log.Printf("[nft] WARNING: table %q not found; snapshot not applied", m.tableName)
		return nil
	}

	ipSet4, err := m.findSetByName(conn, table, tylerIPSetName)
	if err != nil {
		return fmt.Errorf("find IPv4 set: %w", err)
	}
	ipSet6, err := m.findSetByName(conn, table, tylerIPSetNameV6)
	if err != nil {
		return fmt.Errorf("find IPv6 set: %w", err)
	}
	if ipSet4 == nil && ipSet6 == nil {
		log.Printf("[nft] WARNING: IP sets not found; snapshot not applied (run Ensure first)")
		return nil
	}

	v4Elements, v6Elements, skipped := parseIPElements(ips)
	if skipped > 0 {
		log.Printf("[nft] WARNING: skipped %d invalid or unsupported allowlist entries", skipped)
	}
	if len(v4Elements) > 0 && ipSet4 == nil {
		log.Printf("[nft] WARNING: %d IPv4 entries dropped — table family does not carry IPv4", len(v4Elements))
	}
	if len(v6Elements) > 0 && ipSet6 == nil {
		log.Printf("[nft] WARNING: %d IPv6 entries dropped — table family does not carry IPv6", len(v6Elements)/2)
	}

	// Atomic: flush existing elements then add new ones in one transaction.
	if ipSet4 != nil {
		conn.FlushSet(ipSet4)
		if len(v4Elements) > 0 {
			if err := conn.SetAddElements(ipSet4, v4Elements); err != nil {
				return fmt.Errorf("set add IPv4 elements: %w", err)
			}
		}
	}
	if ipSet6 != nil {
		conn.FlushSet(ipSet6)
		if len(v6Elements) > 0 {
			if err := conn.SetAddElements(ipSet6, v6Elements); err != nil {
				return fmt.Errorf("set add IPv6 elements: %w", err)
			}
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush snapshot: %w", err)
	}

	log.Printf("[nft] applied snapshot: %d IPv4, %d IPv6", len(v4Elements), len(v6Elements)/2)
	return nil
}

func (m *Manager) ensureStaticSet(conn *nftables.Conn, table *nftables.Table, name string, keyType nftables.SetDatatype, nets []*net.IPNet, supported, keep bool) (*nftables.Set, error) {
	if keep {
		existing, err := m.findSetByName(conn, table, name)
		if err != nil {
			return nil, err
		}
		if existing != nil {
			elements, err := conn.GetSetElements(existing)
			if err != nil {
				return nil, fmt.Errorf("get elements of %q: %w", name, err)
			}
			if len(elements) > 0 {
				return existing, nil
			}
		}
	}

	if len(nets) > 0 && supported {
		set, err := m.findOrCreateSet(conn, table, name, keyType, true)
		if err != nil {
			return nil, fmt.Errorf("ensure static set %q: %w", name, err)
		}
		if err := m.applyStaticSet(conn, set, nets); err != nil {
			return nil, fmt.Errorf("apply static set %q: %w", name, err)
		}
		return set, nil
	}

	existing, _ := m.findSetByName(conn, table, name)
	if existing != nil {
		conn.FlushSet(existing)
		if err := conn.Flush(); err != nil {
			log.Printf("[nft] WARNING: flush stale static set %q: %v", name, err)
		}
	}
	return nil, nil
}

// findOrCreateSet re-fetches the set after creation to get the kernel-assigned
// handle.
func (m *Manager) findOrCreateSet(conn *nftables.Conn, table *nftables.Table, name string, keyType nftables.SetDatatype, interval bool) (*nftables.Set, error) {
	s, err := m.findSetByName(conn, table, name)
	if err != nil {
		return nil, fmt.Errorf("find set %q: %w", name, err)
	}
	if s != nil {
		return s, nil
	}

	log.Printf("[nft] creating set %q", name)
	s = &nftables.Set{
		Table:    table,
		Name:     name,
		KeyType:  keyType,
		Interval: interval,
	}
	if err := conn.AddSet(s, nil); err != nil {
		return nil, fmt.Errorf("add set %q: %w", name, err)
	}
	if err := conn.Flush(); err != nil {
		return nil, fmt.Errorf("flush set %q creation: %w", name, err)
	}
	s, err = m.findSetByName(conn, table, name)
	if err != nil {
		return nil, fmt.Errorf("re-fetch set %q: %w", name, err)
	}
	if s == nil {
		return nil, fmt.Errorf("set %q not found after creation", name)
	}
	return s, nil
}

func (m *Manager) applyPortSet(conn *nftables.Conn, portSet *nftables.Set) error {
	elements := make([]nftables.SetElement, 0, len(m.ports)*2)
	for _, r := range m.ports {
		start := make([]byte, 2)
		end := make([]byte, 2)
		binary.BigEndian.PutUint16(start, r.Start)
		binary.BigEndian.PutUint16(end, r.End+1) // exclusive upper bound
		elements = append(elements,
			nftables.SetElement{Key: start},
			nftables.SetElement{Key: end, IntervalEnd: true},
		)
	}

	conn.FlushSet(portSet)
	if len(elements) > 0 {
		if err := conn.SetAddElements(portSet, elements); err != nil {
			return fmt.Errorf("set add port elements: %w", err)
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush port set: %w", err)
	}
	return nil
}

func (m *Manager) applyStaticSet(conn *nftables.Conn, staticSet *nftables.Set, nets []*net.IPNet) error {
	elements := netsToElements(nets)

	conn.FlushSet(staticSet)
	if len(elements) > 0 {
		if err := conn.SetAddElements(staticSet, elements); err != nil {
			return fmt.Errorf("set add static elements: %w", err)
		}
	}
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush static set: %w", err)
	}
	return nil
}

func (m *Manager) ensureChainRules(conn *nftables.Conn, table *nftables.Table, chain *nftables.Chain, accepts []acceptRule) error {
	rules, err := conn.GetRules(table, chain)
	if err != nil {
		return fmt.Errorf("get chain rules: %w", err)
	}

	expected := make(map[string]bool, len(accepts))
	for _, a := range accepts {
		expected[a.set.Name] = true
	}

	managed := map[string]bool{
		tylerIPSetName:       true,
		tylerIPSetNameV6:     true,
		tylerStaticSetName:   true,
		tylerStaticSetNameV6: true,
	}

	present := make(map[string]bool, len(managed))
	hasDrop := false
	for _, rule := range rules {
		for name := range managed {
			if ruleLooksUpSet(rule, name) {
				present[name] = true
			}
		}
		if ruleIsVerdict(rule, expr.VerdictDrop) {
			hasDrop = true
		}
	}

	ok := hasDrop
	for name := range expected {
		if !present[name] {
			ok = false
		}
	}
	for name := range present {
		if !expected[name] {
			ok = false
		}
	}
	if ok {
		return nil
	}

	log.Printf("[nft] rebuilding rules in chain %q", chain.Name)

	// Delete all existing rules and re-add in correct order, atomically.
	for _, rule := range rules {
		if err := conn.DelRule(rule); err != nil {
			return fmt.Errorf("queue del chain rule: %w", err)
		}
	}
	for _, a := range accepts {
		conn.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: allowRuleExprs(a.set, a.family),
		})
	}
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictDrop}},
	})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush chain rule rebuild: %w", err)
	}
	return nil
}

func ruleLooksUpSet(rule *nftables.Rule, setName string) bool {
	for _, e := range rule.Exprs {
		if l, ok := e.(*expr.Lookup); ok {
			return l.SetName == setName
		}
	}
	return false
}

func ruleIsVerdict(rule *nftables.Rule, kind expr.VerdictKind) bool {
	for _, e := range rule.Exprs {
		if v, ok := e.(*expr.Verdict); ok {
			return v.Kind == kind
		}
	}
	return false
}

func (m *Manager) findTable(conn *nftables.Conn) (*nftables.Table, error) {
	tables, err := conn.ListTablesOfFamily(m.tableFamily)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == m.tableName {
			return t, nil
		}
	}
	return nil, nil
}

func (m *Manager) findSetByName(conn *nftables.Conn, table *nftables.Table, name string) (*nftables.Set, error) {
	sets, err := conn.GetSets(table)
	if err != nil {
		return nil, fmt.Errorf("get sets: %w", err)
	}
	for _, s := range sets {
		if s.Name == name {
			return s, nil
		}
	}
	return nil, nil
}

func (m *Manager) findChain(conn *nftables.Conn, table *nftables.Table, name string) (*nftables.Chain, error) {
	chains, err := conn.ListChains()
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}
	for _, c := range chains {
		if c.Table != nil && c.Table.Name == table.Name && c.Table.Family == table.Family && c.Name == name {
			return c, nil
		}
	}
	return nil, nil
}

func (m *Manager) jumpRuleExists(conn *nftables.Conn, table *nftables.Table) (bool, error) {
	inputChain, err := m.findChain(conn, table, "input")
	if err != nil {
		return false, fmt.Errorf("find input chain: %w", err)
	}
	if inputChain == nil {
		return false, nil
	}
	rules, err := conn.GetRules(table, inputChain)
	if err != nil {
		return false, fmt.Errorf("get input chain rules: %w", err)
	}
	return slices.ContainsFunc(rules, func(r *nftables.Rule) bool {
		return ruleJumpsTo(r, tylerChainName)
	}), nil
}

func (m *Manager) ensureJumpRule(conn *nftables.Conn, table *nftables.Table, portSet *nftables.Set) error {
	inputChain, err := m.findChain(conn, table, "input")
	if err != nil {
		return fmt.Errorf("find input chain: %w", err)
	}
	if inputChain == nil {
		log.Printf("[nft] WARNING: \"input\" chain not found in table %q; jump rule not added", m.tableName)
		return nil
	}

	rules, err := conn.GetRules(table, inputChain)
	if err != nil {
		return fmt.Errorf("get input chain rules: %w", err)
	}

	for i, rule := range rules {
		if ruleJumpsTo(rule, tylerChainName) {
			if i < len(rules)-2 {
				log.Printf("[nft] WARNING: jump rule for %q is at position %d/%d — consider moving it after base accept rules", tylerChainName, i+1, len(rules))
			}
			return nil
		}
	}

	log.Printf("[nft] adding jump rule: tcp dport @%s jump %s", tylerPortSetName, tylerChainName)
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: inputChain,
		Exprs: jumpRuleExprs(portSet),
	})
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("flush jump rule: %w", err)
	}
	return nil
}

func ruleJumpsTo(rule *nftables.Rule, chainName string) bool {
	for _, e := range rule.Exprs {
		if v, ok := e.(*expr.Verdict); ok {
			return v.Kind == expr.VerdictJump && v.Chain == chainName
		}
	}
	return false
}

// jumpRuleExprs returns the expressions for
// "tcp dport @the_tyler_ports jump the_tyler_allowlist".
func jumpRuleExprs(portSet *nftables.Set) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		// Load destination port (transport header, offset 2, 2 bytes).
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseTransportHeader,
			Offset:       2,
			Len:          2,
		},
		&expr.Lookup{
			SourceRegister: 1,
			SetName:        portSet.Name,
			SetID:          portSet.ID,
		},
		&expr.Verdict{Kind: expr.VerdictJump, Chain: tylerChainName},
	}
}

// allowRuleExprs returns the expressions for "<family> saddr @<set> accept" in
// an inet table. The meta nfproto check restricts matching to the given family,
// which is required in inet tables and harmless in single-family tables.
func allowRuleExprs(set *nftables.Set, family byte) []expr.Any {
	// IPv6 source address is at network-header offset 8 (16 bytes); IPv4 is at
	// offset 12 (4 bytes).
	var offset, length uint32 = 12, 4
	if family == unix.NFPROTO_IPV6 {
		offset, length = 8, 16
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{
			DestRegister: 1,
			Base:         expr.PayloadBaseNetworkHeader,
			Offset:       offset,
			Len:          length,
		},
		&expr.Lookup{
			SourceRegister: 1,
			SetName:        set.Name,
			SetID:          set.ID,
		},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}
}

func parseIPElements(ips []string) (v4, v6 []nftables.SetElement, skipped int) {
	for _, entry := range ips {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			skipped++
			continue
		}

		if strings.ContainsRune(entry, '/') {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				skipped++
				continue
			}
			prefix = prefix.Masked()
			if prefix.Addr().Unmap().Is4() {
				// The IPv4 set is non-interval and cannot hold ranges; the web
				// app only ever emits single IPv4 hosts, so a v4 CIDR is
				// unexpected. Skip it rather than silently widen access.
				skipped++
				continue
			}
			elems := prefixIntervalElements(prefix)
			if elems == nil {
				skipped++
				continue
			}
			v6 = append(v6, elems...)
			continue
		}

		addr, err := netip.ParseAddr(entry)
		if err != nil {
			skipped++
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			v4 = append(v4, nftables.SetElement{Key: addr.AsSlice()})
			continue
		}
		elems := prefixIntervalElements(netip.PrefixFrom(addr.WithZone(""), 128))
		if elems == nil {
			skipped++
			continue
		}
		v6 = append(v6, elems...)
	}
	return v4, v6, skipped
}

func netsToElements(nets []*net.IPNet) []nftables.SetElement {
	elements := make([]nftables.SetElement, 0, len(nets)*2)
	for _, ipNet := range nets {
		p, ok := ipNetToPrefix(ipNet)
		if !ok {
			continue
		}
		elems := prefixIntervalElements(p)
		if elems == nil {
			continue
		}
		elements = append(elements, elems...)
	}
	return elements
}

// prefixIntervalElements encodes a network prefix as two half-open interval
// elements:
//
//	{Key: network address}                       // start (inclusive)
//	{Key: lastAddress + 1, IntervalEnd: true}    // end   (exclusive)
//
// Returns nil if the prefix spans to the very end of its address space (its
// exclusive upper bound would overflow).
func prefixIntervalElements(p netip.Prefix) []nftables.SetElement {
	p = p.Masked()
	start := p.Addr().AsSlice()
	end := lastAddr(p).Next()
	if !end.IsValid() {
		return nil
	}
	return []nftables.SetElement{
		{Key: start},
		{Key: end.AsSlice(), IntervalEnd: true},
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		lo := i * 8
		if bits >= lo+8 {
			continue
		}
		hostBits := 8
		if bits > lo {
			hostBits = lo + 8 - bits
		}
		b[i] |= byte(0xff >> (8 - hostBits))
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func ipNetToPrefix(n *net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones), true
}

func splitNetsByFamily(nets []*net.IPNet) (v4, v6 []*net.IPNet) {
	for _, n := range nets {
		if n.IP.To4() != nil {
			v4 = append(v4, n)
		} else {
			v6 = append(v6, n)
		}
	}
	return v4, v6
}

// This client is the enforcement point and does not assume the server has
// already validated its payload: a bad row reaching the database directly, an
// older server build, or a compromised server must not be able to open the
// firewall. The default route is therefore rejected here as well as server-side,
// and IPv4-mapped IPv6 forms are unmapped rather than being masked as 128-bit
// addresses (which would silently widen a single host to a huge range).
func parseServerCIDRs(cidrs []string) (v4, v6 []*net.IPNet) {
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}

		var p netip.Prefix
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			if addr.Zone() != "" {
				log.Printf("[nft] WARNING: skipping server CIDR with zone %q", raw)
				continue
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			p, err = netip.ParsePrefix(s)
			if err != nil {
				log.Printf("[nft] WARNING: skipping invalid server CIDR %q: %v", raw, err)
				continue
			}
			if p.Addr().Is4In6() || p.Addr().Zone() != "" {
				log.Printf("[nft] WARNING: skipping ambiguous server CIDR %q", raw)
				continue
			}
		}
		if p.Bits() == 0 {
			log.Printf("[nft] WARNING: refusing default-route server CIDR %q — would allow all traffic", raw)
			continue
		}

		ipNet := prefixToIPNet(p.Masked())
		if p.Addr().Is4() {
			v4 = append(v4, ipNet)
		} else {
			v6 = append(v6, ipNet)
		}
	}
	return v4, v6
}

// concatNets returns a new slice containing all networks from a then b, without
// mutating either input.
func concatNets(a, b []*net.IPNet) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out
}

// consolidateNets keeps overlapping/duplicate CIDRs — legal in our input,
// illegal in an nftables interval set — from reaching the kernel.
func consolidateNets(nets []*net.IPNet) []*net.IPNet {
	if len(nets) == 0 {
		return nil
	}
	var b netipx.IPSetBuilder
	for _, n := range nets {
		p, ok := ipNetToPrefix(n)
		if !ok {
			continue
		}
		b.AddPrefix(p.Masked())
	}
	set, err := b.IPSet()
	if err != nil {
		log.Printf("[nft] WARNING: consolidate nets failed, using unmerged list: %v", err)
		return nets
	}
	prefixes := set.Prefixes()
	out := make([]*net.IPNet, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, prefixToIPNet(p))
	}
	return out
}

func prefixToIPNet(p netip.Prefix) *net.IPNet { return netipx.PrefixIPNet(p) }
