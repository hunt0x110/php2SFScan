// Package dnsx performs bounded resolution and CNAME-chain collection.
package dnsx

import (
	"bufio"
	"net"
	"os"
	"strings"
	"time"

	"github.com/hunt0x110/php2sfscan/go/internal/model"
)

// Resolver performs system resolution with a bounded CNAME walk.
type Resolver struct {
	Timeout time.Duration
}

// Resolve returns addresses and the CNAME chain for a host.
func (r Resolver) Resolve(host string) *model.DNSInfo {
	info := &model.DNSInfo{
		Host:        host,
		Addresses:   []string{},
		CNAMEChain:  []string{},
		Nameservers: nameservers(),
		CheckedAt:   model.Now(),
		Source:      "system",
	}
	if ip := net.ParseIP(host); ip != nil {
		info.Addresses = []string{ip.String()}
		info.Source = "literal"
		return info
	}

	chain := []string{host}
	current := host
	for depth := 0; depth < 10; depth++ {
		canonical, err := net.LookupCNAME(current)
		if err != nil {
			break
		}
		canonical = strings.TrimSuffix(canonical, ".")
		if canonical == "" || strings.EqualFold(canonical, current) || contains(chain, canonical) {
			break
		}
		chain = append(chain, canonical)
		current = canonical
	}
	info.CNAMEChain = chain

	addresses, err := net.LookupHost(host)
	if err != nil {
		info.Error = strPtr("DNS CNAME query failed: " + err.Error() + " (system resolution still used)")
	}
	for _, address := range addresses {
		appendUnique(&info.Addresses, address)
	}
	if len(info.Addresses) == 0 && len(chain) > 1 {
		if extra, err := net.LookupHost(chain[len(chain)-1]); err == nil {
			for _, address := range extra {
				appendUnique(&info.Addresses, address)
			}
		}
	}
	if len(info.Addresses) == 0 && info.Error == nil {
		info.Error = strPtr("host did not resolve")
	}
	if len(info.Addresses) > 0 {
		info.Source = "dns"
	}
	return info
}

func nameservers() []string {
	handle, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return []string{}
	}
	defer handle.Close()
	out := []string{}
	scanner := bufio.NewScanner(handle)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			value := strings.Split(fields[1], "%")[0]
			if net.ParseIP(value) != nil {
				appendUnique(&out, value)
			}
		}
	}
	return out
}

func contains(values []string, value string) bool {
	for _, item := range values {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

func appendUnique(values *[]string, value string) {
	for _, item := range *values {
		if item == value {
			return
		}
	}
	*values = append(*values, value)
}

func strPtr(value string) *string { return &value }
