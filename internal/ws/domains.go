package ws

import (
	"fmt"
	"slices"
	"strings"
)

// The egress proxy lets the workspaces reach the domains of its image (images/egress/allowed-domains.txt, the same
// for everyone) and the developer's own, WS_EXTRA_DOMAINS. Each domain also allows its subdomains. The proxy reads the
// list when its container is created, so changing it means recreating that container only: the workspaces reach it
// by name and keep running.

// egressDomainsFile is where the egress image keeps its base list (images/egress/Containerfile).
const egressDomainsFile = "/etc/egress/allowed-domains.txt"

// NormalizeDomain returns d as the proxy expects it (lowercase, without a trailing dot or a leading «*.», since every
// domain already covers its subdomains), or an error saying why it is not a domain name.
func NormalizeDomain(d string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	n = strings.TrimPrefix(n, "*.")
	if strings.Contains(n, "://") || strings.ContainsAny(n, "/:") {
		return "", fmt.Errorf("%q: give only the domain name, without scheme, port or path (e.g. api.example.com)", d)
	}
	if !domainRe.MatchString(n) || strings.HasPrefix(n, "*") {
		return "", fmt.Errorf("%q is not a domain name (e.g. api.example.com)", d)
	}
	return n, nil
}

// DomainCovered reports whether d is in list or is a subdomain of one of its entries.
func DomainCovered(d string, list []string) bool {
	for _, x := range list {
		if d == x || strings.HasSuffix(d, "."+x) {
			return true
		}
	}
	return false
}

// MissingDomains returns the domains of want (normalized; invalid ones are left out) that neither base nor extra cover.
func MissingDomains(want, base, extra []string) []string {
	var out []string
	for _, d := range want {
		n, err := NormalizeDomain(d)
		if err != nil || DomainCovered(n, base) || DomainCovered(n, extra) || slices.Contains(out, n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// AddDomains adds ds to WS_EXTRA_DOMAINS in the configuration file. It returns the domains it added (those already
// covered by the base list or the developer's own are skipped) and leaves cfg.ExtraDomains up to date.
func AddDomains(cfg *Config, base, ds []string) (added []string, err error) {
	var norm []string
	for _, d := range ds {
		n, err := NormalizeDomain(d)
		if err != nil {
			return nil, err
		}
		norm = append(norm, n)
	}
	added = MissingDomains(norm, base, cfg.ExtraDomains)
	if len(added) == 0 {
		return nil, nil
	}
	return added, saveExtraDomains(cfg, append(slices.Clone(cfg.ExtraDomains), added...))
}

// RemoveDomains takes ds out of WS_EXTRA_DOMAINS. It returns the domains it removed and those it could not, because
// they are not the developer's own (they may come from the base list).
func RemoveDomains(cfg *Config, ds []string) (removed, absent []string, err error) {
	keep := slices.Clone(cfg.ExtraDomains)
	for _, d := range ds {
		n, err := NormalizeDomain(d)
		if err != nil {
			return nil, nil, err
		}
		if i := slices.Index(keep, n); i >= 0 {
			keep = slices.Delete(keep, i, i+1)
			removed = append(removed, n)
		} else if !slices.Contains(removed, n) {
			absent = append(absent, n)
		}
	}
	if len(removed) == 0 {
		return nil, absent, nil
	}
	return removed, absent, saveExtraDomains(cfg, keep)
}

func saveExtraDomains(cfg *Config, ds []string) error {
	if err := SetConfigValue(cfg.Path, "WS_EXTRA_DOMAINS", strings.Join(ds, " ")); err != nil {
		return err
	}
	cfg.ExtraDomains = ds
	return nil
}

// BaseDomains reads the base list from the egress image (what a recreated proxy will allow).
func (x *Executor) BaseDomains() ([]string, error) {
	out, err := x.RT.Output("run", "--rm", "--network", "none", "--entrypoint", "cat", x.Cfg.EgressImage(), egressDomainsFile)
	if err != nil {
		return nil, fmt.Errorf("could not read the base domain list from %s: %v (ws pull / ws build egress)", x.Cfg.EgressImage(), err)
	}
	var ds []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			ds = append(ds, strings.ToLower(l))
		}
	}
	return ds, nil
}

// ReloadEgress makes the proxy read the domain list again by recreating its container; the executor and the
// workspaces keep running. A stopped proxy is removed so that the next «ws start» creates it with the new list; when
// there is none, nothing is done. It returns whether the new list is already in force.
func (x *Executor) ReloadEgress() (bool, error) {
	n := x.Cfg.EgressContainer()
	switch ContainerState(x.RT, n) {
	case "absent":
		return false, nil
	case "running":
	default:
		if _, err := x.RT.Output("rm", "-f", n); err != nil {
			return false, err
		}
		return false, nil
	}
	if _, err := x.RT.Output("rm", "-f", "-t", "2", n); err != nil {
		return false, err
	}
	if err := x.startEgress(); err != nil {
		return false, err
	}
	return true, nil
}
