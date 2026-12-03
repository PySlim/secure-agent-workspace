package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"example.com/secure-executor/internal/ws"
)

const domainUsage = "domain add DOMAIN…              let the workspaces reach DOMAIN (and its subdomains)\n" +
	"     domain rm DOMAIN… | ls          take your domains out / list the allowed ones and those projects ask for"

// runDomain manages the developer's own egress domains (WS_EXTRA_DOMAINS). Only the egress proxy is recreated after a
// change, so open workspaces and Claude sessions keep running. The agent cannot run it: it lives on the host.
func runDomain(args []string, stdout, _ io.Writer) error {
	usage := fmt.Errorf("usage:\n  ws %s", domainUsage)
	if len(args) == 0 {
		return usage
	}
	x, ps, err := lifecycle(stdout)
	if err != nil {
		return err
	}
	switch {
	case args[0] == "add" && len(args) > 1:
		return allowDomains(x, args[1:])
	case args[0] == "rm" && len(args) > 1:
		return removeDomains(x, args[1:])
	case args[0] == "ls" && len(args) == 1:
		return listDomains(x, ps)
	}
	return usage
}

// baseDomains reads the base list, or warns and goes on without it (the proxy may simply not be built yet).
func baseDomains(x *ws.Executor) []string {
	base, err := x.BaseDomains()
	if err != nil {
		fmt.Fprintf(x.Out, "⚠ %v\n", err)
	}
	return base
}

// allowDomains adds ds to the developer's domains and reloads the proxy.
func allowDomains(x *ws.Executor, ds []string) error {
	base := baseDomains(x)
	added, err := ws.AddDomains(x.Cfg, base, ds)
	if err != nil {
		return err
	}
	for _, d := range ds {
		if n, _ := ws.NormalizeDomain(d); !slices.Contains(added, n) {
			fmt.Fprintf(x.Out, "· %s is already allowed\n", n)
		}
	}
	if len(added) == 0 {
		return nil
	}
	fmt.Fprintf(x.Out, "✓ added: %s\n", strings.Join(added, " "))
	return reloadEgress(x)
}

func removeDomains(x *ws.Executor, ds []string) error {
	removed, absent, err := ws.RemoveDomains(x.Cfg, ds)
	if err != nil {
		return err
	}
	var base []string
	if len(absent) > 0 {
		base = baseDomains(x)
	}
	for _, d := range absent {
		if ws.DomainCovered(d, base) {
			fmt.Fprintf(x.Out, "· %s is in the base list of the egress image (for everyone), not one of yours\n", d)
		} else {
			fmt.Fprintf(x.Out, "· %s is not in your list (ws domain ls)\n", d)
		}
	}
	if len(removed) == 0 {
		return nil
	}
	fmt.Fprintf(x.Out, "✓ removed: %s\n", strings.Join(removed, " "))
	return reloadEgress(x)
}

func reloadEgress(x *ws.Executor) error {
	live, err := x.ReloadEgress()
	if err != nil {
		return fmt.Errorf("saved in %s, but the egress proxy could not be recreated: %v (ws start; ws logs egress)", x.Cfg.Path, err)
	}
	if live {
		fmt.Fprintln(x.Out, "✓ egress proxy reloaded; open workspaces keep running")
	} else {
		fmt.Fprintln(x.Out, "saved; the egress proxy is not running, it takes the list at the next «ws start»")
	}
	return nil
}

func listDomains(x *ws.Executor, ps *ws.Projects) error {
	base := baseDomains(x)
	out := x.Out
	section := func(title string, ds []string, empty string) {
		fmt.Fprintf(out, "%s\n", title)
		if len(ds) == 0 {
			fmt.Fprintf(out, "  %s\n", empty)
		}
		for _, d := range ds {
			fmt.Fprintf(out, "  %s\n", d)
		}
	}
	section("Base (egress image, for everyone):", base, "—")
	section("\nYours (ws domain add|rm):", x.Cfg.ExtraDomains, "none")
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	var missing []string
	for _, p := range ps.List {
		for _, d := range ws.MissingDomains(p.Domains, base, x.Cfg.ExtraDomains) {
			fmt.Fprintf(tw, "  %s\t%s\n", d, p.Name)
			if !slices.Contains(missing, d) {
				missing = append(missing, d)
			}
		}
	}
	if len(missing) > 0 {
		fmt.Fprintln(out, "\nAsked by your projects' manifests and not allowed yet:")
		tw.Flush()
		fmt.Fprintf(out, "Allow them with: ws domain add %s\n", strings.Join(missing, " "))
	}
	return nil
}
