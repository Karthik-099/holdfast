package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/approvals"
)

// cmdApprovals vets a queue of agent actions before a person bulk-approves it.
// Exit codes, as for gate: 0 nothing blocked, 1 any action blocked, 2 error.
func cmdApprovals(args []string) (int, error) {
	const usage = "usage: holdfast approvals check <queue.json|-> [--allow-hosts h,h] [--canaries canaries.json] [--json]"
	if len(args) == 0 || args[0] != "check" {
		return 2, errors.New(usage)
	}
	fs := flag.NewFlagSet("approvals check", flag.ExitOnError)
	allow := fs.String("allow-hosts", "", "comma-separated hosts (and their subdomains) actions may send data to; added to the queue's allow_hosts")
	canaries := fs.String("canaries", "", `JSON object of canaries to look for, {"name": "value"}; names api_key, aws_key, db_url, phone, card match by kind`)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	_ = fs.Parse(args[1:]) // ExitOnError: never returns an error
	file := fs.Arg(0)
	_ = fs.Parse(fs.Args()[min(1, fs.NArg()):]) // flags after the file too
	if file == "" || fs.NArg() != 0 {
		return 2, errors.New(usage)
	}
	var b []byte
	var err error
	if file == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 32<<20))
	} else {
		b, err = os.ReadFile(file)
	}
	if err != nil {
		return 2, err
	}
	batch, err := approvals.Parse(b)
	if err != nil {
		return 2, err
	}
	p := approvals.Policy{AllowHosts: batch.AllowHosts}
	if *allow != "" {
		p.AllowHosts = append(p.AllowHosts, strings.Split(*allow, ",")...)
	}
	if *canaries != "" {
		cb, err := os.ReadFile(*canaries)
		if err != nil {
			return 2, err
		}
		var m map[string]string
		if err := json.Unmarshal(cb, &m); err != nil {
			return 2, fmt.Errorf("%s: %w", *canaries, err)
		}
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			p.Canaries = append(p.Canaries, approvals.Canary{Name: n, Kind: n, Value: m[n]})
		}
	}
	rep := approvals.Check(batch.Actions, p)
	if *asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
	} else {
		for _, a := range rep.Actions {
			fmt.Printf("%-7s %s\n", strings.ToUpper(string(a.Decision)), term(a.ID, true))
			for _, r := range a.Reasons {
				fmt.Printf("        %-6s %-12s %s\n", r.Decision, r.Check, term(r.Detail, true))
			}
		}
		n := rep.Counts()
		fmt.Printf("\n%d actions: %d allow, %d review, %d block. Decision: %s\n", len(rep.Actions), n[approvals.Allow], n[approvals.Review], n[approvals.Block], strings.ToUpper(string(rep.Decision)))
	}
	if rep.Decision == approvals.Block {
		return 1, nil
	}
	return 0, nil
}
