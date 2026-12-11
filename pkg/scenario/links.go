package scenario

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"auscultix-attack/pkg/model"
)

// links finds the interfaces that a finding belongs to.
type links struct {
	items  []model.InterfaceItem
	byFile map[string][]int // file -> interfaces found in it
	byBase map[string][]int // its last part -> the same, for reports with different roots
	byLoc  map[string][]int // file:line -> interfaces whose values pass there
	suffix bool             // the reports have different roots
	server []int            // servers with routes
	frames []int
}

func newLinks(items []model.InterfaceItem, findings []model.SASTFinding) *links {
	l := &links{items: items, byFile: map[string][]int{}, byBase: map[string][]int{}, byLoc: map[string][]int{}}
	for i, it := range items {
		for _, p := range ifacePaths(it) {
			f := slashed(p)
			l.byFile[f] = addOnce(l.byFile[f], i)
			l.byBase[path.Base(f)] = addOnce(l.byBase[path.Base(f)], i)
		}
		for _, fl := range it.Flows {
			l.byLoc[slashed(fl.Loc)] = addOnce(l.byLoc[slashed(fl.Loc)], i)
			for _, v := range fl.Values {
				for _, hop := range v.Chain {
					l.byLoc[slashed(hop.Loc)] = addOnce(l.byLoc[slashed(hop.Loc)], i)
				}
			}
		}
		if it.Spec != nil && it.Spec.HTTP != nil && len(it.Spec.HTTP.Routes) > 0 && isInbound(it) {
			l.server = append(l.server, i)
		}
		if it.Spec != nil && it.Spec.Frame != nil {
			l.frames = append(l.frames, i)
		}
	}
	delete(l.byLoc, "")
	l.suffix = !slices.ContainsFunc(findings, func(f model.SASTFinding) bool { return len(l.byFile[slashed(f.File)]) > 0 })
	return l
}

func addOnce(list []int, i int) []int {
	if n := len(list); n > 0 && list[n-1] == i {
		return list
	}
	return append(list, i)
}

func slashed(p string) string {
	return strings.TrimPrefix(strings.ReplaceAll(strings.ToLower(p), `\`, "/"), "./")
}

func ifacePaths(it model.InterfaceItem) []string {
	var out []string
	for _, p := range append([]string{it.File, it.Path}, it.Paths...) {
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func (l *links) in(file string) []int {
	f := slashed(file)
	if f == "" {
		return nil
	}
	if at := l.byFile[f]; len(at) > 0 || !l.suffix {
		return at
	}
	var out []int
	for _, i := range l.byBase[path.Base(f)] {
		if slices.ContainsFunc(ifacePaths(l.items[i]), func(p string) bool {
			return strings.HasSuffix(f, "/"+slashed(p)) || strings.HasSuffix(slashed(p), "/"+f)
		}) {
			out = append(out, i)
		}
	}
	return out
}

// at returns the interfaces whose values pass the line.
func (l *links) at(file string, line int) []int {
	loc := fmt.Sprintf("%s:%d", slashed(file), line)
	if at := l.byLoc[loc]; len(at) > 0 || !l.suffix {
		return at
	}
	var out []int
	for have, at := range l.byLoc {
		if strings.HasSuffix(have, "/"+loc) || strings.HasSuffix(loc, "/"+have) {
			out = append(out, at...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// A step in another function starts with where it is: [src/opts.c:getopts] path = argv[1];
var reStepFile = regexp.MustCompile(`^\[([^\[\]]+):[^:\[\]]*\] `)

func stepFiles(st model.TaintStep, def string) []string {
	out := []string{cmp.Or(st.File, def)}
	if m := reStepFile.FindStringSubmatch(st.Code); m != nil {
		out = append(out, m[1])
	}
	return out
}

// link returns the interfaces of a finding, those that take input first, and what the link is based on:
// dataflow (the data comes in there), same-file, guess (nothing but the kind fits) or none.
func (l *links) link(f model.SASTFinding) ([]model.InterfaceItem, string) {
	if len(l.items) == 0 {
		return nil, "none"
	}
	own := l.in(f.File)
	var from []int // where the data comes from, when that is another file
	for n, st := range f.TaintPath {
		for _, file := range stepFiles(st, f.File) {
			if n == 0 && slashed(file) != slashed(f.File) {
				from = append(from, l.in(file)...)
			}
		}
		if len(own) == 0 {
			from = append(from, l.at(cmp.Or(st.File, f.File), st.Line)...)
		}
	}
	if len(own) == 0 {
		from = append(from, l.at(f.File, f.Line)...)
	}
	switch {
	case len(from) > 0:
		return l.pick(append(from, own...)), "dataflow"
	case len(own) > 0:
		return l.pick(own), "same-file"
	}
	if f.Language == "c" || f.Language == "cpp" {
		if len(l.frames) > 0 {
			return l.pick(l.frames), "guess"
		}
	} else if len(l.server) > 0 && len(f.TaintPath) > 0 && reRequest.MatchString(f.TaintPath[0].Code) {
		return l.pick(l.server), "guess"
	}
	return nil, "none"
}

var reRequest = regexp.MustCompile(`\b(?:req|request|ctx)\.|getParameter|@(?:Request|Path)\w+|\$_(?:GET|POST|REQUEST|COOKIE)\b`)

func (l *links) pick(at []int) []model.InterfaceItem {
	at = slices.Clone(at)
	slices.Sort(at)
	at = slices.Compact(at)
	slices.SortStableFunc(at, func(a, b int) int { return rank(l.items[a]) - rank(l.items[b]) })
	out := make([]model.InterfaceItem, len(at))
	for n, i := range at {
		out[n] = l.items[i]
	}
	return out
}

func rank(it model.InterfaceItem) int {
	switch {
	case isInbound(it) && it.Spec != nil && it.Spec.HTTP != nil && len(it.Spec.HTTP.Routes) > 0:
		return 0
	case isInbound(it):
		return 1
	case isNetwork(it):
		return 2
	case it.Kind != "endpoint-config" && it.Kind != "config":
		return 3
	}
	return 4
}

func isInbound(it model.InterfaceItem) bool {
	return strings.Contains(strings.ToLower(it.Kind), "server") || strings.Contains(it.Direction, "수신") || strings.Contains(it.Direction, "서버")
}

// isNetwork: the interface goes over a network. Files, settings, serial ports and radio do not.
func isNetwork(it model.InterfaceItem) bool {
	if it.TLS != nil {
		return true
	}
	kind := strings.ToLower(it.Kind)
	for _, k := range []string{"http", "socket", "network", "messaging", "rpc"} {
		if strings.Contains(kind, k) {
			return true
		}
	}
	return false
}

// routeFor returns the route that a finding belongs to: the last one that starts before the line where the data comes
// in, or the first when that is not known.
func routeFor(it model.InterfaceItem, f model.SASTFinding) *model.HTTPRoute {
	if it.Spec == nil || it.Spec.HTTP == nil || len(it.Spec.HTTP.Routes) == 0 {
		return nil
	}
	line := 0
	mine := func(file string) bool {
		return slices.ContainsFunc(ifacePaths(it), func(p string) bool {
			a, b := slashed(p), slashed(file)
			return a == b || strings.HasSuffix(a, "/"+b) || strings.HasSuffix(b, "/"+a)
		})
	}
	for _, st := range f.TaintPath {
		if mine(cmp.Or(st.File, f.File)) {
			line = st.Line
			break
		}
	}
	if line == 0 && mine(f.File) {
		line = f.Line
	}
	routes := it.Spec.HTTP.Routes
	best := -1
	for i, r := range routes {
		if r.Line > 0 && r.Line <= line && (best < 0 || r.Line > routes[best].Line) {
			best = i
		}
	}
	return &routes[max(best, 0)]
}
