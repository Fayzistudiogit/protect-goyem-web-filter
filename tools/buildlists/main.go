// buildlists compiles plain-text domain lists into the gzip files that are
// embedded in steadfast.exe.
//
//	go run ./tools/buildlists -src <K9 repo>/lists/categories -extra pornography=hagezi-nsfw.txt -out assets/lists
//
// Every <src>/<category>/domains.txt becomes <out>/<category>.txt.gz.
// -extra merges additional files (hosts, plain or adblock syntax) into a category.
package main

import (
	"bufio"
	"compress/gzip"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"steadfast/internal/blocklist"
)

type extras []string

func (e *extras) String() string     { return strings.Join(*e, ",") }
func (e *extras) Set(v string) error { *e = append(*e, v); return nil }

func main() {
	src := flag.String("src", "", "categories directory (one folder per category with domains.txt)")
	out := flag.String("out", "assets/lists", "output directory")
	var ex extras
	flag.Var(&ex, "extra", "category=file to merge (repeatable)")
	flag.Parse()

	sets := map[string]map[string]struct{}{}
	add := func(cat, path string) {
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "skip:", err)
			return
		}
		defer f.Close()
		if sets[cat] == nil {
			sets[cat] = map[string]struct{}{}
		}
		blocklist.ParseList(f, func(d string) { sets[cat][d] = struct{}{} })
	}
	if *src != "" {
		entries, err := os.ReadDir(*src)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, e := range entries {
			if e.IsDir() {
				add(e.Name(), filepath.Join(*src, e.Name(), "domains.txt"))
			}
		}
	}
	for _, x := range ex {
		cat, path, ok := strings.Cut(x, "=")
		if !ok {
			fmt.Fprintln(os.Stderr, "bad -extra", x)
			os.Exit(2)
		}
		add(cat, path)
	}
	// Built-in curated categories.
	for cat, doms := range blocklist.BuiltinLists {
		if sets[cat] == nil {
			sets[cat] = map[string]struct{}{}
		}
		for _, d := range doms {
			sets[cat][d] = struct{}{}
		}
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	total := 0
	cats := make([]string, 0, len(sets))
	for c := range sets {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		if _, known := blocklist.CategoryIndex(cat); !known {
			fmt.Fprintln(os.Stderr, "warning: unknown category, skipped:", cat)
			continue
		}
		list := make([]string, 0, len(sets[cat]))
		for d := range sets[cat] {
			list = append(list, d)
		}
		sort.Strings(list)
		f, err := os.Create(filepath.Join(*out, cat+".txt.gz"))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
		w := bufio.NewWriter(zw)
		for _, d := range list {
			w.WriteString(d)
			w.WriteByte('\n')
		}
		w.Flush()
		zw.Close()
		f.Close()
		total += len(list)
		fmt.Printf("%-26s %9d\n", cat, len(list))
	}
	fmt.Printf("%-26s %9d\n", "TOTAL", total)
}
