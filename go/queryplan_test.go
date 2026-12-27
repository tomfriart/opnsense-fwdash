package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A question about a period must read that period only. SQLite may prefer an
// index that suits the grouping (GROUP BY src) and then walks through every
// entry ever stored: writing GROUP BY +src keeps it on the index by time.
func TestQueriesOfAPeriodReadOnlyThatPeriod(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "x.db"), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer st.db.Close()
	period := regexp.MustCompile(`FROM (fw|alerts|traffic|clients|countries|peers|gw|fw_h|alerts_h|clients_h|countries_h|traffic_h|fw_src_h|fw_port_h)\s+WHERE ts>`)
	files, _ := filepath.Glob("*.go")
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			q, _ := strconv.Unquote(lit.Value)
			m := period.FindStringSubmatch(q)
			if m == nil || !strings.HasPrefix(strings.TrimSpace(q), "SELECT") {
				return true
			}
			q = strings.ReplaceAll(strings.ReplaceAll(q, "%[1]s", "ts/1000"), "IN ()", "IN (?,?)")
			args := make([]any, strings.Count(q, "?"))
			for i := range args {
				args[i] = 1
			}
			rows, err := st.db.Query("EXPLAIN QUERY PLAN "+q, args...)
			if err != nil {
				return true // a piece of a query that is put together elsewhere
			}
			defer rows.Close()
			checked++
			for rows.Next() {
				var a, b, c int
				var plan string
				if err := rows.Scan(&a, &b, &c, &plan); err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(plan, "SCAN "+m[1]) {
					t.Errorf("%s reads all of %s (%s):\n%s", fmt.Sprintf("%s:%d", f, set.Position(lit.Pos()).Line), m[1], plan, q)
				}
			}
			return true
		})
	}
	if checked < 40 {
		t.Errorf("only %d queries found to check", checked)
	}
	t.Logf("%d queries checked", checked)
}
