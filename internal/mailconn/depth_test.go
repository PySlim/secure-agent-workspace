package mailconn

import (
	"strings"
	"testing"
)

func TestProfundidad(t *testing.T) {
	deep := strings.Repeat("(", maxDepth+1)
	for name, x := range map[string]struct {
		in string
		ok bool
	}{
		"anidado":                   {"* 1 FETCH " + deep, false},
		"repartido en literales":    {"* " + strings.Repeat("(\"a\" {2}\r\n)) ", maxDepth+1), false},
		"comillas que cierran":      {"* " + strings.Repeat(`(")))" `, maxDepth+1), false},
		"comilla escapada":          {"* " + strings.Repeat(`("\")))" `, maxDepth+1), false},
		"salto entre comillas":      {"* (\"a\r\n)))\"", false},
		"muchas listas, sin anidar": {"* 1 FETCH (" + strings.Repeat(`("a" NIL)`, 5000) + ")\r\n", true},
		"dentro de un literal":      {"* 1 FETCH (BODY[1] {500}\r\n" + strings.Repeat("(", 500) + ")\r\n", true},
		"entre comillas":            {`* 1 FETCH ("` + deep + "\")\r\n", true},
		"texto libre":               {strings.Repeat("* OK don\"t :(\r\n", 500), true},
	} {
		whole, split := depthMeter{}, depthMeter{}
		got := true
		for i := range len(x.in) { // el resultado no depende de cómo llegan los bytes
			got = got && split.ok([]byte(x.in[i:i+1]))
		}
		if whole.ok([]byte(x.in)) != x.ok || got != x.ok {
			t.Errorf("%s: se esperaba %v", name, x.ok)
		}
	}
}
