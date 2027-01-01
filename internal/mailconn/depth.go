package mailconn

const maxDepth = 200 // listas anidadas en una respuesta

// depthMeter mide el anidamiento de las respuestas IMAP antes de que lleguen a la biblioteca, que lee las estructuras
// MIME de forma recursiva, sin límite de profundidad y acumulando un error más largo en cada nivel: un mensaje con
// miles de partes anidadas agotaría la memoria del ejecutor. Sigue la gramática de RFC 9051: los paréntesis entre
// comillas o dentro de un literal ({N} y N bytes) no cuentan.
type depthMeter struct {
	depth, size      int64
	literal          int64 // bytes que faltan del literal en curso
	quoted, escaped  bool
	inSize, sizeDone bool // dentro de «{N», tras «}»
}

// ok procesa los bytes recibidos e informa si el anidamiento sigue dentro del límite.
func (d *depthMeter) ok(p []byte) bool {
	for i := 0; i < len(p); i++ {
		if d.literal > 0 {
			n := min(d.literal, int64(len(p)-i))
			d.literal -= n
			i += int(n) - 1
			continue
		}
		b := p[i]
		if d.quoted && b != '\n' {
			switch {
			case d.escaped:
				d.escaped = false
			case b == '\\':
				d.escaped = true
			case b == '"':
				d.quoted = false
			}
			continue
		}
		switch {
		case b == '\n':
			switch {
			case d.sizeDone:
				d.literal = d.size // la respuesta sigue tras el literal
			case d.quoted && d.depth > 0:
				return false // un texto entre comillas no puede contener un salto de línea
			default:
				d.depth = 0
			}
			d.quoted, d.escaped, d.inSize, d.sizeDone = false, false, false, false
			continue
		case b == '\r':
			continue
		case b == '{':
			d.inSize, d.sizeDone, d.size = true, false, 0
			continue
		case d.inSize && b >= '0' && b <= '9' && d.size < 1<<40:
			d.size = d.size*10 + int64(b-'0')
			continue
		case d.inSize && b == '+':
			continue
		case d.inSize && b == '}':
			d.inSize, d.sizeDone = false, true
			continue
		case b == '"':
			d.quoted = true
		case b == '(':
			if d.depth++; d.depth > maxDepth {
				return false
			}
		case b == ')':
			d.depth = max(d.depth-1, 0)
		}
		d.inSize, d.sizeDone = false, false
	}
	return true
}
