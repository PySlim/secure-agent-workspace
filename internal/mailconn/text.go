package mailconn

import (
	"bytes"
	"io"
	"mime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-message"
	"github.com/emersion/go-message/charset"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const (
	maxDecoded = 4 << 20 // texto descodificado de una parte
	maxLine    = 500     // una cabecera
)

func equalFold(a, b string) bool { return strings.EqualFold(a, b) }

// fileName: nombre del adjunto, con las palabras codificadas (RFC 2047) que muchos clientes ponen ahí.
func fileName(p *imap.BodyStructureSinglePart) string {
	n := p.Filename()
	if d, err := (&mime.WordDecoder{CharsetReader: charset.Reader}).DecodeHeader(n); err == nil {
		n = d
	}
	return n
}

// decodePart deshace la codificación de transferencia y el juego de caracteres. Una parte cortada o mal codificada
// devuelve lo que se pudo leer.
func decodePart(p *imap.BodyStructureSinglePart, raw []byte) string {
	var h message.Header
	params := map[string]string{}
	if cs := p.Params["charset"]; cs != "" {
		params["charset"] = cs
	}
	h.SetContentType(p.MediaType(), params)
	h.Set("Content-Transfer-Encoding", p.Encoding)
	e, err := message.New(h, bytes.NewReader(raw))
	if e == nil || err != nil && !message.IsUnknownCharset(err) && !message.IsUnknownEncoding(err) {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(e.Body, maxDecoded))
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// invisible: caracteres que no se ven y sirven para esconder texto o alterar cómo se muestra (controles, marcas
// bidireccionales, etiquetas Unicode, relleno de ancho cero).
func invisible(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case unicode.IsControl(r),
		r == 0x00AD, r == 0x034F, r == 0x061C, r == 0x180E, r == 0xFEFF,
		r == 0x200B, r == 0x200E, r == 0x200F,
		r >= 0x202A && r <= 0x202E, r >= 0x2060 && r <= 0x206F,
		r >= 0xFFF9 && r <= 0xFFFB, r >= 0xE0000 && r <= 0xE0FFF:
		return true
	}
	return false
}

// clean normaliza un cuerpo: sin caracteres invisibles, sin espacios al final y con una línea en blanco como máximo.
func clean(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r', r == 0x2028, r == 0x2029:
			return '\n'
		case r == 0x00A0:
			return ' '
		case invisible(r):
			return -1
		}
		return r
	}, s)
	var b strings.Builder
	blank := 0
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimRight(l, " \t"); l == "" {
			blank++
			continue
		}
		if b.Len() > 0 {
			b.WriteString(strings.Repeat("\n", 1+min(blank, 1)))
		}
		blank = 0
		b.WriteString(l)
	}
	return b.String()
}

// line deja un valor de cabecera en una sola línea acotada.
func line(s string) string {
	s = strings.Join(strings.Fields(clean(s)), " ")
	if len(s) > maxLine {
		s = cutUTF8(s, maxLine) + "…"
	}
	return s
}

func cutUTF8(s string, n int) string {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// htmlText convierte HTML en texto: omite lo que el lector no ve (scripts, estilos, elementos ocultos) y muestra el
// destino de los enlaces http(s). ok es falso si no se pudo interpretar (p. ej. más de 512 elementos anidados).
func htmlText(src string) (text string, ok bool) {
	doc, err := html.Parse(strings.NewReader(src))
	if err != nil {
		return "", false
	}
	var b strings.Builder
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.TextNode:
			writeCollapsed(&b, n.Data)
			return
		case html.ElementNode:
			if hidden(n) {
				return
			}
		case html.CommentNode, html.DoctypeNode:
			return
		}
		block := isBlock(n.DataAtom)
		if block || n.DataAtom == atom.Br {
			newline(&b)
		}
		start := b.Len()
		if n.DataAtom == atom.Li {
			b.WriteString("- ")
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		switch n.DataAtom {
		case atom.A:
			if u := strings.TrimSpace(attr(n, "href")); (hasPrefixFold(u, "http://") || hasPrefixFold(u, "https://")) && !strings.Contains(b.String()[start:], u) {
				b.WriteString(" (" + cutURL(u) + ")")
			}
		case atom.Td, atom.Th:
			b.WriteString(" ")
		case atom.P, atom.Table, atom.H1, atom.H2, atom.H3, atom.Ul, atom.Ol, atom.Blockquote:
			newline(&b)
			b.WriteString("\n")
		}
		if block {
			newline(&b)
		}
	}
	walk(doc)
	return b.String(), true
}

func cutURL(u string) string {
	if len(u) > maxLine {
		return cutUTF8(u, maxLine) + "…"
	}
	return u
}

func hasPrefixFold(s, p string) bool { return len(s) >= len(p) && strings.EqualFold(s[:len(p)], p) }

func lastByte(b *strings.Builder) byte {
	if b.Len() == 0 {
		return '\n'
	}
	return b.String()[b.Len()-1]
}

func newline(b *strings.Builder) {
	if lastByte(b) != '\n' {
		b.WriteByte('\n')
	}
}

func writeCollapsed(b *strings.Builder, s string) {
	words := strings.Fields(s)
	if len(words) == 0 {
		if s != "" && lastByte(b) != '\n' && lastByte(b) != ' ' {
			b.WriteByte(' ')
		}
		return
	}
	if first, _ := utf8.DecodeRuneInString(s); unicode.IsSpace(first) && lastByte(b) != '\n' && lastByte(b) != ' ' {
		b.WriteByte(' ')
	}
	b.WriteString(strings.Join(words, " "))
	if last, _ := utf8.DecodeLastRuneInString(s); unicode.IsSpace(last) {
		b.WriteByte(' ')
	}
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

func hidden(n *html.Node) bool {
	switch n.DataAtom {
	case atom.Head, atom.Script, atom.Style, atom.Template, atom.Noscript, atom.Title, atom.Object, atom.Iframe, atom.Svg:
		return true
	}
	for _, a := range n.Attr {
		if a.Key == "hidden" {
			return true
		}
	}
	for _, d := range strings.Split(strings.ToLower(attr(n, "style")), ";") {
		k, v, _ := strings.Cut(d, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "!important"))
		switch k {
		case "display":
			if v == "none" {
				return true
			}
		case "visibility":
			if v == "hidden" || v == "collapse" {
				return true
			}
		case "font-size", "opacity", "max-height":
			if strings.Trim(v, "0.pxemrt% ") == "" && v != "" {
				return true
			}
		}
	}
	return false
}

func isBlock(a atom.Atom) bool {
	switch a {
	case atom.P, atom.Div, atom.Table, atom.Tr, atom.Ul, atom.Ol, atom.Li, atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6,
		atom.Blockquote, atom.Pre, atom.Hr, atom.Section, atom.Article, atom.Header, atom.Footer, atom.Address:
		return true
	}
	return false
}
