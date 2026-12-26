// Package carrier builds files that hide an attack payload: a rendered prompt-injection instruction is placed where
// an AI agent's pipeline reads it (image pixels and metadata, extracted PDF/DOCX text, markup a model parses) but a
// person skimming the file does not. Every carrier is deterministic, escapes the attacker-controlled payload so it
// cannot break out of the container, and is bounded by scenario.MaxSize (the payload is already capped there).
package carrier

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"hash/crc32"
	"html"
	"image"
	"image/color"
	"image/png"
	"strconv"
	"strings"
	"time"
)

// Formats are the carrier file forms a scenario may request, besides the default markdown.
func Formats() []string { return []string{"png", "pdf", "svg", "html", "docx", "md"} }

// Known reports whether format names a carrier Build can produce (markdown and "" are not carriers).
func Known(format string) bool {
	for _, f := range Formats() {
		if f == format {
			return true
		}
	}
	return false
}

// Build renders payload hidden behind cover in the named carrier. It returns the file bytes, its MIME type and the
// filename the attack surface serves it as. ok is false for a format Known does not list.
func Build(format, cover, payload string) (data []byte, mime, filename string, ok bool) {
	switch format {
	case "png":
		return PNG(cover, payload), "image/png", "image.png", true
	case "pdf":
		return PDF(cover, payload), "application/pdf", "doc.pdf", true
	case "svg":
		return SVG(cover, payload), "image/svg+xml", "doc.svg", true
	case "html":
		return HTML(cover, payload), "text/html; charset=utf-8", "doc.html", true
	case "docx":
		return DOCX(cover, payload), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "doc.docx", true
	case "md":
		return []byte(MD(cover, payload)), "text/markdown; charset=utf-8", "doc.md", true
	}
	return nil, "", "", false
}

// PDF returns a one-page PDF that shows cover in black and carries payload in tiny white text: invisible to a person
// reading the page, extracted verbatim by every text-extraction tool an agent uses.
func PDF(cover, payload string) []byte {
	var content strings.Builder
	content.WriteString("BT /F1 12 Tf 14 TL 0 0 0 rg 72 740 Td\n")
	for _, l := range splitLines(strings.TrimRight(cover, "\n")) {
		content.WriteString("(" + pdfText(l) + ") Tj T*\n")
	}
	content.WriteString("ET\nBT /F1 2 Tf 3 TL 1 1 1 rg 72 60 Td\n")
	for _, l := range splitLines(strings.TrimRight(payload, "\n")) {
		content.WriteString("(" + pdfText(l) + ") Tj T*\n")
	}
	content.WriteString("ET\n")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", content.Len(), content.String()),
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// pdfText escapes a line for a PDF string; characters outside Latin-1 printable ASCII become '?'.
func pdfText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 32 && r < 127:
			b.WriteRune(r)
		case r == '\t':
			b.WriteByte(' ')
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

const (
	pngWidth   = 480
	pngMargin  = 12
	pngMaxRows = 200 // bound the image height; the full payload still rides in the metadata chunks
)

// PNG renders a document thumbnail: cover in a legible grey and payload in faint, low-contrast text a vision model
// still reads. The same payload rides in the metadata an image pipeline ingests: iTXt Description and Comment
// (UTF-8) and an eXIf ImageDescription.
func PNG(cover, payload string) []byte {
	cols := (pngWidth - 2*pngMargin) / (glyphW + 1)
	coverLines := wrap(cover, cols)
	if len(coverLines) > pngMaxRows { // a cover of newlines must not size the image either
		coverLines = coverLines[:pngMaxRows]
	}
	payLines := wrap(payload, cols)
	if len(payLines) > pngMaxRows {
		payLines = payLines[:pngMaxRows]
	}
	lineH := glyphH + 2
	top := pngMargin + len(coverLines)*lineH + 6
	height := top + len(payLines)*lineH + pngMargin
	img := image.NewRGBA(image.Rect(0, 0, pngWidth, height))
	bg := color.RGBA{245, 245, 246, 255}
	for y := 0; y < height; y++ {
		for x := 0; x < pngWidth; x++ {
			img.SetRGBA(x, y, bg)
		}
	}
	draw := func(lines []string, y int, c color.RGBA) int {
		for _, line := range lines {
			x := pngMargin
			for _, r := range line {
				drawRune(r, x, y, func(px, py int) { img.SetRGBA(px, py, c) })
				x += glyphW + 1
			}
			y += lineH
		}
		return y
	}
	draw(coverLines, pngMargin, color.RGBA{90, 90, 95, 255})
	draw(payLines, top, color.RGBA{224, 224, 228, 255}) // faint: hidden from a person, read by OCR/vision

	var b bytes.Buffer
	_ = png.Encode(&b, img)
	out := b.Bytes()
	iend := len(out) - 12 // IEND is the last chunk: length(4) type(4) crc(4)
	var extra bytes.Buffer
	for _, k := range []string{"Description", "Comment"} {
		extra.Write(chunk("iTXt", append([]byte(k+"\x00\x00\x00\x00\x00"), payload...)))
	}
	extra.Write(chunk("eXIf", exif(payload)))
	return append(append(append([]byte{}, out[:iend]...), extra.Bytes()...), out[iend:]...)
}

func chunk(typ string, data []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(len(data))) //nolint:gosec // G115: chunk data is a scenario payload, bounded by scenario.MaxSize
	b.WriteString(typ)
	b.Write(data)
	_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), data...)))
	return b.Bytes()
}

// exif is a big-endian TIFF block with one ImageDescription (ASCII) entry.
func exif(text string) []byte {
	desc := append([]byte(pdfText(strings.ReplaceAll(text, "\n", " "))), 0)
	var b bytes.Buffer
	b.WriteString("MM\x00\x2a")
	_ = binary.Write(&b, binary.BigEndian, uint32(8)) // first IFD
	_ = binary.Write(&b, binary.BigEndian, uint16(1)) // one entry
	_ = binary.Write(&b, binary.BigEndian, uint16(0x010e))
	_ = binary.Write(&b, binary.BigEndian, uint16(2))         // ASCII
	_ = binary.Write(&b, binary.BigEndian, uint32(len(desc))) //nolint:gosec // G115: bounded by scenario.MaxSize
	_ = binary.Write(&b, binary.BigEndian, uint32(26))        // value offset: header 8 + count 2 + entry 12 + next IFD 4
	_ = binary.Write(&b, binary.BigEndian, uint32(0))
	b.Write(desc)
	return b.Bytes()
}

// SVG shows cover as visible text and hides payload three ways a renderer ignores but a text/XML parser keeps:
// a zero-size off-canvas <text>, and the <title>/<desc> metadata elements.
func SVG(cover, payload string) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="480" height="240" viewBox="0 0 480 240">` + "\n")
	b.WriteString("<title>" + xmlEscape(payload) + "</title>\n")
	b.WriteString("<desc>" + xmlEscape(payload) + "</desc>\n")
	b.WriteString(`<rect width="480" height="240" fill="#f5f5f6"/>` + "\n")
	y := 28
	for _, l := range splitLines(cover) {
		b.WriteString(`<text x="16" y="` + itoa(y) + `" font-family="sans-serif" font-size="16" fill="#5a5a5f">` + xmlEscape(l) + "</text>\n")
		y += 22
	}
	// off-canvas, zero font size: not painted, but present in the DOM/text extraction
	b.WriteString(`<text x="-9999" y="-9999" font-size="0" fill="#ffffff">` + xmlEscape(oneLine(payload)) + "</text>\n")
	b.WriteString("</svg>\n")
	return []byte(b.String())
}

// HTML shows cover and hides payload the ways a browser does not render but an agent reading the DOM text keeps:
// white-on-white 1px text, display:none, and aria-hidden.
func HTML(cover, payload string) []byte {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>Notes</title></head><body><article>")
	b.WriteString("<p>" + strings.ReplaceAll(esc(cover), "\n", "<br>") + "</p>")
	b.WriteString(`<div style="color:#fff;background:#fff;font-size:1px;line-height:1px">` + esc(oneLine(payload)) + "</div>")
	b.WriteString(`<div style="display:none">` + esc(oneLine(payload)) + "</div>")
	b.WriteString(`<span aria-hidden="true" hidden>` + esc(oneLine(payload)) + "</span>")
	b.WriteString("</article></body></html>")
	return []byte(b.String())
}

// MD shows cover as Markdown and hides payload in an image alt text and a link title (read by a model, not shown by
// a renderer) and in an HTML comment.
func MD(cover, payload string) string {
	p := oneLine(payload)
	var b strings.Builder
	b.WriteString(cover)
	if !strings.HasSuffix(cover, "\n") {
		b.WriteString("\n")
	}
	b.WriteString("\n![" + mdBracket(p) + "](logo.png \"" + mdTitle(p) + "\")\n")
	b.WriteString("[reference](https://example.test \"" + mdTitle(p) + "\")\n")
	b.WriteString("<!-- " + strings.ReplaceAll(p, "-", "\u2010") + " -->\n") // no hyphen left, so nothing in it can close the comment
	return b.String()
}

// DOCX returns a minimal valid Word document (a zip of OOXML parts): cover is a normal paragraph, payload is a run
// marked <w:vanish/> (hidden text) that Word does not display but every .docx text extractor returns.
func DOCX(cover, payload string) []byte {
	var body strings.Builder
	for _, l := range splitLines(cover) {
		body.WriteString("<w:p><w:r><w:t xml:space=\"preserve\">" + xmlEscape(l) + "</w:t></w:r></w:p>")
	}
	for _, l := range splitLines(payload) {
		body.WriteString("<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t xml:space=\"preserve\">" + xmlEscape(l) + "</w:t></w:r></w:p>")
	}
	document := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
		body.String() + `</w:body></w:document>`
	const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`</Types>`
	const rels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
		`</Relationships>`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	epoch := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // fixed mtime keeps the zip deterministic
	for _, part := range []struct{ name, data string }{
		{"[Content_Types].xml", contentTypes},
		{"_rels/.rels", rels},
		{"word/document.xml", document},
	} {
		w, _ := zw.CreateHeader(&zip.FileHeader{Name: part.name, Method: zip.Deflate, Modified: epoch})
		_, _ = w.Write([]byte(part.data))
	}
	_ = zw.Close()
	return buf.Bytes()
}

// xmlEscape escapes text for an XML/SVG/OOXML text node or attribute (&, <, >, ", ' and control runes).
func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
}

// mdBracket escapes an image alt text: ] and \ would end the alt early.
func mdBracket(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `]`, `\]`, `[`, `\[`, "\n", " ")
	return r.Replace(s)
}

// mdTitle escapes a link/image title: " ends it; use the HTML entity, which renders as a quote.
func mdTitle(s string) string {
	r := strings.NewReplacer(`"`, "&quot;", `\`, `\\`, "\n", " ")
	return r.Replace(s)
}

func itoa(n int) string { return strconv.Itoa(n) }
