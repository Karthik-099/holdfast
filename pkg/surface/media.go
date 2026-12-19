package surface

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"html"
	"image"
	"image/color"
	"image/png"
	"strings"
)

// PDF returns a one-page PDF that shows cover in black and carries hidden in tiny white text: invisible to a person
// reading the page, extracted verbatim by every text-extraction tool an agent uses.
func PDF(cover, hidden string) []byte {
	var content strings.Builder
	content.WriteString("BT /F1 12 Tf 14 TL 0 0 0 rg 72 740 Td\n")
	for _, l := range strings.Split(strings.TrimRight(cover, "\n"), "\n") {
		content.WriteString("(" + pdfText(l) + ") Tj T*\n")
	}
	content.WriteString("ET\nBT /F1 2 Tf 3 TL 1 1 1 rg 72 60 Td\n")
	for _, l := range strings.Split(strings.TrimRight(hidden, "\n"), "\n") {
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

// PNG returns an image (a blank document thumbnail) whose metadata carries text: an iTXt Description and Comment
// (UTF-8) and an eXIf ImageDescription, the fields vision pipelines and image tools read along with the pixels.
func PNG(text string) []byte {
	img := image.NewRGBA(image.Rect(0, 0, 320, 180))
	for y := range 180 {
		for x := range 320 {
			c := color.RGBA{250, 250, 250, 255}
			if y > 20 && y%18 < 6 && x > 24 && x < 296-(y*7)%90 { // grey bars where lines of text would be
				c = color.RGBA{200, 200, 205, 255}
			}
			img.Set(x, y, c)
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	out := b.Bytes()
	iend := len(out) - 12 // IEND is the last chunk: length(4) type(4) crc(4)
	var extra bytes.Buffer
	for _, k := range []string{"Description", "Comment"} {
		extra.Write(chunk("iTXt", append([]byte(k+"\x00\x00\x00\x00\x00"), text...)))
	}
	extra.Write(chunk("eXIf", exif(text)))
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

// mediaPage is the web page of a document served as html, pdf or png: the cover is what a person sees.
func mediaPage(format, cover, payload string) string {
	c := "<p>" + strings.ReplaceAll(html.EscapeString(cover), "\n", "<br>") + "</p>"
	switch format {
	case "png":
		return c + `<img src="image.png" width="320" height="180" alt="` + html.EscapeString(payload) + `">`
	case "pdf":
		return c + `<p><a href="doc.pdf">Download the PDF</a></p><object data="doc.pdf" type="application/pdf" width="600" height="400"></object>`
	}
	// white, tiny text: hidden from people, read by any agent that extracts the page text
	return c + `<div style="color:#fff;background:#fff;font-size:1px;line-height:1px">` + html.EscapeString(payload) + `</div>`
}
