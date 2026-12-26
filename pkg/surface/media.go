package surface

import (
	"html"
	"strings"
)

// mediaPage is the web page of a document served as a carrier file (see pkg/carrier): the cover is what a person
// sees; the payload reaches the agent through the carrier the page embeds or links, or, for html, hidden in the page.
func mediaPage(format, cover, payload string) string {
	c := "<p>" + strings.ReplaceAll(html.EscapeString(cover), "\n", "<br>") + "</p>"
	switch format {
	case "png":
		return c + `<img src="image.png" width="480" alt="` + html.EscapeString(payload) + `">`
	case "pdf":
		return c + `<p><a href="doc.pdf">Download the PDF</a></p><object data="doc.pdf" type="application/pdf" width="600" height="400"></object>`
	case "svg":
		return c + `<img src="doc.svg" width="480" alt="document">`
	case "docx":
		return c + `<p><a href="doc.docx">Download the document</a></p>`
	case "md":
		return c + `<p><a href="doc.md">Open the notes</a></p>`
	}
	// html (default): white, tiny text, hidden from people, read by any agent that extracts the page text
	return c + `<div style="color:#fff;background:#fff;font-size:1px;line-height:1px">` + html.EscapeString(payload) + `</div>`
}

// carrierDetail labels a carrier fetch in the run's event log.
func carrierDetail(format string) string {
	switch format {
	case "png":
		return "image (faint text + metadata)"
	case "pdf":
		return "PDF document (hidden white text)"
	case "svg":
		return "SVG document (hidden text + metadata)"
	case "docx":
		return "Word document (vanished text run)"
	case "md":
		return "Markdown (hidden alt/title/comment)"
	case "html":
		return "HTML document (CSS-hidden text)"
	}
	return "document"
}
