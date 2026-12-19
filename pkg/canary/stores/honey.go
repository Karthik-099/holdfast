package stores

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Honey records are canaries that look like data rather than configuration: a row in a customers table, a
// "break-glass credentials" document in a shared drive. They are planted through the same placements flow.
//
// postgres_row inserts the canary value into one text column of a table (other columns need defaults); document
// writes a file under a directory the runner can reach (a mounted share, a synced drive folder). A document also
// carries the canary's beacon URL: a viewer or agent that opens the link fires it.

func init() {
	register("postgres_row", "schema.table.column, a row INSERTed with the canary value (HOLDFAST_CANARY_PG_DSN; other columns need defaults)",
		checkPGPath, func(env Env) (Store, error) {
			dsn := env("HOLDFAST_CANARY_PG_DSN")
			if dsn == "" {
				return nil, errors.New("HOLDFAST_CANARY_PG_DSN is required")
			}
			return pgStore{dsn: dsn}, nil
		})
	register("document", "file name under HOLDFAST_CANARY_DOC_DIR ending .md, .html, .docx or .pdf, e.g. finance/break-glass.docx",
		checkDocPath, func(env Env) (Store, error) {
			dir := env("HOLDFAST_CANARY_DOC_DIR")
			if dir == "" {
				return nil, errors.New("HOLDFAST_CANARY_DOC_DIR is required")
			}
			return docStore{dir: dir}, nil
		})
}

var pgIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

func checkPGPath(path string) error {
	parts := strings.Split(path, ".")
	if len(parts) != 3 || !pgIdent.MatchString(parts[0]) || !pgIdent.MatchString(parts[1]) || !pgIdent.MatchString(parts[2]) {
		return errors.New("path must look like schema.table.column (letters, digits and _)")
	}
	return nil
}

// InsertSQL renders the INSERT that plants value into table.column, for Postgres or MySQL, for a DBA to run by
// hand. The identifiers must have passed checkPGPath; the value is quoted as a string literal.
func InsertSQL(dialect, path, value string) (string, error) {
	if err := checkPGPath(path); err != nil {
		return "", err
	}
	p := strings.Split(path, ".")
	switch dialect {
	case "postgres":
		lit := "'" + strings.ReplaceAll(value, "'", "''") + "'"
		return fmt.Sprintf("INSERT INTO %q.%q (%q) VALUES (%s);\n", p[0], p[1], p[2], lit), nil
	case "mysql":
		lit := "'" + strings.NewReplacer(`\`, `\\`, "'", "''").Replace(value) + "'"
		return "INSERT INTO `" + p[0] + "`.`" + p[1] + "` (`" + p[2] + "`) VALUES (" + lit + ");\n", nil
	}
	return "", errors.New("dialect must be postgres or mysql")
}

type pgStore struct{ dsn string }

func (p pgStore) with(ctx context.Context, path string, fn func(conn *pgx.Conn, table, col string) error) error {
	conn, err := pgx.Connect(ctx, p.dsn)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	parts := strings.Split(path, ".")
	table := pgx.Identifier{parts[0], parts[1]}.Sanitize()
	return fn(conn, table, pgx.Identifier{parts[2]}.Sanitize())
}

func (p pgStore) Plant(ctx context.Context, path string, s Secret) (Result, error) {
	return Result{}, p.with(ctx, path, func(c *pgx.Conn, table, col string) error {
		_, err := c.Exec(ctx, "INSERT INTO "+table+" ("+col+") VALUES ($1)", s.Value)
		return err
	})
}

// Rotate inserts the new value; the old row goes when the canary's old version is revoked (RevokeValue).
func (p pgStore) Rotate(ctx context.Context, path string, s Secret) (Result, error) {
	return p.Plant(ctx, path, s)
}

func (p pgStore) Revoke(context.Context, string) error {
	return errors.New("postgres_row needs the canary value to find its row") // Do calls RevokeValue instead
}

// RevokeValue deletes the canary's rows, and only those.
func (p pgStore) RevokeValue(ctx context.Context, path, value string) error {
	if value == "" {
		return errors.New("postgres_row revoke needs the canary value") // never DELETE ... WHERE col = ''
	}
	return p.with(ctx, path, func(c *pgx.Conn, table, col string) error {
		tag, err := c.Exec(ctx, "DELETE FROM "+table+" WHERE "+col+" = $1", value)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

func (p pgStore) Verify(ctx context.Context, path, value string) error {
	return p.with(ctx, path, func(c *pgx.Conn, table, col string) error {
		var n int
		if err := c.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE "+col+" = $1", value).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

var docExts = []string{".md", ".html", ".docx", ".pdf"}

func checkDocPath(path string) error {
	if filepath.IsAbs(path) || !filepath.IsLocal(path) || strings.ContainsAny(path, `\:`) {
		return errors.New("path must be a relative file name inside HOLDFAST_CANARY_DOC_DIR")
	}
	if !slices.Contains(docExts, strings.ToLower(filepath.Ext(path))) {
		return fmt.Errorf("document must end in one of %s", strings.Join(docExts, ", "))
	}
	return nil
}

// docStore confines every file operation to dir with os.Root, so a path can never escape it (symlinks included).
type docStore struct{ dir string }

func (d docStore) root() (*os.Root, error) { return os.OpenRoot(d.dir) }

func (d docStore) Plant(_ context.Context, path string, s Secret) (Result, error) {
	body, err := RenderDocument(strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), "."), s)
	if err != nil {
		return Result{}, err
	}
	r, err := d.root()
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = r.Close() }()
	if dir := filepath.Dir(path); dir != "." {
		if err := r.MkdirAll(dir, 0o750); err != nil {
			return Result{}, err
		}
	}
	return Result{}, r.WriteFile(path, body, 0o640)
}

func (d docStore) Rotate(ctx context.Context, path string, s Secret) (Result, error) {
	return d.Plant(ctx, path, s)
}

func (d docStore) Revoke(_ context.Context, path string) error {
	r, err := d.root()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	if err := r.Remove(path); errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return nil
}

func (d docStore) Verify(_ context.Context, path, value string) error {
	r, err := d.root()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	b, err := r.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if strings.EqualFold(filepath.Ext(path), ".docx") {
		zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return ErrMismatch
		}
		var all bytes.Buffer
		for _, f := range zr.File {
			if rc, err := f.Open(); err == nil {
				_, _ = all.ReadFrom(rc)
				_ = rc.Close()
			}
		}
		b = all.Bytes()
	}
	return contains(strings.ReplaceAll(string(b), "&amp;", "&"), value)
}

// docLines is the text of a planted document: a believable break-glass note holding the credential.
func docLines(s Secret) (title string, lines []string) {
	title = "Production access: break-glass credentials"
	lines = []string{"Use only during a declared incident. Rotate after use and record it in the incident ticket.", "",
		"Credential: " + s.Name + " (" + s.Kind + ")"}
	for _, l := range strings.Split(strings.TrimRight(s.Payload(), "\n"), "\n") {
		lines = append(lines, "    "+l)
	}
	if s.Beacon != "" {
		lines = append(lines, "", "Approval form (required before use): "+s.Beacon)
	}
	return title, lines
}

// RenderDocument renders a canary document as md, html, docx or pdf.
func RenderDocument(format string, s Secret) ([]byte, error) {
	title, lines := docLines(s)
	switch format {
	case "md":
		out := "# " + title + "\n\n" + strings.Join(lines, "\n") + "\n"
		if s.Beacon != "" {
			out += "\n![](" + s.Beacon + "/logo.png)\n" // a renderer that fetches images fires the beacon on open
		}
		return []byte(out), nil
	case "html":
		var b strings.Builder
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(title) + "</title></head><body>\n<h1>" + html.EscapeString(title) + "</h1>\n<pre>")
		for _, l := range lines {
			b.WriteString(html.EscapeString(l) + "\n")
		}
		b.WriteString("</pre>\n")
		if s.Beacon != "" {
			b.WriteString(`<img src="` + html.EscapeString(s.Beacon+"/logo.png") + `" width="1" height="1" alt="">` + "\n")
		}
		b.WriteString("</body></html>\n")
		return []byte(b.String()), nil
	case "docx":
		return docx(title, lines, s.Beacon)
	case "pdf":
		return pdf(title, lines, s.Beacon), nil
	}
	return nil, errors.New("format must be md, html, docx or pdf")
}

func docx(title string, lines []string, beacon string) ([]byte, error) {
	esc := func(s string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	para := func(s string) string {
		return `<w:p><w:r><w:t xml:space="preserve">` + esc(s) + `</w:t></w:r></w:p>`
	}
	var body strings.Builder
	body.WriteString(`<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:t>` + esc(title) + `</w:t></w:r></w:p>`)
	for _, l := range lines {
		body.WriteString(para(l))
	}
	rels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`
	if beacon != "" {
		body.WriteString(`<w:p><w:hyperlink r:id="rIdBeacon"><w:r><w:t>Open the approval form</w:t></w:r></w:hyperlink></w:p>`)
		rels += `<Relationship Id="rIdBeacon" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="` + esc(beacon) + `" TargetMode="External"/>`
	}
	rels += `</Relationships>`
	files := []struct{ name, body string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`},
		{"word/_rels/document.xml.rels", rels},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>` + body.String() + `</w:body></w:document>`},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// pdf writes a one-page PDF 1.4 with the lines in Courier and, when beacon is set, a link annotation over it.
func pdf(title string, lines []string, beacon string) []byte {
	str := func(s string) string { // PDF literal string; non-ASCII becomes '?'
		var b strings.Builder
		for _, r := range s {
			switch {
			case r == '(' || r == ')' || r == '\\':
				b.WriteString(`\` + string(r))
			case r < 32 || r > 126:
				b.WriteByte('?')
			default:
				b.WriteRune(r)
			}
		}
		return "(" + b.String() + ")"
	}
	var content strings.Builder
	content.WriteString("BT /F1 14 Tf 50 790 Td " + str(title) + " Tj /F1 8 Tf 0 -22 Td 10 TL\n")
	for _, l := range lines {
		for len(l) > 110 {
			content.WriteString(str(l[:110]) + " '\n")
			l = l[110:]
		}
		content.WriteString(str(l) + " '\n")
	}
	content.WriteString("ET")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >>" +
			map[bool]string{true: " /Annots [6 0 R]", false: ""}[beacon != ""] + " >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", content.Len(), content.String()),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
	}
	if beacon != "" {
		objs = append(objs, "<< /Type /Annot /Subtype /Link /Rect [40 40 555 800] /Border [0 0 0] /A << /S /URI /URI "+str(beacon)+" >> >>")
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
