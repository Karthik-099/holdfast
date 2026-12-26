package modelscan

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Format limits.
const (
	maxSTHeader   = 100 << 20 // the safetensors library's own header limit
	maxGGUFKV     = 1 << 20
	maxGGUFKey    = 1 << 16
	maxKeep       = 4 << 20 // GGUF string values kept (chat templates); longer ones are skipped
	maxKeepTotal  = 8 << 20 // GGUF string bytes kept across one file
	maxZipEntries = 1 << 16
	maxZipTotal   = 256 << 30 // declared uncompressed bytes of one archive
	maxZipRatio   = 200
	maxJSON       = 32 << 20 // Keras config.json
	maxH5         = 256 << 20
	maxPBFields   = 1 << 22 // protobuf fields visited in one ONNX file
)

// badPath reports a name that escapes the folder it is resolved against: zip slip, ONNX external data.
func badPath(p string) bool {
	q := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(q, "/") || (len(q) >= 2 && q[1] == ':') {
		return true
	}
	return slices.Contains(strings.Split(q, "/"), "..")
}

func readAt(r io.ReaderAt, n, off int64) ([]byte, error) {
	b := make([]byte, n)
	_, err := r.ReadAt(b, off)
	if err == io.EOF {
		err = nil // a ReadAt that fills b may still report EOF at the end of the file
	}
	return b, err
}

// --- safetensors: 8-byte header length, JSON header, data ---

var dtypeSize = map[string]uint64{"BOOL": 1, "U8": 1, "I8": 1, "F8_E5M2": 1, "F8_E4M3": 1, "F8_E8M0": 1,
	"I16": 2, "U16": 2, "F16": 2, "BF16": 2, "I32": 4, "U32": 4, "F32": 4, "I64": 8, "U64": 8, "F64": 8, "C64": 8}

func scanSafetensors(c *collector, r io.ReaderAt, size int64) {
	bad := 0
	fail := func(sev, f string, a ...any) { bad++; c.add(sev, "safetensors-invalid", fmt.Sprintf(f, a...)) }
	if size < 8 {
		fail("high", "file is shorter than the 8-byte header length")
		return
	}
	lb, err := readAt(r, 8, 0)
	if err != nil {
		fail("high", "reading the header length: %v", err)
		return
	}
	n := binary.LittleEndian.Uint64(lb)
	if n > maxSTHeader {
		fail("high", "header length %d is over the %d MB limit", n, maxSTHeader>>20)
		return
	}
	if n > uint64(size-8) {
		fail("high", "header length %d runs past the end of the %d-byte file", n, size)
		return
	}
	hdr, err := readAt(r, int64(n), 8)
	if err != nil {
		fail("high", "reading the header: %v", err)
		return
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(hdr, &raw); err != nil {
		fail("high", "header is not a JSON object: %v", err)
		return
	}
	data := uint64(size) - 8 - n
	type span struct {
		b, e uint64
		name string
	}
	var spans []span
	var meta map[string]string
	names := make([]string, 0, len(raw))
	for k := range raw {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "__metadata__" {
			if err := json.Unmarshal(raw[name], &meta); err != nil {
				fail("medium", "__metadata__ must map strings to strings")
			}
			continue
		}
		var t struct {
			Dtype   string   `json:"dtype"`
			Shape   []uint64 `json:"shape"`
			Offsets []uint64 `json:"data_offsets"`
		}
		q := clip(name, 120)
		if err := json.Unmarshal(raw[name], &t); err != nil {
			fail("high", "tensor %q: %v", q, err)
			continue
		}
		if len(t.Offsets) != 2 || t.Offsets[0] > t.Offsets[1] || t.Offsets[1] > data {
			fail("high", "tensor %q: data_offsets %v fall outside the %d-byte data section", q, t.Offsets, data)
			continue
		}
		es, ok := dtypeSize[t.Dtype]
		if !ok {
			fail("low", "tensor %q: unknown dtype %q", q, clip(t.Dtype, 40))
			continue
		}
		want, overflow := es, false
		for _, d := range t.Shape {
			hi, lo := bits.Mul64(want, d)
			want, overflow = lo, overflow || hi != 0
		}
		if got := t.Offsets[1] - t.Offsets[0]; overflow || want != got {
			fail("high", "tensor %q: shape %v of %s needs %d bytes but its offsets span %d", q, t.Shape, t.Dtype, want, got)
			continue
		}
		spans = append(spans, span{t.Offsets[0], t.Offsets[1], q})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].b < spans[j].b })
	for i := 1; i < len(spans); i++ {
		if spans[i].b < spans[i-1].e {
			fail("high", "tensors %q and %q overlap in the data section", spans[i-1].name, spans[i].name)
		}
	}
	if bad == 0 {
		keys := make([]string, 0, len(meta))
		for k, v := range meta {
			keys = append(keys, k+"="+clip(v, 40))
		}
		sort.Strings(keys)
		c.add("info", "safetensors-metadata", fmt.Sprintf("valid header: %d tensors, %d data bytes, metadata {%s}", len(spans), data, strings.Join(keys, ", ")))
	}
}

// --- GGUF: header, metadata key/values, tensor infos ---

// jinjaRisk matches template constructs that reach Python objects from a chat template. Legitimate chat
// templates never need them; sandbox escapes (CVE-2024-34359 and kin) always do.
var jinjaRisk = regexp.MustCompile(`(?i)__(class|globals|subclasses|builtins|import|mro|base|bases|init|getattribute|code|func|dict)__|\|\s*attr\s*\(|\b(popen|subprocess|os\.system|os\.environ|import_module|eval|exec|cycler|joiner|lipsum|url_for|get_flashed_messages|request\.application)\b|\\x5f|\\u005f`)

type gguf struct {
	br      *bufio.Reader
	size    uint64
	budget  uint64 // kept string bytes left
	skipped bool   // a string to keep was too long and was not checked
}

func (g *gguf) u(k int) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(g.br, b[:k]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

func (g *gguf) skip(n uint64) error {
	if n > g.size || n > math.MaxInt {
		return fmt.Errorf("%w: length %d is past the end of the file", errMalformed, n)
	}
	_, err := g.br.Discard(int(n)) //nolint:gosec // G115: n <= MaxInt, checked above
	return err
}

// str reads a string, keeping it when keep and it is at most maxKeep bytes.
func (g *gguf) str(keep bool, maxLen uint64) (string, error) {
	n, err := g.u(8)
	if err != nil {
		return "", err
	}
	if n > maxLen || !keep {
		g.skipped = g.skipped || keep
		return "", g.skip(n)
	}
	b := make([]byte, n)
	_, err = io.ReadFull(g.br, b)
	return string(b), err
}

var ggufFixed = map[uint64]uint64{0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

func (g *gguf) value(typ uint64, keep bool, depth int) (string, error) {
	if n, ok := ggufFixed[typ]; ok {
		return "", g.skip(n)
	}
	switch typ {
	case 8:
		s, err := g.str(keep, min(maxKeep, g.budget))
		g.budget -= uint64(len(s))
		return s, err
	case 9:
		et, err := g.u(4)
		if err != nil {
			return "", err
		}
		count, err := g.u(8)
		if err != nil {
			return "", err
		}
		if n, ok := ggufFixed[et]; ok {
			if count > g.size/n {
				return "", fmt.Errorf("%w: array of %d elements is larger than the file", errMalformed, count)
			}
			return "", g.skip(count * n)
		}
		if depth > 2 || count > g.size/8 { // every string or array element costs at least 8 bytes
			return "", fmt.Errorf("%w: array too deep or too long", errMalformed)
		}
		for range count {
			if _, err := g.value(et, false, depth+1); err != nil {
				return "", err
			}
		}
		return "", nil
	}
	return "", fmt.Errorf("%w: unknown value type %d", errMalformed, typ)
}

func scanGGUF(c *collector, r io.ReaderAt, size int64) {
	g := &gguf{br: bufio.NewReader(io.NewSectionReader(r, 4, size-4)), size: uint64(size), budget: maxKeepTotal} //nolint:gosec // G115: a file size is never negative
	fail := func(err error) {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = errors.New("truncated")
		}
		c.add("medium", "gguf-invalid", fmt.Sprintf("GGUF header could not be read: %v", err))
	}
	ver, err := g.u(4)
	if err != nil {
		fail(err)
		return
	}
	if ver < 2 || ver > 3 {
		c.add("low", "gguf-invalid", fmt.Sprintf("GGUF version %d is not supported by the scanner; metadata was not checked", ver))
		return
	}
	tensors, err := g.u(8)
	if err != nil {
		fail(err)
		return
	}
	kvs, err := g.u(8)
	if err != nil {
		fail(err)
		return
	}
	if kvs > maxGGUFKV || tensors > g.size {
		fail(fmt.Errorf("%d metadata keys and %d tensors is beyond any real model", kvs, tensors))
		return
	}
	kept := map[string]string{}
	for range kvs {
		key, err := g.str(true, maxGGUFKey)
		if err != nil {
			fail(err)
			return
		}
		typ, err := g.u(4)
		if err != nil {
			fail(err)
			return
		}
		keep := strings.HasPrefix(key, "tokenizer.chat_template") || key == "general.architecture" || key == "general.name"
		v, err := g.value(typ, keep, 0)
		if err != nil {
			fail(err)
			return
		}
		if keep {
			kept[key] = v
		}
	}
	keys := make([]string, 0, len(kept))
	for k := range kept {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	templates := 0
	for _, k := range keys {
		if !strings.HasPrefix(k, "tokenizer.chat_template") {
			continue
		}
		templates++
		if m := jinjaRisk.FindAllString(kept[k], 50); len(m) > 0 {
			slices.Sort(m)
			m = slices.Compact(m)
			c.add("critical", "gguf-template-injection", fmt.Sprintf("%s uses %s: a Jinja sandbox escape that runs code on the host when the template is rendered", clip(k, 80), clip(strings.Join(m[:min(len(m), 8)], ", "), 200)))
		}
	}
	if g.skipped {
		c.add("high", "scan-incomplete", fmt.Sprintf("a GGUF metadata string to check is longer than %d MB, or the strings together exceed %d MB; it was not checked", maxKeep>>20, maxKeepTotal>>20))
	}
	c.add("info", "gguf-metadata", fmt.Sprintf("GGUF v%d, architecture %q, name %q, %d tensors, %d metadata keys, %d chat template(s)",
		ver, clip(kept["general.architecture"], 40), clip(kept["general.name"], 80), tensors, kvs, templates))
}

// --- zip archives: PyTorch (archive/data.pkl), Keras v3 (.keras), anything else ---

func scanZip(c *collector, r io.ReaderAt, size int64, ext string) string {
	zr, err := zip.NewReader(r, size)
	if err != nil && (!errors.Is(err, zip.ErrInsecurePath) || zr == nil) {
		sev := "medium"
		if detect("x"+ext, []byte{0x80}) == "pickle" { // a torch extension: torch.load reads some zips Go rejects, so fail closed
			sev = "high"
		}
		c.add(sev, "archive-invalid", fmt.Sprintf("zip archive could not be read: %v", err))
		return "zip"
	}
	if len(zr.File) > maxZipEntries {
		c.add("high", "zip-bomb", fmt.Sprintf("archive has %d entries (limit %d)", len(zr.File), maxZipEntries))
		return "zip"
	}
	format := "zip"
	var total uint64
	var pickles []*zip.File
	var cfg *zip.File
	meta := false
	for _, f := range zr.File {
		q := clip(f.Name, 200)
		if badPath(f.Name) {
			c.add("high", "zip-slip", fmt.Sprintf("entry %q would be written outside the extraction folder", q))
		}
		u := f.UncompressedSize64
		if total += u; total < u {
			total = maxZipTotal + 1
		}
		if u > 1<<20 && (f.CompressedSize64 == 0 || u/f.CompressedSize64 > maxZipRatio) {
			c.add("high", "zip-bomb", fmt.Sprintf("entry %q expands from %d to %d bytes", q, f.CompressedSize64, u))
		}
		switch base := path.Base(f.Name); {
		case strings.HasSuffix(base, ".pkl"):
			pickles = append(pickles, f)
			if base == "data.pkl" {
				format = "pytorch"
			}
		case f.Name == "config.json":
			cfg = f
		case f.Name == "metadata.json":
			meta = true
		}
	}
	if total > maxZipTotal {
		c.add("high", "zip-bomb", fmt.Sprintf("archive declares %d GB uncompressed (limit %d GB)", total>>30, maxZipTotal>>30))
	}
	budget := int64(maxPickle)
	for _, f := range pickles {
		if budget <= 0 {
			c.add("high", "scan-incomplete", fmt.Sprintf("pickles in the archive exceed %d MB; %q and later ones were not checked", maxPickle>>20, clip(f.Name, 200)))
			break
		}
		rc, err := f.Open()
		if err != nil {
			c.add("high", "archive-invalid", fmt.Sprintf("entry %q could not be opened: %v", clip(f.Name, 200), err))
			continue
		}
		budget -= scanPickleFile(c, rc, clip(f.Name, 200), budget)
		_ = rc.Close()
	}
	if cfg != nil && (ext == ".keras" || meta) {
		format = "keras"
		scanKerasConfig(c, cfg)
	}
	return format
}

func scanKerasConfig(c *collector, f *zip.File) {
	rc, err := f.Open()
	if err != nil {
		c.add("medium", "archive-invalid", fmt.Sprintf("config.json could not be opened: %v", err))
		return
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxJSON+1))
	if err == nil && len(b) > maxJSON {
		err = fmt.Errorf("larger than %d MB", maxJSON>>20)
	}
	var v any
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil {
		c.add("medium", "archive-invalid", fmt.Sprintf("config.json could not be read: %v", err))
		return
	}
	walkKeras(c, v)
}

func kerasName(m map[string]any) string {
	cfg, _ := m["config"].(map[string]any)
	n, _ := cfg["name"].(string)
	return clip(n, 120)
}

func walkKeras(c *collector, v any) {
	switch x := v.(type) {
	case map[string]any:
		cls, _ := x["class_name"].(string)
		if cls == "Lambda" {
			c.add("high", "keras-lambda-layer", fmt.Sprintf("Lambda layer %q carries Python code that runs when the model is loaded with safe_mode=False", kerasName(x)))
		}
		if mod, ok := x["module"].(string); ok && mod != "" && !strings.HasPrefix(mod, "keras") && !strings.HasPrefix(mod, "tensorflow") &&
			!strings.HasPrefix(mod, "tf_keras") && mod != "builtins" {
			c.add("medium", "keras-custom-object", fmt.Sprintf("%s %q is imported from module %q to load the model", clip(cls, 80), kerasName(x), clip(mod, 120)))
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			walkKeras(c, x[k])
		}
	case []any:
		for _, e := range x {
			walkKeras(c, e)
		}
	}
}

// --- Keras H5: the model config is a JSON string attribute; a plain byte search finds Lambda layers ---

var h5Lambda = [][]byte{[]byte(`"class_name": "Lambda"`), []byte(`"class_name":"Lambda"`)}

func scanH5(c *collector, r io.ReaderAt, size int64) {
	const chunk, overlap = 1 << 20, 32
	buf := make([]byte, chunk+overlap)
	end := min(size, maxH5)
	for off := int64(0); off < end; off += chunk {
		n, err := r.ReadAt(buf[:min(int64(len(buf)), end-off)], off)
		for _, needle := range h5Lambda {
			if bytes.Contains(buf[:n], needle) {
				c.add("high", "keras-lambda-layer", "Keras H5 model config contains a Lambda layer, which carries Python code that runs when the model is loaded with safe_mode=False")
				return
			}
		}
		if err != nil {
			break
		}
	}
	if size > maxH5 {
		c.add("low", "scan-incomplete", fmt.Sprintf("only the first %d MB of the H5 file were searched for Lambda layers", maxH5>>20))
	}
}

// --- ONNX: protobuf ModelProto; initializers with external data name a file to read next to the model ---

type pb struct {
	r      io.ReaderAt
	fields int
	found  []string
}

func (p *pb) varint(off, end int64) (uint64, int64, error) {
	b, err := readAt(p.r, min(10, end-off), off)
	if err != nil {
		return 0, 0, err
	}
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, fmt.Errorf("%w: bad varint at %d", errMalformed, off)
	}
	return v, int64(n), nil
}

// each calls fn for every length-delimited field of the message in [off, end).
func (p *pb) each(off, end int64, fn func(num uint64, off, n int64) error) error {
	for off < end {
		if p.fields++; p.fields > maxPBFields {
			return errLimit
		}
		key, k, err := p.varint(off, end)
		if err != nil {
			return err
		}
		off += k
		switch key & 7 {
		case 0:
			_, k, err = p.varint(off, end)
			off += k
		case 1:
			off += 8
		case 5:
			off += 4
		case 2:
			var l uint64
			if l, k, err = p.varint(off, end); err != nil {
				break
			}
			off += k
			if l > uint64(end-off) { //nolint:gosec // G115: off <= end throughout the walk
				return fmt.Errorf("%w: field runs past its message", errMalformed)
			}
			if err = fn(key>>3, off, int64(l)); err == nil { //nolint:gosec // G115: l <= end-off, checked above
				off += int64(l) //nolint:gosec // G115: as above
			}
		default:
			err = fmt.Errorf("%w: wire type %d", errMalformed, key&7)
		}
		if err != nil {
			return err
		}
		if off > end {
			return fmt.Errorf("%w: field runs past its message", errMalformed)
		}
	}
	return nil
}

func (p *pb) tensor(off, n int64) error {
	return p.each(off, off+n, func(num uint64, off, n int64) error {
		if num != 13 { // external_data: StringStringEntryProto{key=1, value=2}
			return nil
		}
		var key, val string
		err := p.each(off, off+n, func(num uint64, off, n int64) error {
			if (num == 1 || num == 2) && n <= 4096 {
				b, err := readAt(p.r, n, off)
				if num == 1 {
					key = string(b)
				} else {
					val = string(b)
				}
				return err
			}
			return nil
		})
		if err == nil && key == "location" && badPath(val) && len(p.found) < maxFindings {
			p.found = append(p.found, val)
		}
		return err
	})
}

// graph walks initializers (5) and node attributes (node 1, attribute 5) that hold tensors or subgraphs.
func (p *pb) graph(off, n int64, depth int) error {
	if depth > 8 {
		return fmt.Errorf("%w: subgraphs nested too deep", errMalformed)
	}
	return p.each(off, off+n, func(num uint64, off, n int64) error {
		switch num {
		case 5:
			return p.tensor(off, n)
		case 1:
			return p.each(off, off+n, func(num uint64, off, n int64) error {
				if num != 5 {
					return nil
				}
				return p.each(off, off+n, func(num uint64, off, n int64) error {
					switch num {
					case 5, 10: // t, tensors
						return p.tensor(off, n)
					case 6, 11: // g, graphs
						return p.graph(off, n, depth+1)
					}
					return nil
				})
			})
		}
		return nil
	})
}

func scanONNX(c *collector, r io.ReaderAt, size int64) {
	p := &pb{r: r}
	err := p.each(0, size, func(num uint64, off, n int64) error {
		if num == 7 { // ModelProto.graph
			return p.graph(off, n, 0)
		}
		return nil
	})
	for _, loc := range p.found {
		c.add("high", "onnx-external-data-traversal", fmt.Sprintf("tensor external data location %q points outside the model folder", clip(loc, 200)))
	}
	switch {
	case errors.Is(err, errLimit):
		c.add("low", "scan-incomplete", fmt.Sprintf("ONNX file has more than %d protobuf fields; the rest was not checked", maxPBFields))
	case err != nil:
		c.add("low", "onnx-invalid", fmt.Sprintf("ONNX protobuf could not be read: %v", err))
	}
}
