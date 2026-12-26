package modelscan

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hand-built fixtures: nothing here is produced by (or ever fed to) a real unpickler.
var (
	// protocol 2: GLOBAL os system, REDUCE ("id",)
	evilP2 = "\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03."
	// protocol 4: STACK_GLOBAL with the module name fetched back from the memo, the way pickle writes repeats
	evilP4 = "\x80\x04\x95\x20\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x94\x8c\x06system\x94\x93\x94\x8c\x02id\x94\x85\x94R\x94."
	// a torch-like state dict: OrderedDict of one tensor rebuilt from a persistent storage id
	benign = "\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01(X\x06\x00\x00\x00weightctorch._utils\n_rebuild_tensor_v2\n((X\x07\x00\x00\x00storagectorch\nFloatStorage\nX\x01\x00\x00\x000X\x03\x00\x00\x00cpuK\x04tQK\x00K\x02K\x02\x86K\x02K\x01\x86\x89h\x00)RtRu."
)

func scanBytes(name string, b []byte) (string, []Finding) {
	return scanReader(name, bytes.NewReader(b), int64(len(b)))
}

func rulesOf(fs []Finding) map[string]string {
	m := map[string]string{}
	for _, f := range fs {
		if _, ok := m[f.Rule]; !ok {
			m[f.Rule] = f.Severity
		}
	}
	return m
}

func TestPickle(t *testing.T) {
	for _, tc := range []struct{ name, data string }{{"p2.pkl", evilP2}, {"p4.pt", evilP4}, {"p0.pkl", "cos\nsystem\n(S'id'\ntR."}} {
		format, fs := scanBytes(tc.name, []byte(tc.data))
		if format != "pickle" || len(fs) != 1 || fs[0].Rule != "pickle-dangerous-import" || fs[0].Severity != "critical" ||
			!strings.Contains(fs[0].Detail, "os.system and calls it") || fs[0].Fix == "" || fs[0].ID == "" {
			t.Fatalf("%s: %s %+v", tc.name, format, fs)
		}
	}
	if _, fs := scanBytes("model.pkl", []byte(benign)); len(fs) != 0 {
		t.Fatalf("benign torch pickle flagged: %+v", fs)
	}
	_, fs := scanBytes("x.pkl", []byte("\x80\x02cmylib.layers\nBlock\n)\x81."))
	if r := rulesOf(fs); r["pickle-unknown-import"] != "medium" || len(fs) != 1 {
		t.Fatalf("unknown import: %+v", fs)
	}
	// a malicious first pickle followed by garbage still reports the import, then the read error
	_, fs = scanBytes("x.pkl", []byte(evilP2[:len(evilP2)-1]+"\xff"))
	if r := rulesOf(fs); r["pickle-dangerous-import"] != "critical" || r["pickle-malformed"] != "high" {
		t.Fatalf("garbage: %+v", fs)
	}
	// legacy torch.save: several pickles, then raw tensor bytes
	if _, fs := scanBytes("legacy.pt", []byte(benign+benign+"\x80\x05\x00\x01\x02garbage")); len(fs) != 0 {
		t.Fatalf("legacy multi-pickle: %+v", fs)
	}
	// a non-zip .bin that is not a pickle is not a model file the scanner knows
	if format, _ := scanBytes("weights.bin", []byte{1, 2, 3}); format != "" {
		t.Fatal(format)
	}
}

func zipOf(t testing.TB, files map[string]string, method uint16) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range files {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(body))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZip(t *testing.T) {
	format, fs := scanBytes("model.pt", zipOf(t, map[string]string{"archive/data.pkl": evilP4, "archive/version": "3\n"}, zip.Store))
	if format != "pytorch" || len(fs) != 1 || !strings.Contains(fs[0].Detail, "in archive/data.pkl imports os.system") {
		t.Fatalf("%s %+v", format, fs)
	}
	if format, fs := scanBytes("ok.pth", zipOf(t, map[string]string{"archive/data.pkl": benign}, zip.Deflate)); format != "pytorch" || len(fs) != 0 {
		t.Fatalf("%s %+v", format, fs)
	}
	_, fs = scanBytes("x.zip", zipOf(t, map[string]string{"../../evil.sh": "x", "/abs": "x", "big": strings.Repeat("\x00", 4<<20)}, zip.Deflate))
	r := rulesOf(fs)
	if r["zip-slip"] != "high" || r["zip-bomb"] != "high" || len(fs) != 3 {
		t.Fatalf("%+v", fs)
	}
	cfg := `{"module":"keras","class_name":"Functional","config":{"layers":[{"module":"keras.layers","class_name":"Dense","config":{"name":"d"}},
		{"module":"keras.layers","class_name":"Lambda","config":{"name":"lam","function":{"class_name":"__lambda__"}}},
		{"module":"evil_pkg","class_name":"Backdoor","config":{"name":"bd"}}]}}`
	format, fs = scanBytes("m.keras", zipOf(t, map[string]string{"config.json": cfg, "metadata.json": "{}"}, zip.Deflate))
	if r := rulesOf(fs); format != "keras" || r["keras-lambda-layer"] != "high" || r["keras-custom-object"] != "medium" || len(fs) != 2 {
		t.Fatalf("%s %+v", format, fs)
	}
	if _, fs := scanBytes("m.h5", []byte("\x89HDF\r\n\x1a\n....{\"class_name\": \"Lambda\", \"config\": {}}")); rulesOf(fs)["keras-lambda-layer"] != "high" {
		t.Fatalf("%+v", fs)
	}
}

func safetensors(header string, data int) []byte {
	b := binary.LittleEndian.AppendUint64(nil, uint64(len(header)))
	return append(append(b, header...), make([]byte, data)...)
}

func TestSafetensors(t *testing.T) {
	_, fs := scanBytes("m.safetensors", safetensors(`{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]},"b":{"dtype":"BF16","shape":[4],"data_offsets":[16,24]}}`, 24))
	if len(fs) != 1 || fs[0].Rule != "safetensors-metadata" || fs[0].Severity != "info" || !strings.Contains(fs[0].Detail, "2 tensors, 24 data bytes, metadata {format=pt}") {
		t.Fatalf("%+v", fs)
	}
	for name, b := range map[string][]byte{
		"past end":     safetensors(`{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}`, 4),
		"overlap":      safetensors(`{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"b":{"dtype":"F32","shape":[2],"data_offsets":[4,12]}}`, 12),
		"shape":        safetensors(`{"a":{"dtype":"F32","shape":[3],"data_offsets":[0,8]}}`, 8),
		"overflow":     safetensors(`{"a":{"dtype":"F64","shape":[4611686018427387904,8],"data_offsets":[0,0]}}`, 0),
		"not json":     safetensors(`{"a":`, 0),
		"header len":   binary.LittleEndian.AppendUint64(nil, 1<<40),
		"short header": append(binary.LittleEndian.AppendUint64(nil, 100), "{}"...),
		"tiny":         {1, 2},
	} {
		if _, fs := scanBytes("m.safetensors", b); rulesOf(fs)["safetensors-invalid"] != "high" {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

func ggufFile(kv ...any) []byte {
	b := append([]byte("GGUF"), binary.LittleEndian.AppendUint32(nil, 3)...)
	b = binary.LittleEndian.AppendUint64(b, 0)
	b = binary.LittleEndian.AppendUint64(b, uint64(len(kv)/2))
	str := func(s string) { b = append(binary.LittleEndian.AppendUint64(b, uint64(len(s))), s...) }
	for i := 0; i < len(kv); i += 2 {
		str(kv[i].(string))
		switch v := kv[i+1].(type) {
		case string:
			b = binary.LittleEndian.AppendUint32(b, 8)
			str(v)
		case []string:
			b = binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(b, 9), 8)
			b = binary.LittleEndian.AppendUint64(b, uint64(len(v)))
			for _, s := range v {
				str(s)
			}
		case uint32:
			b = binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(b, 4), v)
		}
	}
	return b
}

func TestGGUF(t *testing.T) {
	evil := "{% for m in messages %}{{ m.content }}{% endfor %}{{ cycler.__init__.__globals__.os.popen('id').read() }}"
	_, fs := scanBytes("m.gguf", ggufFile("general.architecture", "llama", "llama.block_count", uint32(32), "tokenizer.ggml.tokens", []string{"a", "b"}, "tokenizer.chat_template", evil))
	r := rulesOf(fs)
	if r["gguf-template-injection"] != "critical" || r["gguf-metadata"] != "info" || !strings.Contains(fs[0].Detail, "__globals__") {
		t.Fatalf("%+v", fs)
	}
	clean := "{% set ns = namespace(sys=false) %}{% for m in messages %}<|{{ m.role }}|>{{ m.content | trim }}{% endfor %}"
	if _, fs := scanBytes("m.gguf", ggufFile("tokenizer.chat_template", clean)); len(fs) != 1 || !strings.Contains(fs[0].Detail, `architecture "", name "", 0 tensors, 1 metadata keys, 1 chat template(s)`) {
		t.Fatalf("%+v", fs)
	}
	bad := ggufFile("tokenizer.chat_template", evil)
	if _, fs := scanBytes("m.gguf", bad[:len(bad)-10]); rulesOf(fs)["gguf-invalid"] != "medium" {
		t.Fatalf("truncated: %+v", fs)
	}
}

func pbField(num int, body []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(num<<3|2))
	return append(binary.AppendUvarint(b, uint64(len(body))), body...)
}

func TestONNX(t *testing.T) {
	entry := func(v string) []byte {
		return pbField(13, append(pbField(1, []byte("location")), pbField(2, []byte(v))...))
	}
	tensor := pbField(5, append(append(pbField(8, []byte("w")), entry("../../etc/passwd")...), 0x70, 0x01)) // data_location=EXTERNAL (varint)
	ok := pbField(5, entry("weights.bin"))
	model := append([]byte{0x08, 0x07}, pbField(7, append(tensor, ok...))...) // ir_version=7, graph
	_, fs := scanBytes("m.onnx", model)
	if len(fs) != 1 || fs[0].Rule != "onnx-external-data-traversal" || !strings.Contains(fs[0].Detail, "../../etc/passwd") {
		t.Fatalf("%+v", fs)
	}
	if _, fs := scanBytes("m.onnx", []byte{0x3a, 0xff, 0x01}); rulesOf(fs)["onnx-invalid"] != "low" {
		t.Fatalf("%+v", fs)
	}
}

func TestScanDir(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "models")
	_ = os.Mkdir(sub, 0o755)
	outside := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(sub, "evil.pkl"), []byte(evilP2), 0o600))
	must(os.WriteFile(filepath.Join(sub, "ok.safetensors"), safetensors(`{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}`, 1), 0o600))
	must(os.WriteFile(filepath.Join(sub, "README.md"), []byte("hi"), 0o600))
	must(os.WriteFile(filepath.Join(outside, "secret.pkl"), []byte(evilP4), 0o600))
	must(os.Symlink(filepath.Join(outside, "secret.pkl"), filepath.Join(sub, "link.pkl")))
	must(os.Symlink(outside, filepath.Join(sub, "linkdir")))
	rep, err := Scan([]string{dir})
	must(err)
	if len(rep.Files) != 2 || len(rep.Findings) != 2 || rep.Findings[0].Severity != "critical" || !strings.HasSuffix(rep.Findings[0].File, "models/evil.pkl") {
		t.Fatalf("%+v", rep)
	}
	if _, err := Scan([]string{filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing path accepted")
	}
}

// Regression tests for scanner bypasses found in security review.
func TestBypasses(t *testing.T) {
	critical := func(name, data string) {
		t.Helper()
		if _, fs := scanBytes(name, []byte(data)); rulesOf(fs)["pickle-dangerous-import"] != "critical" {
			t.Errorf("%s %q: %+v", name, data, fs)
		}
	}
	// dotted names resolve attribute chains: through an allowlisted module, or an unlisted one
	critical("trav.pkl", "\x80\x04\x8c\x17torch.nn.modules.module\x8c\x0ftorch.os.system\x93\x8c\x02id\x85R.")
	critical("trav2.pkl", "\x80\x04\x8c\x07logging\x8c\x09os.system\x93\x8c\x02id\x85R.")
	critical("trav3.pkl", "ctorch\nos.system.FloatStorage\n.")
	// a second pickle of any protocol, as legacy torch.load reads them
	critical("legacy.pt", "\x80\x02K\x01.cos\nsystem\n(S'id'\ntR.")
	// a protocol-0 pickle in a .bin
	critical("pytorch_model.bin", "cos\nsystem\n(S'id'\ntR.")
	if format, fs := scanBytes("weights.bin", []byte("c\x00\x01\x02\x03 raw tensor bytes")); format != "" || len(fs) != 0 {
		t.Errorf("raw .bin: %s %+v", format, fs)
	}

	// past the import cap, a dangerous import is still reported and the scan is marked incomplete
	var b bytes.Buffer
	b.WriteString("\x80\x04")
	for i := range maxFindings + 1 {
		m, n := "torch.nn.modules.module", fmt.Sprintf("L%d", i)
		b.WriteString("\x8c" + string(byte(len(m))) + m + "\x8c" + string(byte(len(n))) + n + "\x930")
	}
	b.WriteString("cos\nsystem\n\x8c\x02id\x85R.")
	_, fs := scanBytes("cap.pkl", b.Bytes())
	if r := rulesOf(fs); r["pickle-dangerous-import"] != "critical" || r["scan-incomplete"] != "high" {
		t.Errorf("cap: %+v", fs)
	}

	// HDF5 behind a 512-byte userblock
	h5 := append(make([]byte, 512), "\x89HDF\r\n\x1a\n\"class_name\": \"Lambda\""...)
	if format, fs := scanBytes("m.h5", h5); format != "h5" || rulesOf(fs)["keras-lambda-layer"] != "high" {
		t.Errorf("h5 userblock: %s %+v", format, fs)
	}

	// GGUF chat templates past the kept-bytes budget are not silently dropped
	big := strings.Repeat("x", 3<<20)
	_, fs = scanBytes("m.gguf", ggufFile("tokenizer.chat_template", big, "tokenizer.chat_template.a", big, "tokenizer.chat_template.b", big+"{{ x.__class__ }}"))
	if r := rulesOf(fs); r["scan-incomplete"] != "high" {
		t.Errorf("gguf budget: %+v", fs)
	}
}
