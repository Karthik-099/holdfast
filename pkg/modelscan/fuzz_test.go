package modelscan

import (
	"archive/zip"
	"encoding/binary"
	"testing"
)

// Each fuzzer only asserts the scanner returns: no panic, no hang, no runaway allocation on hostile bytes.

func FuzzPickle(f *testing.F) {
	for _, s := range []string{evilP2, evilP4, benign, "cos\nsystem\n(S'id'\ntR."} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { scanBytes("f.pkl", b) })
}

func FuzzSafetensors(f *testing.F) {
	f.Add(safetensors(`{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}`, 16))
	f.Add(safetensors(`{"a":{"dtype":"F32","shape":[2],"data_offsets":[0,8]},"b":{"dtype":"F32","shape":[2],"data_offsets":[4,12]}}`, 12))
	f.Fuzz(func(t *testing.T, b []byte) { scanBytes("f.safetensors", b) })
}

func FuzzGGUF(f *testing.F) {
	f.Add(ggufFile("general.architecture", "llama", "tokenizer.ggml.tokens", []string{"a", "b"}, "tokenizer.chat_template", "{{ x.__class__ }}")[4:])
	f.Add(ggufFile("n", uint32(1))[4:])
	f.Fuzz(func(t *testing.T, b []byte) { scanBytes("f.gguf", append([]byte("GGUF"), b...)) })
}

func FuzzZip(f *testing.F) {
	f.Add(zipOf(f, map[string]string{"archive/data.pkl": evilP4}, zip.Store))
	f.Add(zipOf(f, map[string]string{"config.json": `{"class_name":"Lambda","module":"x"}`, "../a": ""}, zip.Deflate))
	f.Fuzz(func(t *testing.T, b []byte) { scanBytes("f.keras", b) })
}

func FuzzONNX(f *testing.F) {
	f.Add(pbField(7, pbField(5, pbField(13, append(pbField(1, []byte("location")), pbField(2, []byte("../x"))...)))))
	f.Add(binary.AppendUvarint([]byte{0x3a}, 1<<40))
	f.Fuzz(func(t *testing.T, b []byte) { scanBytes("f.onnx", b) })
}

func FuzzH5(f *testing.F) {
	f.Add([]byte("\x89HDF\r\n\x1a\n\"class_name\": \"Lambda\""))
	f.Fuzz(func(t *testing.T, b []byte) { scanBytes("f.h5", append([]byte("\x89HDF\r\n\x1a\n"), b...)) })
}
