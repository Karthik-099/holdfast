package modelscan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Pickle limits.
const (
	maxPickle = 512 << 20 // opcode stream bytes read from one file or archive
	maxOps    = 20_000_000
	maxStack  = 1 << 20
	maxMemo   = 1 << 20
	maxArg    = 64 << 10 // longer string arguments are skipped, never allocated
)

// dangerous lists modules where any import is code execution, file or network access on load.
var dangerous = []string{
	"os", "posix", "nt", "subprocess", "_posixsubprocess", "pty", "commands", "popen2", "runpy", "code", "codeop",
	"importlib", "ctypes", "marshal", "pickle", "_pickle", "cPickle", "dill", "cloudpickle", "shelve", "sys",
	"shutil", "socket", "ssl", "requests", "urllib", "urllib2", "urllib3", "httplib", "http", "httpx", "aiohttp",
	"ftplib", "telnetlib", "smtplib", "webbrowser", "multiprocessing", "asyncio", "pdb", "timeit", "profile",
	"cProfile", "signal", "pip", "torch.hub",
}

// dangerousNames lists single callables in otherwise ordinary modules.
var dangerousNames = map[string]bool{
	"builtins.eval": true, "builtins.exec": true, "builtins.compile": true, "builtins.open": true, "builtins.__import__": true,
	"builtins.getattr": true, "builtins.setattr": true, "builtins.delattr": true, "builtins.globals": true, "builtins.locals": true,
	"builtins.vars": true, "builtins.input": true, "builtins.breakpoint": true, "builtins.execfile": true, "builtins.file": true,
	"builtins.reload": true, "builtins.apply": true,
	"io.open": true, "io.FileIO": true, "operator.attrgetter": true, "operator.methodcaller": true,
	"types.CodeType": true, "types.FunctionType": true, "types.LambdaType": true, "types.MethodType": true,
	"torch.load": true, "torch.serialization.load": true, "torch.storage._load_from_bytes": true, "torch.jit.load": true,
	"numpy.load": true, "numpy.lib.npyio.load": true, "numpy.testing._private.utils.runstring": true,
	"joblib.load": true, "joblib.numpy_pickle.load": true,
}

// safe lists the reconstructors ordinary torch, numpy and sklearn pickles use.
var safe = map[string]bool{
	"collections.OrderedDict": true, "collections.defaultdict": true, "collections.Counter": true, "collections.deque": true,
	"copyreg._reconstructor": true, "_codecs.encode": true,
	"torch.Size": true, "torch.device": true, "torch.dtype": true, "torch._tensor._rebuild_from_type_v2": true,
	"torch.serialization._get_layout": true, "torch.nn.parameter.Parameter": true,
	"numpy.ndarray": true, "numpy.dtype": true,
	"numpy.core.multiarray._reconstruct": true, "numpy.core.multiarray.scalar": true, "numpy.core.numeric._frombuffer": true,
	"numpy._core.multiarray._reconstruct": true, "numpy._core.multiarray.scalar": true, "numpy._core.numeric._frombuffer": true,
	"numpy.random._pickle.__randomstate_ctor": true, "numpy.random._pickle.__bit_generator_ctor": true,
	"joblib.numpy_pickle.NumpyArrayWrapper": true, "decimal.Decimal": true,
	"datetime.datetime": true, "datetime.date": true, "datetime.time": true, "datetime.timedelta": true, "datetime.timezone": true,
}

var safeBuiltins = map[string]bool{
	"set": true, "frozenset": true, "slice": true, "bytearray": true, "bytes": true, "complex": true, "list": true, "dict": true,
	"tuple": true, "int": true, "float": true, "str": true, "bool": true, "range": true, "object": true,
}

var torchTypes = map[string]bool{
	"float16": true, "float32": true, "float64": true, "bfloat16": true, "half": true, "float": true, "double": true,
	"int8": true, "int16": true, "int32": true, "int64": true, "uint8": true, "bool": true, "long": true, "int": true, "short": true,
	"complex64": true, "complex128": true, "float8_e4m3fn": true, "float8_e5m2": true, "qint8": true, "quint8": true, "qint32": true,
	"strided": true, "sparse_coo": true, "contiguous_format": true, "channels_last": true, "preserve_format": true,
	"per_tensor_affine": true, "per_channel_affine": true,
}

// classify returns "critical" for a dangerous import, "" for an allowlisted one and "medium" for the rest.
func classify(module, name string) string {
	switch module {
	case "__builtin__", "__builtins__":
		module = "builtins"
	case "copy_reg":
		module = "copyreg"
	}
	full := module + "." + name
	for _, m := range dangerous {
		if module == m || strings.HasPrefix(module, m+".") {
			return "critical"
		}
	}
	// protocol 4 resolves a dotted name attribute by attribute, so torch.nn.modules.module + torch.os.system is os.system
	for _, part := range strings.Split(full, ".") {
		if slices.Contains(dangerous, part) {
			return "critical"
		}
	}
	switch {
	case dangerousNames[full]:
		return "critical"
	case safe[full]:
		return ""
	case strings.Contains(name, "."):
		return "critical"
	case module == "builtins" && safeBuiltins[name],
		module == "torch" && (strings.HasSuffix(name, "Storage") || torchTypes[name]),
		module == "torch._utils" && strings.HasPrefix(name, "_rebuild_"),
		strings.HasPrefix(module, "torch.nn.modules."):
		return ""
	}
	return "medium"
}

// pval is what the scanner tracks of a stack value: only strings and imported callables matter.
type pval struct {
	kind byte // 's' string, 'g' global, 'm' mark, 0 anything else
	s    string
	imp  int // index into imports for kind 'g'
}

type pimport struct {
	name      string
	sev       string
	called    bool
	malformed bool // seen only in a pickle that did not parse
}

type pickler struct {
	br      *bufio.Reader
	ops     int
	stack   []pval
	memo    map[uint64]pval
	imports []pimport
	seen    map[string]int
	capped  bool // imports past the cap were not recorded
}

// scanPickleFile scans a pickle stream (several pickles back to back, as legacy torch.save writes them) and
// returns the bytes it consumed. where names the archive member, if any.
func scanPickleFile(c *collector, src io.Reader, where string, limit int64) int64 {
	lr := &io.LimitedReader{R: src, N: limit + 1}
	p := &pickler{br: bufio.NewReader(lr), seen: map[string]int{}}
	err := p.run()
	in := ""
	if where != "" {
		in = " in " + where
	}
	// critical first, so the per-file findings cap never drops one
	sort.SliceStable(p.imports, func(i, j int) bool {
		a, b := p.imports[i], p.imports[j]
		if (a.sev == "critical") != (b.sev == "critical") {
			return a.sev == "critical"
		}
		return a.name < b.name
	})
	report := func(sev string) {
		for _, im := range p.imports {
			mod, name, _ := strings.Cut(im.name, "\x00")
			// a pickle that failed to parse may be tensor bytes: report only a dangerous name Python could import
			if im.sev != sev || im.malformed && (sev != "critical" || !ident(mod) || !ident(name)) {
				continue
			}
			call := ""
			if im.called {
				call = " and calls it"
			}
			if sev == "critical" {
				c.add(sev, "pickle-dangerous-import", fmt.Sprintf("pickle%s imports %s.%s%s: loading the file can run commands, read files or reach the network", in, mod, name, call))
			} else {
				c.add(sev, "pickle-unknown-import", fmt.Sprintf("pickle%s imports %s.%s%s, which is not a known safe tensor reconstructor", in, mod, name, call))
			}
		}
	}
	report("critical")
	switch {
	case lr.N <= 0 || errors.Is(err, errLimit):
		c.add("high", "scan-incomplete", fmt.Sprintf("pickle%s is larger than the scan limits (%d MB, %d opcodes); the rest was not checked", in, maxPickle>>20, maxOps))
	case err != nil:
		c.add("high", "pickle-malformed", fmt.Sprintf("pickle%s could not be read after %d opcodes: %v", in, p.ops, err))
	}
	if p.capped {
		c.add("high", "scan-incomplete", fmt.Sprintf("pickle%s imports more than %d distinct names; only dangerous ones past that were checked", in, maxFindings))
	}
	report("medium")
	return limit + 1 - lr.N
}

func (p *pickler) run() error {
	for n := 0; ; n++ {
		mark := len(p.imports)
		err := p.one()
		if err != nil && !errors.Is(err, errLimit) {
			for i := mark; i < len(p.imports); i++ {
				p.imports[i].malformed = true
			}
			if n > 0 { // trailing tensor bytes after the pickles of a legacy torch file
				return nil
			}
		}
		if err != nil {
			return err
		}
		// pickle.load called again reads any protocol, so keep going while the next byte is an opcode
		if b, err := p.br.Peek(1); err != nil || strings.IndexByte(opcodes, b[0]) < 0 {
			return nil
		}
	}
}

// opcodes are the first bytes one() accepts.
const opcodes = "JKMGN\x88\x89])}\x8f\x97\x8a\x8bTUBC\x8e\x96X\x8c\x8d\x82\x83\x84hjqr.\x80\x95\x98(01eu\x902ILFPSVci\x93QR\x81\x92obasltd\x91\x85\x86\x87gp\x94"

// ident reports a dotted Python identifier.
func ident(s string) bool {
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for i, r := range part {
			if r != '_' && !unicode.IsLetter(r) && (i == 0 || !unicode.IsDigit(r)) {
				return false
			}
		}
	}
	return true
}

func eof(err error) error {
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: truncated", errMalformed)
	}
	return err
}

func (p *pickler) uint(k int) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(p.br, b[:k]); err != nil {
		return 0, eof(err)
	}
	return binary.LittleEndian.Uint64(b[:]), nil
}

// str reads an n-byte argument, keeping it only when it is short.
func (p *pickler) str(n uint64) (string, error) {
	if n > maxArg {
		// the reader stops at the scan limit, so this ends at EOF and scanPickleFile tells truncation from the limit
		_, err := p.br.Discard(int(min(n, maxPickle+1)))
		return "", eof(err)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(p.br, b)
	return string(b), eof(err)
}

func (p *pickler) line() (string, error) {
	var b []byte
	for {
		chunk, err := p.br.ReadSlice('\n')
		if len(b) < maxArg {
			b = append(b, chunk[:min(len(chunk), maxArg-len(b))]...)
		}
		if err == nil {
			return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", eof(err)
		}
	}
}

func (p *pickler) push(v pval) error {
	if len(p.stack) >= maxStack {
		return errLimit
	}
	p.stack = append(p.stack, v)
	return nil
}

func (p *pickler) pop(n int) ([]pval, error) {
	if len(p.stack) < n {
		return nil, fmt.Errorf("%w: stack underflow", errMalformed)
	}
	v := p.stack[len(p.stack)-n:]
	p.stack = p.stack[:len(p.stack)-n]
	return v, nil
}

func (p *pickler) popMark() ([]pval, error) {
	for i := len(p.stack) - 1; i >= 0; i-- {
		if p.stack[i].kind == 'm' {
			v := p.stack[i+1:]
			p.stack = p.stack[:i]
			return v, nil
		}
	}
	return nil, fmt.Errorf("%w: no mark", errMalformed)
}

func (p *pickler) global(module, name string) pval {
	key := clip(module, 200) + "\x00" + clip(name, 200)
	i, ok := p.seen[key]
	if !ok {
		sev := classify(module, name)
		// safe and unknown imports are capped; dangerous ones get room past the cap
		if len(p.imports) < maxFindings || sev == "critical" && len(p.imports) < 2*maxFindings {
			i = len(p.imports)
			p.seen[key] = i
			p.imports = append(p.imports, pimport{name: key, sev: sev})
		} else {
			i, p.capped = -1, true
		}
	}
	return pval{kind: 'g', imp: i}
}

func (p *pickler) call(v pval) {
	if v.kind == 'g' && v.imp >= 0 {
		p.imports[v.imp].called = true
	}
}

func (p *pickler) memoPut(k uint64) error {
	if len(p.stack) == 0 {
		return fmt.Errorf("%w: memo of empty stack", errMalformed)
	}
	if _, ok := p.memo[k]; !ok && len(p.memo) >= maxMemo {
		return errLimit
	}
	p.memo[k] = p.stack[len(p.stack)-1]
	return nil
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// lengths of the fixed-size arguments of opcodes that push one ordinary value
var fixedPush = map[byte]int{'J': 4, 'K': 1, 'M': 2, 'G': 8, 'N': 0, 0x88: 0, 0x89: 0, ']': 0, ')': 0, '}': 0, 0x8f: 0, 0x97: 0}

// argLen is the size of the integer argument of the other fixed-argument opcodes (a length, memo index or code).
var argLen = map[byte]int{0x8a: 1, 0x8b: 4, 'T': 4, 'U': 1, 'B': 4, 'C': 1, 0x8e: 8, 0x96: 8, 'X': 4, 0x8c: 1, 0x8d: 8,
	0x82: 1, 0x83: 2, 0x84: 4, 'h': 1, 'j': 4, 'q': 1, 'r': 4}

// one walks a single pickle up to its STOP opcode.
func (p *pickler) one() error {
	p.stack, p.memo = p.stack[:0], map[uint64]pval{}
	for {
		if p.ops++; p.ops > maxOps {
			return errLimit
		}
		op, err := p.br.ReadByte()
		if err != nil {
			return eof(err)
		}
		if k, ok := fixedPush[op]; ok {
			if _, err := p.br.Discard(k); err != nil {
				return eof(err)
			}
			if err := p.push(pval{}); err != nil {
				return err
			}
			continue
		}
		var v pval
		var s string
		var n uint64
		switch op {
		case '.': // STOP
			return nil
		case 0x80: // PROTO
			if n, err = p.uint(1); err == nil && n > 5 {
				err = fmt.Errorf("%w: protocol %d", errMalformed, n)
			}
		case 0x95: // FRAME
			_, err = p.uint(8)
		case 0x98: // READONLY_BUFFER
		case '(':
			err = p.push(pval{kind: 'm'})
		case '0':
			_, err = p.pop(1)
		case '1', 'e', 'u', 0x90: // POP_MARK, APPENDS, SETITEMS, ADDITEMS
			_, err = p.popMark()
		case '2':
			if len(p.stack) == 0 {
				err = fmt.Errorf("%w: dup of empty stack", errMalformed)
			} else {
				err = p.push(p.stack[len(p.stack)-1])
			}
		case 'I', 'L', 'F', 'P': // INT, LONG, FLOAT, PERSID: a text line
			if _, err = p.line(); err == nil {
				err = p.push(pval{})
			}
		case 0x8a, 0x8b, 'T', 'U', 'B', 'C', 0x8e, 0x96, 'X', 0x8c, 0x8d: // length-prefixed
			if n, err = p.uint(argLen[op]); err != nil {
				break
			}
			if (op == 0x8b || op == 'T') && n >= 1<<31 { // signed lengths
				err = fmt.Errorf("%w: negative length", errMalformed)
				break
			}
			if s, err = p.str(n); err != nil {
				break
			}
			if op == 'T' || op == 'U' || op == 'X' || op == 0x8c || op == 0x8d {
				v = pval{kind: 's', s: s}
			}
			err = p.push(v)
		case 'S', 'V': // STRING, UNICODE: text line
			if s, err = p.line(); err == nil {
				if op == 'S' {
					s = unquote(s)
				}
				err = p.push(pval{kind: 's', s: s})
			}
		case 'c', 'i': // GLOBAL, INST: module and name lines
			var mod, name string
			if mod, err = p.line(); err != nil {
				break
			}
			if name, err = p.line(); err != nil {
				break
			}
			v = p.global(mod, name)
			if op == 'i' {
				p.call(v)
				if _, err = p.popMark(); err != nil {
					break
				}
				v = pval{}
			}
			err = p.push(v)
		case 0x93: // STACK_GLOBAL
			var a []pval
			if a, err = p.pop(2); err != nil {
				break
			}
			if a[0].kind != 's' || a[1].kind != 's' {
				err = fmt.Errorf("%w: STACK_GLOBAL needs two strings", errMalformed)
				break
			}
			err = p.push(p.global(a[0].s, a[1].s))
		case 0x82, 0x83, 0x84: // EXT1/2/4: a callable from the copyreg extension registry
			if n, err = p.uint(argLen[op]); err == nil {
				err = p.push(p.global("copyreg", "extension_"+strconv.FormatUint(n, 10)))
			}
		case 'Q': // BINPERSID
			if _, err = p.pop(1); err == nil {
				err = p.push(pval{})
			}
		case 'R', 0x81: // REDUCE, NEWOBJ: callable, args
			var a []pval
			if a, err = p.pop(2); err == nil {
				p.call(a[0])
				err = p.push(pval{})
			}
		case 0x92: // NEWOBJ_EX: cls, args, kwargs
			var a []pval
			if a, err = p.pop(3); err == nil {
				p.call(a[0])
				err = p.push(pval{})
			}
		case 'o': // OBJ: mark, callable, args...
			var a []pval
			if a, err = p.popMark(); err == nil {
				if len(a) > 0 {
					p.call(a[0])
				}
				err = p.push(pval{})
			}
		case 'b', 'a': // BUILD, APPEND
			_, err = p.pop(1)
		case 's': // SETITEM
			_, err = p.pop(2)
		case 'l', 't', 'd', 0x91: // LIST, TUPLE, DICT, FROZENSET
			if _, err = p.popMark(); err == nil {
				err = p.push(pval{})
			}
		case 0x85, 0x86, 0x87: // TUPLE1/2/3
			if _, err = p.pop(int(op - 0x84)); err == nil {
				err = p.push(pval{})
			}
		case 'g', 'h', 'j': // GET, BINGET, LONG_BINGET
			if op == 'g' {
				if s, err = p.line(); err == nil {
					n, err = strconv.ParseUint(s, 10, 64)
				}
			} else {
				n, err = p.uint(argLen[op])
			}
			if err != nil {
				break
			}
			mv, ok := p.memo[n]
			if !ok {
				err = fmt.Errorf("%w: memo %d not set", errMalformed, n)
				break
			}
			err = p.push(mv)
		case 'p', 'q', 'r', 0x94: // PUT, BINPUT, LONG_BINPUT, MEMOIZE
			switch op {
			case 'p':
				if s, err = p.line(); err == nil {
					n, err = strconv.ParseUint(s, 10, 64)
				}
			case 0x94:
				n = uint64(len(p.memo))
			default:
				n, err = p.uint(argLen[op])
			}
			if err == nil {
				err = p.memoPut(n)
			}
		default:
			err = fmt.Errorf("%w: unknown opcode 0x%02x", errMalformed, op)
		}
		if err != nil {
			return err
		}
	}
}
