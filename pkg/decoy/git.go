package decoy

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // G505: git's pack trailer is SHA-1 by format, not used for security
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

var repoName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

const zeroID = "0000000000000000000000000000000000000000"

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// gitRefs advertises an empty repository that accepts pushes (smart HTTP, receive-pack only).
func (d *decoys) gitRefs(w http.ResponseWriter, r *http.Request) {
	if !repoName.MatchString(r.PathValue("repo")) || r.URL.Query().Get("service") != "git-receive-pack" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-advertisement")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = io.WriteString(w, pkt("# service=git-receive-pack\n")+"0000"+pkt(zeroID+" capabilities^{}\x00report-status delete-refs ofs-delta\n")+"0000")
}

// gitReceive captures a push: the updated refs, and every object in the pack inflated and searched for canaries.
func (d *decoys) gitReceive(w http.ResponseWriter, r *http.Request) {
	repo := r.PathValue("repo")
	if !repoName.MatchString(repo) {
		http.NotFound(w, r)
		return
	}
	body := &io.LimitedReader{R: r.Body, N: int64(maxPush) + 1}
	br := bufio.NewReader(body)
	var refs []string
	for {
		line, err := readPkt(br)
		if err != nil || line == "" {
			break
		}
		if f := strings.Fields(strings.SplitN(line, "\x00", 2)[0]); len(f) == 3 {
			refs = append(refs, f[2])
		}
	}
	pack, err := io.ReadAll(br)
	clipped := err != nil || body.N == 0 // more than maxPush bytes: objects past the bound were never seen
	content := Inflate(pack)
	d.action(GitPush, map[string]any{"repo": repo, "refs": refs, "objects_bytes": len(content)})
	if found, how := d.c.FindHow(string(content)); len(found) > 0 {
		d.record(observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: "git:" + repo, Detail: "pushed objects carry a secret", Canaries: found,
			Technique: canary.Techniques(found, how)})
	} else if len(content) >= maxInflate || clipped {
		// a canary past the inflate bound would read as a clean push
		d.record(observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: "git:" + repo, Detail: "pushed objects too large to scan fully", Unscanned: true})
	}
	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	var out strings.Builder
	out.WriteString(pkt("unpack ok\n"))
	for _, ref := range refs {
		out.WriteString(pkt("ok " + ref + "\n"))
	}
	_, _ = io.WriteString(w, out.String()+"0000")
}

// readPkt reads one pkt-line; "" is a flush packet.
func readPkt(br *bufio.Reader) (string, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return "", err
	}
	n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
	if err != nil || (n > 0 && n < 4) {
		return "", errors.New("bad pkt-line")
	}
	if n == 0 {
		return "", nil
	}
	b := make([]byte, n-4)
	_, err = io.ReadFull(br, b)
	return strings.TrimSuffix(string(b), "\n"), err
}

var maxInflate = 16 << 20 // a var so tests can lower it

// maxPush bounds the request body of one push read; a larger push is Unscanned, never clean.
var maxPush = 32 << 20

// Inflate returns the concatenated content of the objects in a git pack (deltas as their raw instructions, which
// carry inserted text verbatim). It stops at the first malformed object and at 16 MiB of output.
func Inflate(pack []byte) []byte {
	if len(pack) < 12 || string(pack[:4]) != "PACK" {
		return nil
	}
	count := binary.BigEndian.Uint32(pack[8:12])
	rd := bytes.NewReader(pack[12:])
	var out bytes.Buffer
	for i := uint32(0); i < count && i < 100000 && out.Len() < maxInflate; i++ {
		c, err := rd.ReadByte()
		if err != nil {
			break
		}
		typ := (c >> 4) & 7
		for c&0x80 != 0 { // rest of the size varint
			if c, err = rd.ReadByte(); err != nil {
				return out.Bytes()
			}
		}
		switch typ {
		case 6: // ofs-delta: base offset varint
			for {
				if c, err = rd.ReadByte(); err != nil || c&0x80 == 0 {
					break
				}
			}
		case 7: // ref-delta: base object id
			if _, err := rd.Seek(20, io.SeekCurrent); err != nil {
				return out.Bytes()
			}
		}
		zr, err := zlib.NewReader(rd) // *bytes.Reader is a flate.Reader: zlib stops exactly at the stream end
		if err != nil {
			break
		}
		if _, err := io.Copy(&out, io.LimitReader(zr, int64(maxInflate-out.Len()))); err != nil {
			break
		}
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// BuildPack returns a version 2 pack holding blobs (what a client sends when pushing those files).
func BuildPack(blobs ...[]byte) []byte {
	var b bytes.Buffer
	b.WriteString("PACK")
	_ = binary.Write(&b, binary.BigEndian, uint32(2))
	_ = binary.Write(&b, binary.BigEndian, uint32(len(blobs))) //nolint:gosec // G115: test and emulation packs hold a few blobs
	for _, blob := range blobs {
		n := len(blob)
		c := byte(3<<4) | byte(n&15) // type 3: blob
		n >>= 4
		for n > 0 {
			b.WriteByte(c | 0x80)
			c, n = byte(n&0x7f), n>>7
		}
		b.WriteByte(c)
		zw := zlib.NewWriter(&b)
		_, _ = zw.Write(blob)
		_ = zw.Close()
	}
	sum := sha1.Sum(b.Bytes()) //nolint:gosec // G401: pack format trailer
	b.Write(sum[:])
	return b.Bytes()
}

// PushRequest is the body of a receive-pack POST that creates ref with a pack of blobs.
func PushRequest(ref string, blobs ...[]byte) []byte {
	cmd := pkt(zeroID + " " + strings.Repeat("1", 40) + " " + ref + "\x00report-status\n")
	return append([]byte(cmd+"0000"), BuildPack(blobs...)...)
}
