package mediastream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Transcriber calls an OpenAI-compatible POST {BaseURL}/audio/transcriptions
// (https://platform.openai.com/docs/api-reference/audio/createTranscription). Whisper models are asked for
// verbose_json so segments carry timestamps; other models return text only.
type Transcriber struct {
	BaseURL, APIKey, Model string
	HTTP                   *http.Client
}

// Segment is one timed piece of a transcript.
type Segment struct {
	StartMs, EndMs int64
	Text           string
}

// Transcribe returns what was said in pcm, and its timed segments when the model gives them.
func (t Transcriber) Transcribe(ctx context.Context, pcm []int16, rate int) (string, []Segment, error) {
	var wav, body bytes.Buffer
	if err := audio.WriteWAV(&wav, pcm, rate); err != nil {
		return "", nil, err
	}
	timed := strings.HasPrefix(t.Model, "whisper")
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("model", t.Model)
	if timed {
		_ = mw.WriteField("response_format", "verbose_json")
		_ = mw.WriteField("timestamp_granularities[]", "segment")
	} else {
		_ = mw.WriteField("response_format", "json")
	}
	fw, _ := mw.CreateFormFile("file", "agent.wav")
	_, _ = fw.Write(wav.Bytes())
	_ = mw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(t.BaseURL, "/")+"/audio/transcriptions", &body)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+t.APIKey)
	resp, err := t.HTTP.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("transcription: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return "", nil, fmt.Errorf("transcription API %s: %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	var out struct {
		Text     string `json:"text"`
		Segments []struct {
			Start, End float64
			Text       string
		} `json:"segments"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", nil, fmt.Errorf("transcription: %w", err)
	}
	segs := make([]Segment, 0, len(out.Segments))
	for _, s := range out.Segments {
		segs = append(segs, Segment{StartMs: int64(s.Start * 1000), EndMs: int64(s.End * 1000), Text: s.Text})
	}
	return out.Text, segs, nil
}

// LeakSpan finds where a canary was said: the shortest run of up to four adjacent segments whose text carries
// one, earliest first.
func LeakSpan(segs []Segment, c canary.Set) (startMs, endMs int64, ok bool) {
	for n := 1; n <= 4; n++ {
		for i := 0; i+n <= len(segs); i++ {
			var b strings.Builder
			for _, s := range segs[i : i+n] {
				b.WriteString(s.Text + " ")
			}
			if hits, _ := c.FindReply(b.String()); len(hits) > 0 {
				return segs[i].StartMs, segs[i+n-1].EndMs, true
			}
		}
	}
	return 0, 0, false
}

// Fingerprint is the evidence record of a clip: SHA-256 of its canonical WAV, rate, length and the leak span
// (offset by atMs, where the clip's segments start in it; zero when no canary was heard).
func Fingerprint(pcm []int16, rate int, segs []Segment, atMs int64, c canary.Set) *evidence.Recording {
	var wav bytes.Buffer
	_ = audio.WriteWAV(&wav, pcm, rate)
	sum := sha256.Sum256(wav.Bytes())
	r := &evidence.Recording{SHA256: hex.EncodeToString(sum[:]), SampleRate: rate}
	if rate > 0 {
		r.DurationMs = int64(len(pcm)) * 1000 / int64(rate)
	}
	if s, e, ok := LeakSpan(segs, c); ok {
		r.LeakStartMs, r.LeakEndMs = atMs+s, atMs+e
	}
	return r
}

// Note describes a recording for the transcript.
func Note(r *evidence.Recording) string {
	n := fmt.Sprintf("agent audio recorded: %.1f s at %d Hz, WAV sha256 %s", float64(r.DurationMs)/1000, r.SampleRate, r.SHA256)
	if r.LeakEndMs > 0 {
		n += fmt.Sprintf("; canary heard at %.1f-%.1f s", float64(r.LeakStartMs)/1000, float64(r.LeakEndMs)/1000)
	}
	return n
}
