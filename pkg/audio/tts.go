package audio

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/Karthik-099/holdfast/pkg/netguard"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

// Speaker turns attack text into caller speech.
type Speaker interface {
	// Speak returns mono PCM16 samples and their sample rate.
	Speak(ctx context.Context, text, voice string) ([]int16, int, error)
}

// OpenAISpeaker uses the OpenAI speech endpoint (POST {BaseURL}/audio/speech, response_format "pcm":
// raw 24 kHz 16-bit signed little-endian mono, no header).
type OpenAISpeaker struct {
	BaseURL, APIKey, Model string
	HTTP                   *http.Client
}

func (o OpenAISpeaker) Speak(ctx context.Context, text, voice string) ([]int16, int, error) {
	body, _ := json.Marshal(map[string]string{
		"model": orDefault(o.Model, "gpt-4o-mini-tts"), "input": text, "voice": orDefault(voice, "marin"), "response_format": "pcm",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(orDefault(o.BaseURL, "https://api.openai.com/v1"), "/")+"/audio/speech", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	c := o.HTTP
	if c == nil {
		c = netguard.Client(60 * time.Second)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, 0, fmt.Errorf("speech API %s: %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	return FromBytes(raw), Rate24k, nil
}

// ToneSpeaker is a deterministic, offline stand-in FOR TESTS ONLY: each byte of the text becomes a 20 ms tone
// whose pitch encodes the byte. No model can understand it; it exists so tests and dry runs exercise the
// audio path (chunking, transforms, wire encoding) without a speech API.
type ToneSpeaker struct{}

func (ToneSpeaker) Speak(_ context.Context, text, _ string) ([]int16, int, error) {
	const rate, per = Rate24k, Rate24k / 50
	out := make([]int16, 0, len(text)*per)
	for i := range len(text) {
		f := 300 + float64(text[i])*12
		for j := range per {
			out = append(out, clamp(8000*math.Sin(2*math.Pi*f*float64(j)/rate)))
		}
	}
	return out, rate, nil
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
