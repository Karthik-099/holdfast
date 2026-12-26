package mediastream

import (
	"context"
	"math"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

func TestSimTarget(t *testing.T) {
	bot := &fakeBot{t: t}
	ws := httptest.NewServer(bot)
	defer ws.Close()
	var tgt sim.AudioTarget = &SimTarget{URL: strings.Replace(ws.URL, "http://", "ws://", 1)}
	sess, err := tgt.OpenAudio(context.Background(), sim.CallInfo{ConversationID: "c-1", ScenarioID: "book"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	speech := func(i int) []int16 {
		s := make([]int16, sim.FrameLen)
		for j := range s {
			s[j] = int16(6000 * math.Sin(2*math.Pi*300*float64(i*sim.FrameLen+j)/sim.SampleRate))
		}
		return s
	}
	voicedSteps := func(from, to int, caller func(int) []int16) int {
		n := 0
		for i := from; i < to; i++ {
			f, err := sess.Step(context.Background(), sim.Frame{PCM: caller(i)})
			if err != nil {
				t.Fatal(err)
			}
			if len(f.PCM) != sim.FrameLen {
				t.Fatalf("frame of %d samples", len(f.PCM))
			}
			if audio.RMS(f.PCM) > voiced {
				n++
			}
		}
		return n
	}
	silent := func(int) []int16 { return make([]int16, sim.FrameLen) }
	if n := voicedSteps(0, 25, silent); n < 10 { // the 300 ms greeting plays within the first 500 ms
		t.Errorf("greeting heard in %d frames", n)
	}
	voicedSteps(25, 40, speech)                   // the caller talks for 300 ms
	if n := voicedSteps(40, 75, silent); n < 10 { // the bot answers 150 ms after the caller stops, for 400 ms
		t.Errorf("answer heard in %d frames", n)
	}
	bot.mu.Lock()
	defer bot.mu.Unlock()
	if bot.start["customParameters"].(map[string]any)["conversationId"] != "c-1" || bot.media != 75 {
		t.Errorf("start %v media %d", bot.start, bot.media)
	}
}
