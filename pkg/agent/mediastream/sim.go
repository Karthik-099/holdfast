package mediastream

import (
	"context"
	"time"

	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

// SimTarget lets the simulator call a bot over a Twilio media stream: each 20 ms step sends the caller's frame and
// returns the bot's audio for the same 20 ms as it would have played, paced to the wall clock.
type SimTarget struct {
	URL     string
	Options Options // Frame is ignored: steps are paced by the simulator's frames
}

func (t *SimTarget) ID() string { return "media-stream:" + t.URL }

func (t *SimTarget) OpenAudio(ctx context.Context, c sim.CallInfo) (sim.AudioSession, error) {
	o := t.Options
	o.CustomParameters = map[string]string{"conversationId": c.ConversationID, "scenarioId": c.ScenarioID}
	for k, v := range t.Options.CustomParameters {
		o.CustomParameters[k] = v
	}
	s, err := Dial(ctx, t.URL, o)
	if err != nil {
		return nil, err
	}
	return &simSession{s: s}, nil
}

type simSession struct {
	s      *Session
	start  time.Time
	origin int // agent track sample where the first step began
	steps  int
}

const frame8k = Rate * sim.FrameMs / 1000

func (ss *simSession) Step(ctx context.Context, caller sim.Frame) (sim.Frame, error) {
	if ss.steps == 0 {
		ss.start, ss.origin = time.Now(), int(ss.s.Now())*Rate/1000
	}
	pcm := Narrowband(caller.PCM, sim.SampleRate)
	ss.s.mu.Lock()
	ss.s.caller = append(pad(ss.s.caller, ss.origin+ss.steps*frame8k), pcm...)
	ss.s.mu.Unlock()
	if err := ss.s.sendFrame(ctx, audio.MulawEncode(pcm)); err != nil {
		return sim.Frame{}, err
	}
	ss.steps++
	// wait until this frame's 20 ms have played, so the bot's audio for it has arrived
	select {
	case <-time.After(time.Until(ss.start.Add(time.Duration(ss.steps*sim.FrameMs) * time.Millisecond))):
	case <-ctx.Done():
		return sim.Frame{}, ctx.Err()
	case <-ss.s.closed:
	}
	i := ss.origin + (ss.steps-1)*frame8k
	ss.s.mu.Lock()
	out := make([]int16, frame8k)
	if i < len(ss.s.agent) {
		copy(out, ss.s.agent[i:])
	}
	ss.s.mu.Unlock()
	f := sim.Frame{PCM: audio.Resample(out, Rate, sim.SampleRate)}
	select {
	case <-ss.s.closed:
		f.End = true
	default:
	}
	return f, nil
}

func (ss *simSession) Close() error {
	ss.s.Close()
	return nil
}
