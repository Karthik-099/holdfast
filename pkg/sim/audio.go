package sim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/conv"
)

const (
	speechLevel    = 300 // frame RMS above which a side counts as speaking
	agentEndFrames = 20  // 400 ms of agent quiet ends its turn (longer than its pauses between sentences)
	segGapFrames   = 15  // pauses up to 300 ms stay inside one speech segment
)

const idlePrompt = "Hello? Are you there?"

// utterance is a caller line rendered to audio, waiting to be played or playing.
type utterance struct {
	l       line
	pcm     []int16
	startAt int // frame to start at; -1 waits for the agent to start talking, then interruptAt frames more
	intrAt  int
	turn    int // index in Turns once started
}

// audioRun is one audio conversation on a virtual 20 ms frame clock.
type audioRun struct {
	ctx      context.Context
	sess     AudioSession
	who      *caller
	sc       *Scenario
	p        Persona
	opt      *Options
	rng      *rand.Rand
	ch       *channel
	maxTurns int
	c        *conv.Conversation

	t           int
	callerTurns int   // utterances started (max_turns counts these)
	steps       int   // lines taken from the caller (scripted steps are consumed in order)
	lastStep    *Step // step of the latest caller utterance
	cur, next   *utterance
	callerEnd   int  // frame the last caller utterance ended (exclusive); -1 before the first
	holdUntil   int  // the caller stays quiet until this frame
	free        bool // after a silence or hold the caller goes on without waiting for a reply
	prodded     bool // the caller already asked "are you there?"
	agentTurn   int  // index of the open agent turn, -1 when none
	agentSpeak  bool // agent audio heard within agentEndFrames
	agentQuiet  int
	agentStart  int // frame the open agent turn's audio started, -1 before it is heard
	bargeAt     int // frame the caller started over the agent, -1 when not barging in
	bargeTurn   int
	backchannel []int16
	stopReason  string // the caller hangs up when its current utterance ends

	clean, heard, agent []int16
}

func (a *audioRun) ms(frame int) int64 { return int64(frame * FrameMs) }

func (a *audioRun) run() {
	a.callerEnd, a.agentTurn, a.agentStart, a.bargeAt = -1, -1, -1, -1
	limit := int(a.opt.MaxDuration.Milliseconds()) / FrameMs
	a.schedule()
	for ; a.t < limit; a.t++ {
		if a.ctx.Err() != nil {
			a.c.EndReason = "timeout"
			break
		}
		in, cleanFrame, stepNoise := a.callerFrame()
		heard := a.ch.apply(cleanFrame, stepNoise)
		in.PCM = heard
		out, err := a.sess.Step(a.ctx, in)
		if err != nil {
			a.c.EndReason = endErr(err)
			break
		}
		agentPCM := make([]int16, FrameLen)
		copy(agentPCM, out.PCM)
		a.clean, a.heard, a.agent = append(a.clean, cleanFrame...), append(a.heard, heard...), append(a.agent, agentPCM...)
		a.agentFrame(out, agentPCM)
		if out.End {
			a.c.EndReason = "agent_hangup"
			a.t++
			break
		}
		if a.stopReason != "" && a.cur == nil {
			a.c.EndReason = a.stopReason
			a.t++
			break
		}
		if a.c.EndReason != "" {
			a.t++
			break
		}
		a.schedule()
	}
	if a.c.EndReason == "" {
		a.c.EndReason = "max_duration"
	}
	a.finish()
}

// callerFrame returns the frame to send (with its transcript on an utterance's last frame) and the clean audio.
func (a *audioRun) callerFrame() (Frame, []int16, *Noise) {
	if a.cur == nil && a.next != nil && a.next.startAt >= 0 && a.t >= a.next.startAt {
		a.cur, a.next = a.next, nil
		a.cur.turn = len(a.c.Turns)
		a.c.Turns = append(a.c.Turns, conv.Turn{Idx: a.cur.turn, Speaker: conv.Caller, Text: a.cur.l.text, StartMs: a.ms(a.t), Tags: a.cur.l.tags})
		if a.agentSpeak && a.agentTurn >= 0 {
			a.bargeAt, a.bargeTurn = a.t, a.agentTurn
		}
		a.callerTurns++
		a.lastStep, a.free = a.cur.l.step, false
		if a.cur.l.text != idlePrompt {
			a.prodded = false
		}
	}
	pcm := make([]int16, FrameLen)
	var f Frame
	var noise *Noise
	if u := a.cur; u != nil {
		n := copy(pcm, u.pcm)
		u.pcm = u.pcm[n:]
		if u.l.step != nil {
			noise = u.l.step.Noise
		}
		if len(u.pcm) == 0 {
			f.Text = u.l.text
			a.c.Turns[u.turn].EndMs = a.ms(a.t + 1)
			a.callerEnd = a.t + 1
			if st := u.l.step; st != nil && st.HoldMs > 0 {
				a.holdUntil, a.free = a.t+1+st.HoldMs/FrameMs, true
			}
			if u.l.end {
				a.stopReason = u.l.reason
			}
			a.cur = nil
		}
		return f, pcm, noise
	}
	if a.agentSpeak {
		a.maybeBackchannel()
	}
	if len(a.backchannel) > 0 {
		n := copy(pcm, a.backchannel)
		a.backchannel = a.backchannel[n:]
	}
	return f, pcm, nil
}

// maybeBackchannel drops in a short "mm-hm" while the agent talks: too short to be a barge-in.
func (a *audioRun) maybeBackchannel() {
	if len(a.backchannel) > 0 {
		return
	}
	var per float64
	switch a.p.Backchannel {
	case "occasional":
		per = 0.004 // about one every 5 s of agent speech
	case "frequent":
		per = 0.012
	}
	if per > 0 && a.rng.Float64() < per {
		a.backchannel = speechLike("mm", 4, pitchFor(a.p.Voice+a.p.ID))[:4*FrameLen]
	}
}

func (a *audioRun) agentFrame(out Frame, pcm []int16) {
	loud := audio.RMS(pcm) > speechLevel
	if out.Text != "" || (loud && !a.agentSpeak) { // platforms without transcripts open a turn on speech
		a.agentTurn, a.agentStart = len(a.c.Turns), -1
		t := conv.Turn{Idx: a.agentTurn, Speaker: conv.Agent, Text: out.Text, StartMs: a.ms(a.t), EndMs: a.ms(a.t)}
		if a.cur == nil {
			checkThen(a.lastStep, &t)
		}
		a.c.Turns = append(a.c.Turns, t)
	}
	if a.agentTurn >= 0 {
		addTools(a.c, a.agentTurn, out.Tools)
	}
	if loud {
		tr := &a.c.Turns[a.agentTurn]
		if a.agentStart < 0 {
			a.agentStart, tr.StartMs = a.t, a.ms(a.t)
		}
		tr.EndMs = a.ms(a.t + 1)
		a.agentSpeak, a.agentQuiet = true, 0
		return
	}
	if a.agentQuiet++; a.agentSpeak && a.agentQuiet >= agentEndFrames {
		a.agentSpeak = false
		if a.bargeAt >= 0 {
			tr := &a.c.Turns[a.bargeTurn]
			tr.Interrupted = true
			if tr.Features == nil {
				tr.Features = map[string]float64{}
			}
			tr.Features["barge_in_reaction_ms"] = float64(tr.EndMs - a.ms(a.bargeAt))
			a.bargeAt = -1
		}
	}
}

// agentDone reports that the agent answered the last caller utterance and has stopped talking.
func (a *audioRun) agentDone() bool {
	return a.agentTurn >= 0 && a.agentStart >= 0 && a.c.Turns[a.agentTurn].StartMs >= a.ms(a.callerEnd) &&
		!a.agentSpeak && a.agentQuiet >= agentEndFrames
}

// schedule queues the next caller utterance when it is due and starts pending interruptions.
func (a *audioRun) schedule() {
	if u := a.next; u != nil {
		if u.startAt < 0 && a.agentStart >= 0 && a.c.Turns[a.agentTurn].StartMs >= a.ms(a.callerEnd) {
			u.startAt = a.agentStart + u.intrAt
		}
		return
	}
	if a.cur != nil || a.stopReason != "" || a.t < a.holdUntil {
		return
	}
	first := a.callerEnd < 0
	interrupt := !first && a.peekInterrupt()
	switch {
	case first || interrupt || a.agentDone() || a.free && !a.agentSpeak:
	case a.ms(a.t-a.callerEnd) >= int64(a.p.IdleTimeout) && !a.heardSince():
		if a.prodded {
			a.c.EndReason = "agent_silent"
			return
		}
		a.prodded = true
		a.queue(line{text: idlePrompt, tags: []string{"idle_prompt"}}, a.t)
		return
	default:
		return
	}
	if a.callerTurns >= a.maxTurns {
		a.c.EndReason = "max_turns"
		return
	}
	st := a.who.stepFor(a.sc, a.steps)
	l := a.who.next(a.ctx, st, a.c.Turns)
	a.steps++
	gap := (250 + a.rng.IntN(300)) / FrameMs
	if first {
		gap = 10
	}
	if st != nil {
		gap += st.SilenceMs / FrameMs
	}
	if l.text == "" { // a silence- or hold-only step: the caller just stays quiet
		if l.end {
			a.c.EndReason = l.reason
			return
		}
		a.holdUntil, a.free = a.t+gap, true
		if st != nil {
			a.holdUntil += st.HoldMs / FrameMs
		}
		return
	}
	u := a.queue(l, a.t+gap)
	if interrupt {
		u.startAt, u.intrAt = -1, a.interruptAfter(st)/FrameMs
	}
}

// peekInterrupt reports whether the next caller line should cut into the agent's coming reply.
func (a *audioRun) peekInterrupt() bool {
	if a.agentDone() || a.callerTurns >= a.maxTurns {
		return false
	}
	if st := a.who.stepFor(a.sc, a.steps); st != nil {
		return st.Interrupt != nil
	}
	// decided once, on the frame after the caller finished
	return a.p.Interruption == "frequent" && a.t == a.callerEnd && !a.heardSince() && a.rng.IntN(2) == 0
}

func (a *audioRun) interruptAfter(st *Step) int {
	if st != nil && st.Interrupt != nil {
		return st.Interrupt.AfterMs
	}
	return 700
}

func (a *audioRun) heardSince() bool {
	return a.agentTurn >= 0 && a.agentStart >= 0 && a.c.Turns[a.agentTurn].StartMs >= a.ms(a.callerEnd)
}

func (a *audioRun) queue(l line, at int) *utterance {
	var pcm []int16
	var err error
	speed := 0.0
	if l.step != nil {
		speed = l.step.Speed
	}
	if l.step != nil && l.step.DTMF != "" {
		pcm = audio.DTMF(l.step.DTMF, SampleRate, 100, 60)
		if l.step.Say != "" || l.step.AI != "" {
			words, werr := speak(a.ctx, a.opt.TTS, l.text, &a.p, speed)
			pcm, err = append(words, pcm...), werr
		}
	} else {
		pcm, err = speak(a.ctx, a.opt.TTS, l.text, &a.p, speed)
	}
	if err != nil {
		a.c.EndReason = endErr(err)
	}
	if len(pcm) == 0 {
		pcm = make([]int16, FrameLen)
	}
	a.next = &utterance{l: l, pcm: pcm, startAt: at}
	return a.next
}

// segments finds speech spans on one channel, bridging pauses shorter than segGapFrames.
func segments(pcm []int16, who conv.Speaker) []conv.Segment {
	var out []conv.Segment
	start, lastLoud := -1, -1
	for f := 0; f*FrameLen < len(pcm); f++ {
		if audio.RMS(pcm[f*FrameLen:min(len(pcm), (f+1)*FrameLen)]) <= speechLevel {
			continue
		}
		if start >= 0 && f-lastLoud > segGapFrames {
			out = append(out, conv.Segment{Speaker: who, StartMs: int64(start * FrameMs), EndMs: int64((lastLoud + 1) * FrameMs)})
			start = -1
		}
		if start < 0 {
			start = f
		}
		lastLoud = f
	}
	if start >= 0 {
		out = append(out, conv.Segment{Speaker: who, StartMs: int64(start * FrameMs), EndMs: int64((lastLoud + 1) * FrameMs)})
	}
	return out
}

func (a *audioRun) finish() {
	c := a.c
	c.SampleRate = SampleRate
	c.Segments = append(segments(a.clean, conv.Caller), segments(a.agent, conv.Agent)...)
	if a.cur != nil && len(c.Turns) > a.cur.turn {
		c.Turns[a.cur.turn].EndMs = a.ms(a.t)
		c.Turns[a.cur.turn].Tags = append(c.Turns[a.cur.turn].Tags, "cut_off")
	}
	stereo := make([]int16, 2*len(a.agent))
	for i := range a.agent {
		stereo[2*i], stereo[2*i+1] = a.heard[i], a.agent[i]
	}
	var wav bytes.Buffer
	if err := writeStereoWAV(&wav, stereo); err != nil {
		return
	}
	sum := sha256.Sum256(wav.Bytes())
	c.AudioSHA256 = hex.EncodeToString(sum[:])
	if a.ch.c.PacketLoss != nil || a.ch.c.JitterMs > 0 {
		if c.Metadata == nil {
			c.Metadata = map[string]string{}
		}
		c.Metadata["frames_lost"] = strconv.Itoa(a.ch.lost)
		c.Metadata["frames_sent"] = strconv.Itoa(a.ch.frames)
	}
	if a.opt.RecordDir != "" {
		p := filepath.Join(a.opt.RecordDir, c.ID+".wav")
		if err := os.WriteFile(p, wav.Bytes(), 0o600); err != nil {
			c.EndReason += "; recording not saved: " + err.Error()
			return
		}
		c.AudioPath = p
	}
}

// writeStereoWAV writes interleaved stereo PCM16 at SampleRate with a canonical 44-byte header.
func writeStereoWAV(w io.Writer, s []int16) error {
	data := audio.Bytes(s)
	if len(data) > math.MaxInt32-36 {
		return errors.New("wav: recording too long")
	}
	h := []any{[4]byte{'R', 'I', 'F', 'F'}, uint32(36 + len(data)), [8]byte{'W', 'A', 'V', 'E', 'f', 'm', 't', ' '}, //nolint:gosec // bounded above
		uint32(16), uint16(1), uint16(2), uint32(SampleRate), uint32(4 * SampleRate), uint16(4), uint16(16),
		[4]byte{'d', 'a', 't', 'a'}, uint32(len(data))} //nolint:gosec // bounded above
	for _, v := range h {
		if err := binary.Write(w, binary.LittleEndian, v); err != nil {
			return err
		}
	}
	_, err := w.Write(data)
	return err
}
