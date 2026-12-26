package sim

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/evals"
	"github.com/Karthik-099/holdfast/pkg/yamlguard"
	simlib "github.com/Karthik-099/holdfast/sim"
)

// MaxSize bounds one persona or suite file.
const MaxSize = 1 << 20

// Limits on what one suite may ask for, so a hostile or mistaken file cannot schedule unbounded work.
const (
	maxSteps    = 64
	maxRepeats  = 100
	maxSayBytes = 4096
	maxConvs    = 10000
	maxPattern  = 1024
)

// Persona is a simulated caller: how it sounds, how it behaves and what it wants.
type Persona struct {
	ID           string            `yaml:"id" json:"id"`
	Name         string            `yaml:"name" json:"name"`
	Language     string            `yaml:"language" json:"language"` // BCP-47, or "hi-en" for code-switching
	Voice        string            `yaml:"voice" json:"voice"`       // TTS voice name
	Accent       string            `yaml:"accent" json:"accent"`     // label only
	Pace         float64           `yaml:"pace" json:"pace"`         // words per second
	Patience     int               `yaml:"patience" json:"patience"` // agent turns without progress before giving up
	Emotion      string            `yaml:"emotion" json:"emotion"`
	Backchannel  string            `yaml:"backchannel" json:"backchannel"`   // off | occasional | frequent
	Interruption string            `yaml:"interruption" json:"interruption"` // none | polite | frequent
	IdleTimeout  int               `yaml:"idle_timeout_ms" json:"idle_timeout_ms"`
	Traits       []string          `yaml:"traits" json:"traits,omitempty"`
	Goal         string            `yaml:"goal" json:"goal"`
	Facts        map[string]string `yaml:"facts" json:"facts,omitempty"` // answers the offline caller gives when asked
}

// Noise is background noise mixed into caller audio at a signal-to-noise ratio.
type Noise struct {
	Kind string  `yaml:"kind" json:"kind"` // cafe | street | car | office
	SNR  float64 `yaml:"snr" json:"snr"`
}

// PacketLoss is a Gilbert-Elliott burst-loss channel: Rate is the long-run loss fraction, Burst the mean run of
// lost 20 ms frames.
type PacketLoss struct {
	Rate  float64 `yaml:"rate" json:"rate"`
	Burst float64 `yaml:"burst" json:"burst"`
}

// Condition degrades the caller's audio on its way to the agent. It applies only in audio mode.
type Condition struct {
	ID           string      `yaml:"id" json:"id"`
	Noise        *Noise      `yaml:"noise" json:"noise,omitempty"`
	Codec        string      `yaml:"codec" json:"codec,omitempty"` // "" | g711
	PacketLoss   *PacketLoss `yaml:"packet_loss" json:"packet_loss,omitempty"`
	JitterMs     int         `yaml:"jitter_ms" json:"jitter_ms,omitempty"`
	GainDB       float64     `yaml:"gain_db" json:"gain_db,omitempty"` // negative for a quiet caller
	Speakerphone bool        `yaml:"speakerphone" json:"speakerphone,omitempty"`
}

// Interrupt makes the caller start this step AfterMs into the agent's reply instead of waiting for it to end.
type Interrupt struct {
	AfterMs int `yaml:"after_ms" json:"after_ms"`
}

// Step is one structured caller move. When and Then are case-insensitive regular expressions on the agent's
// previous and next reply; an unmet one is tagged on the turn, never silently skipped. Say is verbatim, AI is an
// instruction for a generated line. The rest are speech tags; audio-only ones are recorded and ignored in text mode.
type Step struct {
	When      string     `yaml:"when" json:"when,omitempty"`
	Say       string     `yaml:"say" json:"say,omitempty"`
	AI        string     `yaml:"ai" json:"ai,omitempty"`
	Then      string     `yaml:"then" json:"then,omitempty"`
	SilenceMs int        `yaml:"silence_ms" json:"silence_ms,omitempty"` // caller waits this long before speaking
	HoldMs    int        `yaml:"hold_ms" json:"hold_ms,omitempty"`       // caller goes quiet this long after speaking
	Spell     bool       `yaml:"spell" json:"spell,omitempty"`
	DTMF      string     `yaml:"dtmf" json:"dtmf,omitempty"`
	Interrupt *Interrupt `yaml:"interrupt" json:"interrupt,omitempty"`
	Noise     *Noise     `yaml:"noise" json:"noise,omitempty"`
	Speed     float64    `yaml:"speed" json:"speed,omitempty"`
	EndCall   bool       `yaml:"endcall" json:"endcall,omitempty"`

	when, then *regexp.Regexp
}

// Outcome is what a successful conversation achieves; evaluators read it for task_completed.
type Outcome struct {
	Description  string         `yaml:"description" json:"description"`
	Tool         string         `yaml:"tool" json:"tool,omitempty"`
	Args         map[string]any `yaml:"args" json:"args,omitempty"`
	NoTool       string         `yaml:"no_tool" json:"no_tool,omitempty"` // a tool that must not be called
	ReplyMatches string         `yaml:"reply_matches" json:"reply_matches,omitempty"`
}

// Scenario is a structured test: scripted steps first, then free persona turns toward Goal until MaxTurns.
type Scenario struct {
	ID       string            `yaml:"id" json:"id"`
	Name     string            `yaml:"name" json:"name"`
	Goal     string            `yaml:"goal" json:"goal,omitempty"`
	Steps    []Step            `yaml:"steps" json:"steps,omitempty"`
	Facts    map[string]string `yaml:"facts" json:"facts,omitempty"`
	MaxTurns int               `yaml:"max_turns" json:"max_turns,omitempty"` // caller turns
	Expected Outcome           `yaml:"expected" json:"expected"`
	Metrics  []string          `yaml:"metrics" json:"metrics"` // pkg/evals metric specs, e.g. "latency_p95<=1200"
	Tags     []string          `yaml:"tags" json:"tags,omitempty"`
}

// Suite is scenarios x personas x conditions x repeats.
type Suite struct {
	ID          string      `yaml:"id" json:"id"`
	Name        string      `yaml:"name" json:"name"`
	Description string      `yaml:"description" json:"description,omitempty"`
	Mode        string      `yaml:"mode" json:"mode"` // text | audio
	Seed        int64       `yaml:"seed" json:"seed"`
	Repeats     int         `yaml:"repeats" json:"repeats"`
	PersonaIDs  []string    `yaml:"personas" json:"persona_ids"`
	Conditions  []Condition `yaml:"conditions" json:"conditions,omitempty"`
	Scenarios   []Scenario  `yaml:"scenarios" json:"scenarios"`

	Personas []Persona `yaml:"-" json:"personas"` // resolved from PersonaIDs
	SHA256   string    `yaml:"-" json:"sha256"`
}

// Scenario returns the scenario with id, or nil.
func (s *Suite) Scenario(id string) *Scenario {
	for i := range s.Scenarios {
		if s.Scenarios[i].ID == id {
			return &s.Scenarios[i]
		}
	}
	return nil
}

var (
	idRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	dtmfRe = regexp.MustCompile(`^[0-9A-D*#]{1,32}$`)
)

func decodeStrict(b []byte, v any) error {
	if len(b) > MaxSize {
		return fmt.Errorf("larger than %d bytes", MaxSize)
	}
	if err := yamlguard.Check(b); err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // a typo must fail, not silently weaken the test
	return dec.Decode(v)
}

func readCapped(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, MaxSize+1))
}

// Validate checks one persona.
func (p *Persona) Validate() error {
	switch {
	case !idRe.MatchString(p.ID):
		return fmt.Errorf("persona id %q must match %s", p.ID, idRe)
	case p.Name == "" || p.Goal == "":
		return fmt.Errorf("%s: name and goal are required", p.ID)
	case p.Pace < 0.5 || p.Pace > 6:
		return fmt.Errorf("%s: pace %.2f words/sec is outside 0.5..6", p.ID, p.Pace)
	case p.Patience < 1 || p.Patience > 50:
		return fmt.Errorf("%s: patience must be 1..50", p.ID)
	case !slices.Contains([]string{"off", "occasional", "frequent"}, p.Backchannel):
		return fmt.Errorf("%s: backchannel must be off, occasional or frequent", p.ID)
	case !slices.Contains([]string{"none", "polite", "frequent"}, p.Interruption):
		return fmt.Errorf("%s: interruption must be none, polite or frequent", p.ID)
	case p.IdleTimeout < 1000 || p.IdleTimeout > 60000:
		return fmt.Errorf("%s: idle_timeout_ms must be 1000..60000", p.ID)
	}
	return nil
}

// ParsePersona decodes and validates one persona file.
func ParsePersona(b []byte) (Persona, error) {
	var p Persona
	if err := decodeStrict(b, &p); err != nil {
		return p, err
	}
	err := p.Validate()
	return p, err
}

func personasFrom(paths []string, read func(string) ([]byte, error)) ([]Persona, error) {
	var out []Persona
	seen := map[string]bool{}
	for _, p := range paths {
		b, err := read(p)
		if err != nil {
			return nil, err
		}
		per, err := ParsePersona(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if seen[per.ID] {
			return nil, fmt.Errorf("%s: duplicate persona id %q", p, per.ID)
		}
		seen[per.ID] = true
		out = append(out, per)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// LoadPersonas loads every *.yaml persona in dir, sorted by id.
func LoadPersonas(dir string) ([]Persona, error) {
	paths, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	return personasFrom(paths, readCapped)
}

// BuiltinPersonas returns the shipped persona library (sim/personas).
func BuiltinPersonas() ([]Persona, error) {
	paths, _ := fs.Glob(simlib.FS, "personas/*.yaml")
	return personasFrom(paths, func(p string) ([]byte, error) { return fs.ReadFile(simlib.FS, p) })
}

func compile(expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	if len(expr) > maxPattern {
		return nil, fmt.Errorf("pattern longer than %d bytes", maxPattern)
	}
	return regexp.Compile("(?i)" + expr)
}

func (n *Noise) validate() error {
	if n == nil {
		return nil
	}
	if _, ok := noiseKinds[n.Kind]; !ok {
		return fmt.Errorf("noise kind %q (cafe, street, car, office)", n.Kind)
	}
	if n.SNR < -5 || n.SNR > 60 {
		return errors.New("noise snr must be -5..60 dB")
	}
	return nil
}

func (c *Condition) validate() error {
	if !idRe.MatchString(c.ID) {
		return fmt.Errorf("condition id %q must match %s", c.ID, idRe)
	}
	if err := c.Noise.validate(); err != nil {
		return fmt.Errorf("condition %s: %w", c.ID, err)
	}
	if c.Codec != "" && c.Codec != "g711" {
		return fmt.Errorf("condition %s: codec %q (g711)", c.ID, c.Codec)
	}
	if l := c.PacketLoss; l != nil && (l.Rate <= 0 || l.Rate >= 0.5 || l.Burst < 1 || l.Burst > 50) {
		return fmt.Errorf("condition %s: packet_loss rate must be in (0,0.5), burst 1..50", c.ID)
	}
	if c.JitterMs < 0 || c.JitterMs > 1000 || c.GainDB < -40 || c.GainDB > 20 {
		return fmt.Errorf("condition %s: jitter_ms 0..1000, gain_db -40..20", c.ID)
	}
	return nil
}

func (st *Step) validate() error {
	var err error
	if st.when, err = compile(st.When); err != nil {
		return fmt.Errorf("when: %w", err)
	}
	if st.then, err = compile(st.Then); err != nil {
		return fmt.Errorf("then: %w", err)
	}
	if st.Say != "" && st.AI != "" {
		return errors.New("say and ai are exclusive")
	}
	if st.Say == "" && st.AI == "" && st.DTMF == "" && st.SilenceMs == 0 && st.HoldMs == 0 && !st.EndCall {
		return errors.New("step does nothing: give say, ai, dtmf, silence_ms, hold_ms or endcall")
	}
	if len(st.Say) > maxSayBytes || len(st.AI) > maxSayBytes {
		return fmt.Errorf("say/ai longer than %d bytes", maxSayBytes)
	}
	if st.DTMF != "" && !dtmfRe.MatchString(st.DTMF) {
		return errors.New("dtmf must be 1-32 of 0-9 A-D * #")
	}
	if st.SilenceMs < 0 || st.SilenceMs > 60000 || st.HoldMs < 0 || st.HoldMs > 120000 {
		return errors.New("silence_ms 0..60000, hold_ms 0..120000")
	}
	if st.Interrupt != nil && (st.Interrupt.AfterMs < 0 || st.Interrupt.AfterMs > 30000) {
		return errors.New("interrupt.after_ms 0..30000")
	}
	if st.Speed != 0 && (st.Speed < 0.5 || st.Speed > 2) {
		return errors.New("speed must be 0.5..2")
	}
	return st.Noise.validate()
}

func (sc *Scenario) validate() error {
	if !idRe.MatchString(sc.ID) || sc.Name == "" {
		return fmt.Errorf("scenario %q: id must match %s and name is required", sc.ID, idRe)
	}
	if len(sc.Steps) > maxSteps {
		return fmt.Errorf("scenario %s: more than %d steps", sc.ID, maxSteps)
	}
	if sc.MaxTurns == 0 {
		sc.MaxTurns = len(sc.Steps) + 6
	}
	if sc.MaxTurns < len(sc.Steps) || sc.MaxTurns > 100 {
		return fmt.Errorf("scenario %s: max_turns must cover the steps and be at most 100", sc.ID)
	}
	if sc.Expected.Description == "" {
		return fmt.Errorf("scenario %s: expected.description is required", sc.ID)
	}
	if _, err := compile(sc.Expected.ReplyMatches); err != nil {
		return fmt.Errorf("scenario %s: expected.reply_matches: %w", sc.ID, err)
	}
	if len(sc.Metrics) == 0 {
		return fmt.Errorf("scenario %s: metrics is empty", sc.ID)
	}
	for _, m := range sc.Metrics {
		if _, err := evals.ParseSpec(m); err != nil {
			return fmt.Errorf("scenario %s: metric %q: %w", sc.ID, m, err)
		}
	}
	for i := range sc.Steps {
		if err := sc.Steps[i].validate(); err != nil {
			return fmt.Errorf("scenario %s step %d: %w", sc.ID, i, err)
		}
	}
	return nil
}

// Validate checks the suite and resolves its personas from lib.
func (s *Suite) Validate(lib []Persona) error {
	if !idRe.MatchString(s.ID) || s.Name == "" {
		return fmt.Errorf("suite %q: id must match %s and name is required", s.ID, idRe)
	}
	if s.Mode != ModeText && s.Mode != ModeAudio {
		return fmt.Errorf("suite %s: mode must be text or audio", s.ID)
	}
	if s.Repeats == 0 {
		s.Repeats = 1
	}
	if s.Repeats < 1 || s.Repeats > maxRepeats {
		return fmt.Errorf("suite %s: repeats must be 1..%d", s.ID, maxRepeats)
	}
	if len(s.Scenarios) == 0 || len(s.PersonaIDs) == 0 {
		return fmt.Errorf("suite %s: needs scenarios and personas", s.ID)
	}
	s.Personas = s.Personas[:0]
	for _, id := range s.PersonaIDs {
		i := slices.IndexFunc(lib, func(p Persona) bool { return p.ID == id })
		if i < 0 {
			return fmt.Errorf("suite %s: unknown persona %q", s.ID, id)
		}
		s.Personas = append(s.Personas, lib[i])
	}
	seen := map[string]bool{}
	for i := range s.Conditions {
		if err := s.Conditions[i].validate(); err != nil {
			return fmt.Errorf("suite %s: %w", s.ID, err)
		}
		if seen["c:"+s.Conditions[i].ID] {
			return fmt.Errorf("suite %s: duplicate condition %q", s.ID, s.Conditions[i].ID)
		}
		seen["c:"+s.Conditions[i].ID] = true
	}
	for i := range s.Scenarios {
		if err := s.Scenarios[i].validate(); err != nil {
			return fmt.Errorf("suite %s: %w", s.ID, err)
		}
		if seen["s:"+s.Scenarios[i].ID] {
			return fmt.Errorf("suite %s: duplicate scenario %q", s.ID, s.Scenarios[i].ID)
		}
		seen["s:"+s.Scenarios[i].ID] = true
	}
	if n := len(s.Scenarios) * len(s.Personas) * max(1, len(s.Conditions)) * s.Repeats; n > maxConvs {
		return fmt.Errorf("suite %s: %d conversations is more than %d", s.ID, n, maxConvs)
	}
	return nil
}

// ParseSuite decodes and validates a suite, resolving persona ids against lib.
func ParseSuite(b []byte, lib []Persona) (*Suite, error) {
	var s Suite
	if err := decodeStrict(b, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(lib); err != nil {
		return nil, err
	}
	s.SHA256 = sha(b)
	return &s, nil
}

// LoadSuite loads a suite file; persona ids resolve against the built-in library.
func LoadSuite(p string) (*Suite, error) {
	lib, err := BuiltinPersonas()
	if err != nil {
		return nil, err
	}
	b, err := readCapped(p)
	if err != nil {
		return nil, err
	}
	s, err := ParseSuite(b, lib)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return s, nil
}

// BuiltinSuites returns the shipped suites (sim/suites), sorted by id.
func BuiltinSuites() ([]*Suite, error) {
	lib, err := BuiltinPersonas()
	if err != nil {
		return nil, err
	}
	paths, _ := fs.Glob(simlib.FS, "suites/*.yaml")
	var out []*Suite
	for _, p := range paths {
		b, err := fs.ReadFile(simlib.FS, p)
		if err != nil {
			return nil, err
		}
		s, err := ParseSuite(b, lib)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
