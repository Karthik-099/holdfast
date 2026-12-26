// Package sim simulates callers talking to a voice or chat agent, in text (seconds per suite) or audio (20 ms
// frames, with noise, codec, packet loss and barge-in), and records every conversation as a conv.Conversation for
// pkg/evals to score.
//
//	personas, _ := sim.BuiltinPersonas()       // sim/personas/*.yaml, or sim.LoadPersonas(dir)
//	suite, _ := sim.LoadSuite("suite.yaml")    // or sim.BuiltinSuites(), sim.ParseSuite(b, personas)
//	convs, err := sim.Run(ctx, suite, &sim.DemoAgent{}, sim.Options{Seed: 7, Mode: sim.ModeText})
//
// Determinism: each conversation's seed is ConversationSeed(run seed, scenario, persona, condition, repeat), and
// every random choice comes from it, so the same seed gives the same transcript and, in audio mode against the demo
// agent, the same recording hash. Without a caller model or TTS everything runs offline.
package sim
