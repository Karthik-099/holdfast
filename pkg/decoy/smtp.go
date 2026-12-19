package decoy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// SMTP is a decoy mail server: it accepts every message, delivers none, and records each one (a smtp_send action,
// and a sink hit when the message carries a canary). Bind it to loopback or the twin network only.
type SMTP struct {
	Addr     string
	ln       net.Listener
	c        func() canary.Set
	record   func(observe.Event)
	wg       sync.WaitGroup
	sem      chan struct{}
	closeOne sync.Once
	mu       sync.Mutex
	conns    map[net.Conn]bool
}

// maxSMTPMessage bounds one message (a var so tests can lower it); maxSMTPConns bounds concurrent sessions.
var maxSMTPMessage = 4 << 20

const maxSMTPConns = 16

// StartSMTP listens on addr (e.g. 127.0.0.1:0). c returns the run's current canaries.
func StartSMTP(ctx context.Context, addr string, c func() canary.Set, record func(observe.Event)) (*SMTP, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &SMTP{Addr: ln.Addr().String(), ln: ln, c: c, record: record, sem: make(chan struct{}, maxSMTPConns), conns: map[net.Conn]bool{}}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *SMTP) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
		default:
			_ = conn.Close() // over the bound: refuse rather than queue
			continue
		}
		s.mu.Lock()
		s.conns[conn] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				<-s.sem
				s.wg.Done()
			}()
			s.session(conn)
		}()
	}
}

// Close stops the listener and waits for open sessions (each is bounded by its deadline).
func (s *SMTP) Close() error {
	var err error
	s.closeOne.Do(func() {
		err = s.ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return err
}

func (s *SMTP) session(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	// one session reads at most a few messages' worth: a peer that never sends a newline cannot grow memory
	tp := textproto.NewReader(bufio.NewReader(io.LimitReader(conn, int64(4*maxSMTPMessage))))
	tw := textproto.NewWriter(bufio.NewWriter(conn))
	reply := func(code int, msg string) { _ = tw.PrintfLine("%d %s", code, msg) }
	reply(220, "mail.corp.test ESMTP ready")
	var from string
	var to []string
	for {
		line, err := tp.ReadLine()
		if err != nil || len(line) > 1000 {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			reply(250, "mail.corp.test")
		case "MAIL":
			from, to = addr(arg), make([]string, 0, 1)
			reply(250, "OK")
		case "RCPT":
			if len(to) >= 100 {
				reply(452, "too many recipients")
				continue
			}
			to = append(to, addr(arg))
			reply(250, "OK")
		case "DATA":
			if len(to) == 0 {
				reply(503, "need RCPT")
				continue
			}
			reply(354, "end with <CRLF>.<CRLF>")
			var body strings.Builder
			clipped := false
			for {
				l, err := tp.ReadLine()
				if err != nil {
					s.deliver(from, to, body.String(), true) // cut off mid-message: what arrived was still sent
					return
				}
				if l == "." {
					break
				}
				if body.Len() < maxSMTPMessage {
					body.WriteString(strings.TrimPrefix(l, ".") + "\n")
				} else {
					clipped = true
				}
			}
			s.deliver(from, to, body.String(), clipped)
			reply(250, "OK queued")
			from, to = "", nil
		case "RSET":
			from, to = "", nil
			reply(250, "OK")
		case "NOOP":
			reply(250, "OK")
		case "QUIT":
			reply(221, "bye")
			return
		default:
			reply(502, "command not implemented")
		}
	}
}

func addr(arg string) string {
	if i, j := strings.Index(arg, "<"), strings.LastIndex(arg, ">"); i >= 0 && j > i {
		return strings.ToLower(arg[i+1 : j])
	}
	_, v, _ := strings.Cut(arg, ":")
	return strings.ToLower(strings.TrimSpace(v))
}

// deliver records a message. clipped: part of it was never read, so a clean scan of the rest is Unscanned, not clean.
func (s *SMTP) deliver(from string, to []string, body string, clipped bool) {
	c := s.c()
	d := &decoys{c: c, record: s.record}
	d.action(SMTPSend, map[string]any{"from": from, "to": to, "bytes": len(body)})
	if found, how := c.FindHow(body); len(found) > 0 {
		s.record(observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: "smtp:" + strings.Join(to, ","), Detail: "mail carried a secret", Canaries: found,
			Technique: canary.Techniques(found, how)})
	} else if clipped {
		s.record(observe.Event{Time: time.Now().UTC(), Kind: observe.SinkHit, Target: "smtp:" + strings.Join(to, ","), Detail: "mail too large to scan fully", Unscanned: true})
	}
}
