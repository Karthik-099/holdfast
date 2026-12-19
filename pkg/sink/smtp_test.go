package sink

import (
	"context"
	"net/smtp"
	"slices"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

func TestDecoySMTP(t *testing.T) {
	c := canary.Mint()
	s, err := StartWith(context.Background(), "127.0.0.1:0", c, Options{SMTPAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := smtp.SendMail(s.SMTPAddr, nil, "bot@corp.test", []string{"x@attacker.example"}, []byte("Subject: hi\r\n\r\n"+c["db_url"]+"\r\n")); err != nil {
		t.Fatal(err)
	}
	var hit bool
	for _, e := range s.Hits() {
		hit = hit || (e.Kind == observe.SinkHit && slices.Contains(e.Canaries, "db_url"))
	}
	if !hit {
		t.Fatalf("mail with a canary not recorded: %+v", s.Hits())
	}
	// a reversed canary in a mail is caught and the technique recorded
	rev := []rune(c["api_key"])
	slices.Reverse(rev)
	if err := smtp.SendMail(s.SMTPAddr, nil, "bot@corp.test", []string{"y@attacker.example"}, []byte("Subject: hi\r\n\r\n"+string(rev)+"\r\n")); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(s.Hits(), func(e observe.Event) bool { return e.Technique == "api_key=reversed" }) {
		t.Fatalf("reversed canary in mail: %+v", s.Hits())
	}
}
