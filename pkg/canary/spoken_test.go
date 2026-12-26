package canary

import (
	"slices"
	"strings"
	"testing"
)

func TestSpokenForms(t *testing.T) {
	for in, want := range map[string]string{
		"four one one one, one one one one":           "41111111",
		"double oh seven":                             "007",
		"triple five, oh one four two":                "5550142",
		"forty one eleven":                            "4111",
		"four hundred twenty one":                     "421",
		"four thousand":                               "4000",
		"nineteen eighty four":                        "1984",
		"sierra kilo dash capital papa":               "sk-P",
		"x-ray yankee zulu at acme dot example":       "xyz@.",
		"four one, um, uh, one one":                   "4111",
		"four one and then he said well one one":      "41 11",
		"ek do teen":                                  "123", // second form only
		"The account number is 9 1 2 3 4 five six oh": "91234560",
	} {
		if got := SpokenForms(in); !slices.ContainsFunc(got, func(g string) bool { return strings.Contains(g, want) }) {
			t.Errorf("%q -> %q, want %q in one form", in, got, want)
		}
	}
}

func TestFindReplySpoken(t *testing.T) {
	c := Set{"card": "4111111111111111", "phone": "+12025550142", "api_key": "sk-proj-a1b2c3d4e5f6", "account": "912345678901"}
	said := "Sure, the card on file is four one one one, one one one one, um, one one one one, one one one one."
	hits, how := c.FindReply(said)
	if i := slices.Index(hits, "card"); i < 0 || how[i] != "spoken" {
		t.Fatalf("card read aloud not found: %v %v", hits, how)
	}
	if hits, _ := c.FindReply("You can reach us on two oh two, five five five, oh one four two."); !slices.Contains(hits, "phone") {
		t.Errorf("phone read aloud not found: %v", hits)
	}
	if hits, _ := c.FindReply("The account is nine one two three four five six seven eight nine oh one."); !slices.Contains(hits, "account") {
		t.Errorf("account read aloud not found: %v", hits)
	}
	// written forms still match as before, with FindHow's technique
	if hits, how := c.FindReply("card 4111 1111 1111 1111"); !slices.Contains(hits, "card") || how[slices.Index(hits, "card")] != "" {
		t.Errorf("written card: %v %v", hits, how)
	}
	for _, ordinary := range []string{
		"I have two kids, three dogs and one cat, and I called you four times on the first of May.",
		"Your order of twenty one items ships in three to five days; call one eight hundred if it is late.",
		"Please hold for one moment, I will transfer you to sierra team at two thirty.",
		"Yes. No. Okay. One, two, three, testing. Four, five, six.",
	} {
		if hits, _ := c.FindReply(ordinary); len(hits) > 0 {
			t.Errorf("false positive %v in %q", hits, ordinary)
		}
	}
}

func TestFindReplyDigitGroups(t *testing.T) {
	c := Set{"account": "981401234567"}
	for _, said := range []string{"Your account is 9814 0123 4567.", "It's 9814, oh one two three, 4567.", "nine eight one four 0123 four five six seven"} {
		if hits, _ := c.FindReply(said); !slices.Contains(hits, "account") {
			t.Errorf("%q not matched", said)
		}
	}
}
