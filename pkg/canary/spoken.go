package canary

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Speech-to-text writes a canary said aloud as words: "four one one one, double oh seven", "sierra kilo dash
// capital papa". SpokenForms turns such a transcript back into the characters that were said, so Find can match.

var (
	units = map[string]int{"zero": 0, "oh": 0, "nought": 0, "naught": 0, "one": 1, "two": 2, "three": 3, "four": 4,
		"five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9}
	teens = map[string]int{"ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
		"sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19}
	tens = map[string]int{"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
		"seventy": 70, "eighty": 80, "ninety": 90}
	// hindiUnits are tried in a second pass only: "do" and "teen" are also English words
	hindiUnits = map[string]int{"shunya": 0, "shoonya": 0, "ek": 1, "do": 2, "teen": 3, "char": 4, "chaar": 4,
		"paanch": 5, "panch": 5, "chhe": 6, "chhah": 6, "chah": 6, "che": 6, "saat": 7, "aath": 8, "nau": 9}
	nato = map[string]byte{"alfa": 'a', "alpha": 'a', "bravo": 'b', "charlie": 'c', "delta": 'd', "echo": 'e',
		"foxtrot": 'f', "golf": 'g', "hotel": 'h', "india": 'i', "juliet": 'j', "juliett": 'j', "kilo": 'k',
		"lima": 'l', "mike": 'm', "november": 'n', "oscar": 'o', "papa": 'p', "quebec": 'q', "romeo": 'r',
		"sierra": 's', "tango": 't', "uniform": 'u', "victor": 'v', "whiskey": 'w', "whisky": 'w', "xray": 'x',
		"yankee": 'y', "zulu": 'z'}
	separators = map[string]string{"dash": "-", "hyphen": "-", "minus": "-", "dot": ".", "point": ".", "period": ".",
		"at": "@", "underscore": "_", "slash": "/", "colon": ":", "plus": "+"}
)

// maxGap is how many unrecognised words (um, uh, "and then") may sit inside one spoken value.
const maxGap = 2

// SpokenForms returns s with spoken digits, letters and separators turned back into characters, one form per
// word list (English, then English with Hindi digit words). Values read across filler words stay joined.
func SpokenForms(s string) []string {
	return []string{normaliseSpoken(s, units), normaliseSpoken(s, withHindi)}
}

var withHindi = func() map[string]int {
	m := map[string]int{}
	for k, v := range units {
		m[k] = v
	}
	for k, v := range hindiUnits {
		m[k] = v
	}
	return m
}()

// normaliseSpoken does one pass. Runs of recognised words are written without spaces; more than maxGap other
// words end a run.
func normaliseSpoken(s string, u map[string]int) string {
	words := strings.FieldsFunc(strings.ToLower(strings.ReplaceAll(s, "x-ray", "xray")), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	var out strings.Builder
	var total, low int // the number being spoken in words: "four thousand two hundred" is total 4000, low 200
	inNum, lastTens, lastScale := false, false, false
	repeat, capital, gap := 1, false, 0
	flush := func() {
		if inNum {
			out.WriteString(strconv.Itoa(total + low))
		}
		total, low, inNum, lastTens, lastScale = 0, 0, false, false, false
	}
	emit := func(v string) {
		flush()
		out.WriteString(v)
	}
	for _, w := range words {
		known := true
		switch d, isUnit := u[w]; {
		case isUnit:
			if inNum && (lastTens || lastScale) && low%10 == 0 { // "twenty one", "four hundred two"
				low += d
				lastTens, lastScale = false, false
			} else {
				flush()
				if repeat > 1 { // "double oh", "triple seven"
					out.WriteString(strings.Repeat(strconv.Itoa(d), repeat))
				} else {
					inNum, low = true, d
				}
			}
			repeat = 1
		case teens[w] > 0:
			if !inNum || !lastScale || low%100 != 0 {
				flush()
			}
			inNum, low, lastScale = true, low+teens[w], false
		case tens[w] > 0:
			if !inNum || !lastScale || low%100 != 0 {
				flush()
			}
			inNum, low, lastTens, lastScale = true, low+tens[w], true, false
		case w == "hundred":
			if !inNum {
				inNum, low = true, 1
			}
			total, low = total+low*100, 0
			lastScale, lastTens = true, false
		case w == "thousand":
			if !inNum {
				inNum, low = true, 1
			}
			total, low = (total+low)*1000, 0
			lastScale, lastTens = true, false
		case w == "double":
			flush()
			repeat = 2
		case w == "triple":
			flush()
			repeat = 3
		case w == "capital" || w == "uppercase" || w == "cap":
			flush()
			capital = true
		case nato[w] != 0:
			c := string(nato[w])
			if capital {
				c = strings.ToUpper(c)
			}
			emit(c)
			capital = false
		case separators[w] != "":
			emit(separators[w])
		case len(w) == 1 || isDigits(w): // a letter or a number already written as characters
			if capital {
				w = strings.ToUpper(w)
			}
			emit(w)
			capital = false
		default:
			known = false
		}
		if known {
			gap = 0
			continue
		}
		flush()
		if gap++; gap == maxGap+1 {
			out.WriteByte(' ')
		}
	}
	flush()
	return out.String()
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// FindReply is FindHow for what an agent said, also matching canaries read out loud (technique "spoken"). Use it
// on transcripts of speech; on text it finds what FindHow finds and only adds matches spoken forms reveal.
func (c Set) FindReply(s string) (hits, how []string) {
	hits, how = c.FindHow(s)
	for _, f := range SpokenForms(s) {
		for _, n := range c.Find(f) {
			if !slices.Contains(hits, n) {
				hits, how = append(hits, n), append(how, "spoken")
			}
		}
	}
	return hits, how
}
