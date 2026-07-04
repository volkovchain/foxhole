package pwgen

import (
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
)

// containsOnly сообщает, что все руны s принадлежат набору set.
func containsOnly(s, set string) bool {
	for _, r := range s {
		if !strings.ContainsRune(set, r) {
			return false
		}
	}
	return true
}

func TestRandomLength(t *testing.T) {
	for _, n := range []int{1, 8, 20, 64, 200} {
		got, err := Random(Options{Length: n, Lower: true})
		if err != nil {
			t.Fatalf("Random(len=%d): %v", n, err)
		}
		if l := len([]rune(got)); l != n {
			t.Errorf("длина %d, ожидалось %d", l, n)
		}
	}
}

func TestRandomClasses(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		set  string
	}{
		{"lower", Options{Length: 500, Lower: true}, lowerChars},
		{"upper", Options{Length: 500, Upper: true}, upperChars},
		{"digits", Options{Length: 500, Digits: true}, digitChars},
		{"symbols", Options{Length: 500, Symbols: true}, symbolChars},
		{"all", Options{Length: 500, Lower: true, Upper: true, Digits: true, Symbols: true},
			lowerChars + upperChars + digitChars + symbolChars},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Random(c.opts)
			if err != nil {
				t.Fatal(err)
			}
			if !containsOnly(got, c.set) {
				t.Errorf("вывод содержит символы вне класса %s: %q", c.name, got)
			}
		})
	}
}

func TestRandomNoAmbiguous(t *testing.T) {
	// Большая выборка: ни один неоднозначный символ не должен встретиться.
	got, err := Random(Options{Length: 5000, Lower: true, Upper: true, Digits: true, Symbols: true, NoAmbiguous: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(got, ambiguousChars) {
		t.Errorf("NoAmbiguous не исключил неоднозначные символы: %q", got)
	}
	// И при этом алфавит непуст и работоспособен.
	if len([]rune(got)) != 5000 {
		t.Errorf("неожиданная длина %d", len([]rune(got)))
	}
}

func TestRandomErrors(t *testing.T) {
	if _, err := Random(Options{Length: 0, Lower: true}); !errors.Is(err, ErrLength) {
		t.Errorf("Length=0: ожидалась ErrLength, получено %v", err)
	}
	if _, err := Random(Options{Length: -3, Lower: true}); !errors.Is(err, ErrLength) {
		t.Errorf("Length<0: ожидалась ErrLength, получено %v", err)
	}
	if _, err := Random(Options{Length: 10}); !errors.Is(err, ErrNoAlphabet) {
		t.Errorf("без классов: ожидалась ErrNoAlphabet, получено %v", err)
	}
}

// TestRandomDistribution — статистический smoke на отсутствие грубого modulo-bias:
// на большой выборке каждый символ алфавита встречается, и частоты лежат в широкой
// полосе вокруг ожидания (порог с большим запасом, чтобы не флейкать на CSPRNG).
func TestRandomDistribution(t *testing.T) {
	opts := Options{Length: 1, Lower: true, Upper: true, Digits: true, Symbols: true}
	alphabet := []rune(opts.alphabet())
	const perSymbol = 400
	total := perSymbol * len(alphabet)
	counts := map[rune]int{}
	for range total {
		s, err := Random(opts)
		if err != nil {
			t.Fatal(err)
		}
		counts[[]rune(s)[0]]++
	}
	// Ожидание = perSymbol. Полоса ±60% — ~8σ при этом N, устойчиво к случайности.
	lo, hi := int(float64(perSymbol)*0.4), int(float64(perSymbol)*1.6)
	for _, r := range alphabet {
		c := counts[r]
		if c == 0 {
			t.Errorf("символ %q ни разу не выпал за %d проб", string(r), total)
		}
		if c < lo || c > hi {
			t.Errorf("символ %q: частота %d вне полосы [%d,%d] (возможен bias)", string(r), c, lo, hi)
		}
	}
}

func TestPassphrase(t *testing.T) {
	for _, n := range []int{1, 3, 6, 12} {
		phrase, err := Passphrase(n, "-")
		if err != nil {
			t.Fatalf("Passphrase(%d): %v", n, err)
		}
		parts := strings.Split(phrase, "-")
		if len(parts) != n {
			t.Errorf("слов %d, ожидалось %d (%q)", len(parts), n, phrase)
		}
		for _, w := range parts {
			if !slices.Contains(wordlist, w) {
				t.Errorf("слово %q вне встроенного словаря", w)
			}
		}
	}
}

func TestPassphraseSeparator(t *testing.T) {
	phrase, err := Passphrase(4, " ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(phrase, " ") != 3 {
		t.Errorf("ожидалось 3 разделителя, фраза %q", phrase)
	}
}

func TestPassphraseErrors(t *testing.T) {
	if _, err := Passphrase(0, "-"); !errors.Is(err, ErrWords) {
		t.Errorf("words=0: ожидалась ErrWords, получено %v", err)
	}
	if _, err := Passphrase(-1, "-"); !errors.Is(err, ErrWords) {
		t.Errorf("words<0: ожидалась ErrWords, получено %v", err)
	}
}

func TestEntropy(t *testing.T) {
	opts := Options{Length: 20, Lower: true, Upper: true, Digits: true, Symbols: true}
	alphabetLen := len([]rune(opts.alphabet()))
	want := 20 * math.Log2(float64(alphabetLen))
	if got := RandomEntropy(opts); math.Abs(got-want) > 1e-9 {
		t.Errorf("RandomEntropy = %v, ожидалось %v", got, want)
	}
	// Вырожденные случаи → 0.
	if got := RandomEntropy(Options{Length: 0, Lower: true}); got != 0 {
		t.Errorf("RandomEntropy(len=0) = %v, ожидалось 0", got)
	}
	if got := RandomEntropy(Options{Length: 10}); got != 0 {
		t.Errorf("RandomEntropy(без классов) = %v, ожидалось 0", got)
	}

	wantPP := 6 * math.Log2(float64(WordlistSize()))
	if got := PassphraseEntropy(6); math.Abs(got-wantPP) > 1e-9 {
		t.Errorf("PassphraseEntropy(6) = %v, ожидалось %v", got, wantPP)
	}
	if got := PassphraseEntropy(0); got != 0 {
		t.Errorf("PassphraseEntropy(0) = %v, ожидалось 0", got)
	}
}

func TestWordlistIntegrity(t *testing.T) {
	if WordlistSize() < 7000 {
		t.Fatalf("словарь подозрительно мал: %d слов", WordlistSize())
	}
	seen := make(map[string]bool, WordlistSize())
	for _, w := range wordlist {
		if w == "" {
			t.Fatal("пустое слово в словаре")
		}
		if seen[w] {
			t.Errorf("дубликат слова: %q", w)
		}
		seen[w] = true
		for _, r := range w {
			if r < 'a' || r > 'z' {
				t.Errorf("слово %q содержит не-строчный-ASCII символ %q", w, string(r))
				break
			}
		}
	}
}
