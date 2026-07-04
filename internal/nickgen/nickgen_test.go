package nickgen

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
)

// seededReader — детерминированный бесконечный поток байтов (sha256-цепочка от
// сида). Даёт воспроизводимость в тестах и никогда не даёт EOF; math/rand не
// используется. Прод-путь по-прежнему берёт crypto/rand.Reader.
type seededReader struct {
	seed uint64
	ctr  uint64
	buf  []byte
}

func newSeededReader(seed uint64) *seededReader { return &seededReader{seed: seed} }

func (s *seededReader) Read(p []byte) (int, error) {
	for i := range p {
		if len(s.buf) == 0 {
			var in [16]byte
			binary.LittleEndian.PutUint64(in[0:], s.seed)
			binary.LittleEndian.PutUint64(in[8:], s.ctr)
			s.ctr++
			h := sha256.Sum256(in[:])
			s.buf = h[:]
		}
		p[i] = s.buf[0]
		s.buf = s.buf[1:]
	}
	return len(p), nil
}

// allStyles — имена всех стилей реестра.
func allStyles() []string {
	var out []string
	for _, s := range registry() {
		out = append(out, s.name)
	}
	return out
}

func TestGenerateCount(t *testing.T) {
	r := newSeededReader(1)
	for _, n := range []int{1, 5, 8, 20, 64} {
		got, err := Generate(Options{Count: n}, r)
		if err != nil {
			t.Fatalf("Count=%d: %v", n, err)
		}
		if len(got) != n {
			t.Errorf("Count=%d: получено %d кандидатов", n, len(got))
		}
	}
}

func TestGenerateCountBounds(t *testing.T) {
	r := newSeededReader(1)
	for _, n := range []int{-1, 0 - 1, MaxCount + 1, 1000} {
		if _, err := Generate(Options{Count: n}, r); err != ErrCount && n != 0 {
			// 0 — валиден (→ DefaultCount); прочие вне диапазона → ErrCount.
			if n != 0 {
				t.Errorf("Count=%d: ожидалась ErrCount, получено %v", n, err)
			}
		}
	}
	// Count=0 берёт дефолт.
	got, err := Generate(Options{Count: 0}, r)
	if err != nil || len(got) != DefaultCount {
		t.Errorf("Count=0: ожидалось %d кандидатов без ошибки, получено %d, %v", DefaultCount, len(got), err)
	}
}

func TestEachStyleValid(t *testing.T) {
	for _, style := range allStyles() {
		t.Run(style, func(t *testing.T) {
			r := newSeededReader(42)
			got, err := Generate(Options{Count: 10, Style: style}, r)
			if err != nil {
				t.Fatalf("стиль %s: %v", style, err)
			}
			if len(got) != 10 {
				t.Fatalf("стиль %s: получено %d/10 кандидатов", style, len(got))
			}
			for _, c := range got {
				if c.Style != style {
					t.Errorf("ожидался стиль %s, получен %s (%q)", style, c.Style, c.Nick)
				}
				if !validCharset(c.Nick) {
					t.Errorf("недопустимые символы в %q", c.Nick)
				}
				if l := len([]rune(c.Nick)); l < minNickLen || l > MaxLen {
					t.Errorf("длина %q вне [%d,%d]", c.Nick, minNickLen, MaxLen)
				}
				if c.EntropyBits <= 0 {
					t.Errorf("нулевая энтропия у %q (стиль %s)", c.Nick, style)
				}
				if c.RarityHint == "" {
					t.Errorf("пустой RarityHint у %q", c.Nick)
				}
			}
		})
	}
}

func TestUnknownStyle(t *testing.T) {
	if _, err := Generate(Options{Count: 3, Style: "нет-такого"}, newSeededReader(1)); err != ErrUnknownStyle {
		t.Errorf("ожидалась ErrUnknownStyle, получено %v", err)
	}
}

func TestRandomReaderError(t *testing.T) {
	// Пустой ридер → чтение проваливается → ErrRandom.
	if _, err := Generate(Options{Count: 4}, bytes.NewReader(nil)); err != ErrRandom {
		t.Errorf("пустой ридер: ожидалась ErrRandom, получено %v", err)
	}
}

func TestDeterminism(t *testing.T) {
	a, err := Generate(Options{Count: 12}, newSeededReader(7))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(Options{Count: 12}, newSeededReader(7))
	if err != nil {
		t.Fatal(err)
	}
	for i := range a {
		if a[i] != b[i] {
			t.Errorf("недетерминизм на %d: %+v != %+v", i, a[i], b[i])
		}
	}
}

// TestBatchDiversity — микс-батч охватывает несколько стилей и не повторяет ников.
func TestBatchDiversity(t *testing.T) {
	seeds := []uint64{1, 2, 3, 5, 8, 13}
	for _, seed := range seeds {
		got, err := Generate(Options{Count: 8}, newSeededReader(seed))
		if err != nil {
			t.Fatal(err)
		}
		styles := map[string]bool{}
		nicks := map[string]bool{}
		for _, c := range got {
			styles[c.Style] = true
			if nicks[c.Nick] {
				t.Errorf("seed %d: дубликат ника %q", seed, c.Nick)
			}
			nicks[c.Nick] = true
		}
		if len(styles) < 3 {
			t.Errorf("seed %d: всего %d разных стилей в батче (<3): %v", seed, len(styles), styles)
		}
	}
}

// TestLengthBound — Options.Length работает как мягкий потолок длины.
func TestLengthBound(t *testing.T) {
	const cap = 10
	got, err := Generate(Options{Count: 12, Length: cap}, newSeededReader(99))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range got {
		if len([]rune(c.Nick)) > cap {
			t.Errorf("ник %q длиннее потолка %d", c.Nick, cap)
		}
	}
}

// TestLevelShiftsWeights — регулятор заметно влияет на распределение стилей:
// «реалистичнее» повышает долю name-based, «уникальнее» — invented.
func TestLevelShiftsWeights(t *testing.T) {
	countStyle := func(level int, target string) int {
		total := 0
		for seed := uint64(0); seed < 40; seed++ {
			got, err := Generate(Options{Count: 15, Level: level}, newSeededReader(seed*100+uint64(level+2)))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range got {
				if c.Style == target {
					total++
				}
			}
		}
		return total
	}
	nameReal := countStyle(LevelRealistic, styleName)
	nameUniq := countStyle(LevelUnique, styleName)
	invReal := countStyle(LevelRealistic, styleInvented)
	invUniq := countStyle(LevelUnique, styleInvented)

	if nameReal <= nameUniq {
		t.Errorf("name-based: realistic=%d должно быть > unique=%d", nameReal, nameUniq)
	}
	if invUniq <= invReal {
		t.Errorf("invented: unique=%d должно быть > realistic=%d", invUniq, invReal)
	}
}

// TestUniformNoBias — статистический smoke на отсутствие грубого modulo-bias.
func TestUniformNoBias(t *testing.T) {
	r := newSeededReader(2024)
	const n = 17 // не степень двойки — самый показательный случай для bias
	const perBucket = 500
	total := n * perBucket
	counts := make([]int, n)
	for range total {
		v, err := uniform(r, n)
		if err != nil {
			t.Fatal(err)
		}
		counts[v]++
	}
	lo, hi := int(float64(perBucket)*0.7), int(float64(perBucket)*1.3)
	for v, c := range counts {
		if c == 0 {
			t.Errorf("значение %d не выпало ни разу", v)
		}
		if c < lo || c > hi {
			t.Errorf("значение %d: частота %d вне [%d,%d] (возможен bias)", v, c, lo, hi)
		}
	}
}

func TestUniformRange(t *testing.T) {
	if _, err := uniform(newSeededReader(1), 0); err != errRange {
		t.Errorf("uniform(0): ожидалась errRange, получено %v", err)
	}
	if v, err := uniform(newSeededReader(1), 1); err != nil || v != 0 {
		t.Errorf("uniform(1): ожидалось 0,nil; получено %d,%v", v, err)
	}
}

// ---- фильтры (white-box) ----------------------------------------------------

func TestStoplistFilter(t *testing.T) {
	for _, bad := range []string{"google", "admin", "root", "supergoogle", "bitcoin"} {
		if acceptable(bad, 0) {
			t.Errorf("стоп-лист пропустил %q", bad)
		}
	}
	if !acceptable("copperfox", 0) {
		t.Error("безобидный ник отклонён")
	}
}

func TestProfanityFilter(t *testing.T) {
	for _, bad := range []string{"shitstorm", "someslut", "suka99", "darkfuck"} {
		if acceptable(bad, 0) {
			t.Errorf("профанити-фильтр пропустил %q", bad)
		}
	}
}

func TestCharsetFilter(t *testing.T) {
	for _, bad := range []string{"has space", "quote'd", "slash/here", "юникод", "semi;colon"} {
		if validCharset(bad) {
			t.Errorf("charset пропустил %q", bad)
		}
	}
	for _, ok := range []string{"copperfox", "m_kovalenko", "anna.petrova", "0xfade", "d4rk-blade"} {
		if !validCharset(ok) {
			t.Errorf("charset отклонил валидный %q", ok)
		}
	}
}

func TestTooShort(t *testing.T) {
	if acceptable("ab", 0) {
		t.Error("слишком короткий ник принят")
	}
}

// ---- разнообразие (white-box) ----------------------------------------------

func TestBatchRejectsSharedToken(t *testing.T) {
	b := newBatch(8, 0)
	first := result{cand: Candidate{Nick: "copperfox", Style: styleCompound}, tokens: []string{"copper", "foxx"}, numSig: "none"}
	if !b.accept(first) {
		t.Fatal("первый кандидат должен приниматься")
	}
	shared := result{cand: Candidate{Nick: "coppermoon", Style: styleAesthetic}, tokens: []string{"copper", "moon"}, numSig: "none"}
	if b.accept(shared) {
		t.Error("кандидат с общим редким токеном должен отклоняться")
	}
	if b.accept(first) {
		t.Error("дубликат ника должен отклоняться")
	}
}

func TestBatchStyleCap(t *testing.T) {
	b := newBatch(9, 0) // потолок на стиль = ceil(9/3) = 3
	accepted := 0
	for i := 0; i < 6 && b.stall < stallLimit; i++ {
		res := result{
			cand:   Candidate{Nick: "nick" + itoa(i), Style: styleName},
			tokens: []string{"uniq" + itoa(i) + "abc"},
			numSig: "none",
		}
		if b.accept(res) {
			accepted++
		}
	}
	if accepted > 3 {
		t.Errorf("принято %d ников одного стиля при строгом режиме (>3)", accepted)
	}
}

func TestLexiconIntegrity(t *testing.T) {
	stats := LexiconStats()
	for name, size := range stats {
		if size == 0 {
			t.Errorf("лексикон %q пуст", name)
		}
	}
	if len(nameCorpus) < 80 {
		t.Errorf("корпус имён мал: %d", len(nameCorpus))
	}
	if len(markovModel.trans) == 0 {
		t.Error("марковская модель не обучена")
	}
	// Все токены лексиконов — валидный charset.
	for _, w := range concat(nameCorpus, adjectives, allNouns, aestheticW, techJargon, gamerWords, verbsAgent) {
		if !validCharset(w) || strings.ContainsAny(w, ".-_") {
			t.Errorf("лексиконное слово %q содержит недопустимые символы", w)
		}
	}
}
