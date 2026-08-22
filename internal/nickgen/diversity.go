package nickgen

import "strings"

// batch копит принятые кандидаты и следит за разнообразием выдачи: разные стили,
// без общих редких токенов и без единого числового паттерна. Это не только
// «не один генератор», но и несвязываемость псевдонимов владельца между собой.
type batch struct {
	want       int
	maxLen     int // мягкий потолок длины (Options.Length); 0 → без ограничения
	out        []Candidate
	seenNick   map[string]bool // дубликаты ников
	seenToken  map[string]bool // уже использованные редкие токены
	styleCount map[string]int  // сколько раз использован стиль
	numCount   map[string]int  // распределение числовых паттернов
	stall      int             // безуспешных попыток подряд (для ослабления строгости)
}

// stallLimit — после стольких подряд отказов строгие проверки (повтор стиля /
// числового паттерна) ослабляются, чтобы батч всегда наполнялся; жёсткие
// инварианты (дубликаты, общие токены, фильтр качества) не ослабляются никогда.
const stallLimit = 12

func newBatch(want, maxLen int) *batch {
	return &batch{
		want:       want,
		maxLen:     maxLen,
		out:        make([]Candidate, 0, want),
		seenNick:   make(map[string]bool),
		seenToken:  make(map[string]bool),
		styleCount: make(map[string]int),
		numCount:   make(map[string]int),
	}
}

// accept решает, брать ли кандидата, и при положительном исходе фиксирует его.
func (b *batch) accept(res result) bool {
	nick := res.cand.Nick
	low := strings.ToLower(nick)

	// Жёсткие инварианты — не ослабляются.
	if !acceptable(nick, b.maxLen) || b.seenNick[low] {
		b.stall++
		return false
	}
	for _, t := range res.tokens {
		if b.seenToken[t] {
			b.stall++
			return false
		}
	}

	// Мягкие проверки разнообразия — ослабляются после застревания.
	strict := b.stall < stallLimit
	if strict {
		// Не более чем ceil(want/3) ников одного стиля и не более половины батча
		// с одним числовым паттерном (кроме "none", который норма).
		if b.styleCount[res.cand.Style] > 0 && b.styleCount[res.cand.Style]*3 >= b.want {
			b.stall++
			return false
		}
		if res.numSig != "none" && b.numCount[res.numSig]*2 >= b.want {
			b.stall++
			return false
		}
	}

	b.out = append(b.out, res.cand)
	b.seenNick[low] = true
	for _, t := range res.tokens {
		b.seenToken[t] = true
	}
	b.styleCount[res.cand.Style]++
	b.numCount[res.numSig]++
	b.stall = 0
	return true
}
