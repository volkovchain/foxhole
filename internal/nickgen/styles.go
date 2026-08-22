package nickgen

import "strings"

// Реализации стилей. КАЖДЫЙ стиль — самостоятельная грамматика со СВОИМ набором
// схем склейки и своим распределением числа: именно это делает батч непохожим на
// вывод одного генератора. Все возвращают result с накопленной энтропией c.bits.

const lowerAZ = "abcdefghijklmnopqrstuvwxyz"

// cultureOrder — детерминированный порядок культур (map iteration неупорядочен).
var cultureOrder = []string{"en", "ru", "intl"}

// diminutive-суффиксы для уменьшительных форм имён (deniskin, mishka).
var dimSuffixes = []string{"kin", "ka", "chik", "ie", "y", "ko", "ok", "sha"}

// ---- name-based -------------------------------------------------------------

func genName(c *genCtx) result {
	culture := c.opts.Culture
	if _, ok := cultures[culture]; !ok {
		culture = cultureOrder[c.intn(len(cultureOrder))]
	}
	first := c.pick(cultures[culture])
	surname := markovModel.gen(c, 4, 7)

	var tokens []string
	js := pickJoin(c, []joinStyle{jLower, jDot, jSnake})
	switch c.intn(4) {
	case 0: // имя + (выдуманная) фамилия: anna.petrova
		tokens = []string{first, surname}
	case 1: // инициал + фамилия: jcarter, m_kovalenko
		tokens = []string{initialOf(first), surname}
	case 2: // имя + инициал фамилии: sarah.l
		tokens = []string{first, initialOf(surname)}
	default: // уменьшительное: deniskin
		tokens = []string{first + c.pick(dimSuffixes)}
		js = jLower
	}
	nick, caseSig := applyJoin(tokens, js)

	numSig := "none"
	if c.chance(1, 6) {
		suf, sig := numberSuffix(c, "2digit")
		nick += suf
		numSig = sig
	}
	return mkResult(c, nick, tokens, numSig, caseSig)
}

// ---- word-compound ----------------------------------------------------------

func genCompound(c *genCtx) result {
	nouns := c.opts.themePool()
	var tokens []string
	if c.chance(2, 3) { // adjective + noun
		tokens = []string{c.pick(adjectives), c.pick(nouns)}
	} else { // noun + noun
		tokens = []string{c.pick(nouns), c.pick(allNouns)}
	}
	js := pickJoin(c, []joinStyle{jLower, jCamel, jPascal, jSnake, jDash})
	nick, caseSig := applyJoin(tokens, js)

	numSig := "none"
	if c.chance(1, 8) {
		kind := "2digit"
		if c.chance(1, 2) {
			kind = "year"
		}
		suf, sig := numberSuffix(c, kind)
		nick += suf
		numSig = sig
	}
	return mkResult(c, nick, tokens, numSig, caseSig)
}

// ---- word+number (число ВСЕГДА) --------------------------------------------

func genWordNum(c *genCtx) result {
	var tokens []string
	switch c.intn(3) {
	case 0: // adjective + noun
		tokens = []string{c.pick(adjectives), c.pick(c.opts.themePool())}
	case 1: // одиночное существительное
		tokens = []string{c.pick(allNouns)}
	default: // имя (mika_17, lena.k21)
		tokens = []string{c.pick(cultures[cultureOrder[c.intn(len(cultureOrder))]])}
	}
	js := pickJoin(c, []joinStyle{jLower, jSnake, jDot})
	nick, caseSig := applyJoin(tokens, js)

	// Число всегда, в конце. Разделитель числа наследует разделитель ника.
	kind := "2digit"
	switch c.intn(3) {
	case 0:
		kind = "year"
	case 1:
		kind = "num"
	}
	suf, numSig := numberSuffix(c, kind)
	nick += js.sep + suf
	return mkResult(c, nick, tokens, numSig, caseSig)
}

// ---- invented (Markov) ------------------------------------------------------

func genInvented(c *genCtx) result {
	// Длина ≥5 отсекает большинство коротких реальных слов, а до 6 попыток
	// избегают основы, дословно совпадающей со словом корпуса, — иначе
	// «выдуманное» оказывается настоящим (alex, ruby).
	base := markovModel.gen(c, 5, 9)
	for try := 0; try < 6 && c.err == nil && (knownWords[base] || !pronounceable(base)); try++ {
		base = markovModel.gen(c, 5, 9)
	}
	tokens := []string{base}
	js := jLower
	if c.chance(1, 2) {
		js = jTitle
	}
	nick, caseSig := applyJoin(tokens, js)
	return mkResult(c, nick, tokens, "none", caseSig)
}

// ---- tech-handle ------------------------------------------------------------

func genTech(c *genCtx) result {
	var tokens []string
	nick := ""
	numSig := "none"
	switch c.intn(4) {
	case 0: // одиночный жаргон: nullptr, segfault
		tokens = []string{c.pick(techJargon)}
		nick = tokens[0]
	case 1: // жаргон+жаргон: kernelpanic
		tokens = []string{c.pick(techJargon), c.pick(techJargon)}
		nick = tokens[0] + tokens[1]
	case 2: // жаргон _ слово: tmux_ninja
		tokens = []string{c.pick(techJargon), c.pick(allNouns)}
		nick = tokens[0] + "_" + tokens[1]
	default: // hex-хэндл: 0xfade
		hex := hexStr(c, c.between(3, 5))
		tokens = []string{hex}
		nick = "0x" + hex
		numSig = "num"
	}
	return mkResult(c, nick, tokens, numSig, "lower")
}

// ---- aesthetic --------------------------------------------------------------

func genAesthetic(c *genCtx) result {
	pool := concat(aestheticW, nounsNature)
	var tokens []string
	if c.chance(2, 3) {
		tokens = []string{c.pick(pool), c.pick(pool)}
	} else {
		tokens = []string{c.pick(pool)}
	}
	js := pickJoin(c, []joinStyle{jLower, jDot})
	nick, caseSig := applyJoin(tokens, js)
	return mkResult(c, nick, tokens, "none", caseSig)
}

// ---- gamer-leet -------------------------------------------------------------

func genLeet(c *genCtx) result {
	base := c.pick(gamerWords)
	tokens := []string{base}
	word := base
	if c.chance(1, 2) { // составной: shadowblade
		second := c.pick(gamerWords)
		tokens = append(tokens, second)
		word += second
	}
	word = leet(c, word) // лёгкий leet поверх

	// Обёртки/суффиксы — характерная «подпись» стиля.
	switch c.intn(4) {
	case 0:
		word = "xX_" + word + "_Xx"
	case 1:
		word = title(word) + "RECON"
	case 2:
		word = word + "_ttv"
	}
	numSig := "none"
	if c.chance(1, 3) {
		suf, sig := numberSuffix(c, "2digit")
		word += suf
		numSig = sig
	}
	return mkResult(c, word, tokens, numSig, "mixed")
}

// ---- initial+word -----------------------------------------------------------

func genInitialWord(c *genCtx) result {
	initials := string([]byte{lowerAZ[c.intn(26)], lowerAZ[c.intn(26)]})
	var word string
	if c.chance(1, 2) {
		word = c.pick(verbsAgent)
	} else {
		word = c.pick(allNouns)
	}
	tokens := []string{word}
	js := pickJoin(c, []joinStyle{jSnake, jDot, jDash})
	nick, caseSig := applyJoin([]string{initials, word}, js)

	numSig := "none"
	if c.chance(1, 6) {
		suf, sig := numberSuffix(c, "2digit")
		nick += suf
		numSig = sig
	}
	return mkResult(c, nick, tokens, numSig, caseSig)
}

// ---- общие помощники --------------------------------------------------------

// themePool возвращает тематический пул существительных или общий (тема неизвестна).
func (o Options) themePool() []string {
	if pool, ok := themeNouns[o.Theme]; ok && len(pool) > 0 {
		return pool
	}
	return allNouns
}

// mkResult фиксирует накопленную энтропию и извлекает отличительные токены.
func mkResult(c *genCtx, nick string, tokens []string, numSig, caseSig string) result {
	return result{
		cand:    Candidate{Nick: nick, EntropyBits: c.bits},
		tokens:  distinctTokens(tokens),
		numSig:  numSig,
		caseSig: caseSig,
	}
}

// distinctTokens оставляет «редкие» лексические токены (длиной ≥4) для проверки
// корреляции батча; инициалы/короткие суффиксы игнорируются.
func distinctTokens(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, t := range tokens {
		t = strings.ToLower(t)
		if len([]rune(t)) >= 4 {
			out = append(out, t)
		}
	}
	return out
}

// pronounceable — грубый фильтр читаемости выдуманной основы: длина ≥4 и есть
// гласная (отсекает согласный мусор вроде «ght»).
func pronounceable(s string) bool {
	if len([]rune(s)) < 4 {
		return false
	}
	for _, r := range s {
		switch r {
		case 'a', 'e', 'i', 'o', 'u', 'y':
			return true
		}
	}
	return false
}

// initialOf возвращает первую руну строки строчной как одиночный «инициал».
func initialOf(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToLower(string([]rune(s)[0]))
}

// hexStr генерирует n строчных hex-символов через равномерный выбор.
func hexStr(c *genCtx, n int) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, n)
	for i := range out {
		out[i] = hexDigits[c.intn(16)]
	}
	return string(out)
}
