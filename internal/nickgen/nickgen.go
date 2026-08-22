// Package nickgen генерирует реалистичные, разностилевые и эвристически-редкие
// никнеймы полностью офлайн (лексиконы встроены через go:embed, НИКАКОЙ сети).
// Разностилевость обеспечивается независимыми style-модулями со СВОИМИ
// грамматикой, лексиконом и распределением трансформов (регистр/разделитель/
// число) — так батч не делит общий «signature» одного генератора.
//
// Источник случайности — параметр io.Reader: crypto/rand.Reader в проде,
// детерминированный ридер в тестах. Выбор равномерный, без modulo-bias
// (uniform, rejection sampling по байтам ридера). math/rand не используется.
//
// ВАЖНО: занятость ников по сети НЕ проверяется (это утечка намерений и вектор
// деанона) — «уникальность» здесь лишь офлайн-эвристика редкости комбинации.
package nickgen

import (
	"errors"
	"io"
	"math"
	"math/bits"
)

// Уровни регулятора «реалистичнее ↔ уникальнее»: смещают веса стилей и
// склонность добавлять энтропию (число/длиннее/реже комбинации).
const (
	LevelRealistic = -1 // тяготеет к name-based / частым compound
	LevelBalanced  = 0  // микс по базовым весам
	LevelUnique    = 1  // тяготеет к invented + добавляет энтропию
)

// Дефолты генерации — единая точка для CLI и веб-утилиты.
const (
	DefaultCount = 8  // сколько кандидатов в батче по умолчанию
	MaxCount     = 64 // верхняя граница батча (защита от абьюза)
	MaxLen       = 40 // жёсткий потолок длины ника
)

var (
	// ErrCount — число кандидатов вне диапазона [1, MaxCount].
	ErrCount = errors.New("nickgen: число кандидатов должно быть в [1, 64]")
	// ErrUnknownStyle — запрошен несуществующий стиль.
	ErrUnknownStyle = errors.New("nickgen: неизвестный стиль")
	// ErrRandom — источник случайности вернул ошибку (пустой/короткий ридер).
	ErrRandom = errors.New("nickgen: ошибка чтения из источника случайности")
	// errRange — внутренняя: некорректный диапазон для uniform.
	errRange = errors.New("nickgen: некорректный диапазон")
)

// Candidate — сгенерированный ник вместе с его стилем и грубой оценкой.
type Candidate struct {
	Nick        string  // сам никнейм
	Style       string  // имя стиля-генератора (см. реестр стилей)
	EntropyBits float64 // грубая энтропия выбора (bits) — чем больше, тем реже
	RarityHint  string  // человекочитаемая оценка редкости («скорее свободно» и т.п.)
}

// Options задаёт параметры батча.
type Options struct {
	Count   int    // число кандидатов; 0 → DefaultCount
	Length  int    // мягкий потолок длины ника; 0 → без ограничения (кроме MaxLen)
	Style   string // конкретный стиль; "" → микс (дефолт, для разнообразия)
	Level   int    // LevelRealistic..LevelUnique
	Theme   string // тематический лексикон для compound/aesthetic (опц.)
	Culture string // культура для name-based: "en"/"ru"/"intl" (опц., "" → любая)
}

// DefaultOptions — микс-батч из DefaultCount кандидатов, сбалансированный уровень.
func DefaultOptions() Options {
	return Options{Count: DefaultCount, Level: LevelBalanced}
}

// StyleNames возвращает имена всех стилей реестра (для UI/CLI-подсказок).
func StyleNames() []string {
	all := registry()
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = s.name
	}
	return out
}

// Themes возвращает доступные темы для word-compound (детерминированный порядок).
func Themes() []string { return append([]string(nil), themeOrder...) }

// Cultures возвращает доступные культуры для name-based (детерминированный порядок).
func Cultures() []string { return append([]string(nil), cultureOrder...) }

// Generate возвращает батч ников по opts, черпая случайность из r.
// В миксе поверх взвешенного сэмплинга стилей обеспечивается разнообразие:
// разные стили, без общих редких токенов, разный числовой/регистровый паттерн
// (это же даёт несвязываемость псевдонимов владельца).
func Generate(opts Options, r io.Reader) ([]Candidate, error) {
	count := opts.Count
	if count == 0 {
		count = DefaultCount
	}
	if count < 1 || count > MaxCount {
		return nil, ErrCount
	}
	if opts.Level < LevelRealistic {
		opts.Level = LevelRealistic
	} else if opts.Level > LevelUnique {
		opts.Level = LevelUnique
	}

	styles, err := selectStyles(opts.Style, opts.Level)
	if err != nil {
		return nil, err
	}

	b := newBatch(count, opts.Length)
	// Бюджет попыток: если строгая проверка разнообразия «застревает», после
	// stallLimit безуспешных попыток она ослабляется (см. batch.accept).
	maxAttempts := max(40*count, 200)
	for attempt := 0; len(b.out) < count && attempt < maxAttempts; attempt++ {
		st := pickStyle(styles, r)
		c := &genCtx{r: r, opts: opts}
		res := st.gen(c)
		if c.err != nil {
			return nil, ErrRandom
		}
		res.cand.Style = st.name
		res.cand.RarityHint = rarityHint(res.cand.EntropyBits, st.name)
		b.accept(res)
	}
	return b.out, nil
}

// uniform возвращает равномерный индекс в [0, n) через rejection sampling по
// байтам ридера — без modulo-bias. Читает минимум байт под битовую длину n-1 и
// отбрасывает значения ≥ n (маскируя лишние старшие биты, чтобы отказы были редки).
func uniform(r io.Reader, n int) (int, error) {
	if n <= 0 {
		return 0, errRange
	}
	if n == 1 {
		return 0, nil
	}
	bitLen := bits.Len(uint(n - 1))
	byteLen := (bitLen + 7) / 8
	mask := uint64(1)<<uint(bitLen) - 1
	buf := make([]byte, byteLen)
	for {
		if _, err := io.ReadFull(r, buf); err != nil {
			return 0, err
		}
		var v uint64
		for _, bt := range buf {
			v = v<<8 | uint64(bt)
		}
		v &= mask
		if v < uint64(n) {
			return int(v), nil
		}
	}
}

// genCtx несёт источник случайности, опции и накапливает грубую энтропию выбора.
// Методы короткозамыкаются на первой ошибке чтения (err), возвращая нули; стиль
// проверяет c.err по завершении. Так стили пишутся без явной обработки ошибок.
type genCtx struct {
	r    io.Reader
	opts Options
	bits float64
	err  error
}

// intn — равномерный выбор в [0, n); учитывает log2(n) бит энтропии.
func (c *genCtx) intn(n int) int {
	if c.err != nil || n <= 1 {
		return 0
	}
	v, err := uniform(c.r, n)
	if err != nil {
		c.err = err
		return 0
	}
	c.bits += math.Log2(float64(n))
	return v
}

// pick — равномерный элемент пула (пустой пул → "").
func (c *genCtx) pick(pool []string) string {
	if len(pool) == 0 {
		return ""
	}
	return pool[c.intn(len(pool))]
}

// between — равномерное целое в [lo, hi] включительно; учитывает энтропию.
func (c *genCtx) between(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + c.intn(hi-lo+1)
}

// chance сообщает исход вероятности num/den. Это стилистический «шум»
// (регистр/разделитель/leet), НЕ учитываемый в энтропии, но потребляющий ридер.
func (c *genCtx) chance(num, den int) bool {
	if c.err != nil || den <= 0 {
		return false
	}
	v, err := uniform(c.r, den)
	if err != nil {
		c.err = err
		return false
	}
	return v < num
}

// addBits добавляет к оценке энтропии величину, которую стиль посчитал сам
// (например при выборе из пула, размер которого он не хочет раскрывать через intn).
func (c *genCtx) addBits(x float64) { c.bits += x }

// rarityHint переводит энтропию в человекочитаемую оценку редкости. Выдуманные
// (invented) основы дополнительно смещают оценку вверх — их почти нет в занятых.
func rarityHint(bitsVal float64, style string) string {
	if style == styleInvented {
		bitsVal += 6
	}
	switch {
	case bitsVal < 18:
		return "популярный паттерн — вероятно занят"
	case bitsVal < 32:
		return "средняя редкость"
	default:
		return "редкое сочетание — скорее свободно"
	}
}
