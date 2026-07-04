package nickgen

import "io"

// Имена стилей — стабильные идентификаторы (CLI-флаг --style, отображение, веса).
const (
	styleName        = "name-based"
	styleCompound    = "word-compound"
	styleWordNum     = "word+number"
	styleInvented    = "invented"
	styleTech        = "tech-handle"
	styleAesthetic   = "aesthetic"
	styleLeet        = "gamer-leet"
	styleInitialWord = "initial+word"
)

// result — внутренний итог генерации одного ника: кандидат плюс метаданные для
// проверки разнообразия батча (несвязываемость псевдонимов).
type result struct {
	cand    Candidate
	tokens  []string // отличительные лексические токены (для «нет общих редких токенов»)
	numSig  string   // сигнатура числового паттерна: "none"/"year"/"2digit"/"num"
	caseSig string   // сигнатура регистра: "lower"/"title"/"camel"/"pascal"/"mixed"
}

// style — стратегия генерации. Каждый стиль самодостаточен: своя грамматика,
// свой лексикон и СВОЁ распределение трансформов (это и есть «не один генератор»).
type style struct {
	name   string
	weight int                    // базовая частота в миксе (веса тюнятся)
	gen    func(c *genCtx) result // генерация одного кандидата
}

// registry — реестр стилей с базовыми весами (сумма = 100), грубо отражающими
// частоту у реальных хэндлов (доминируют name / compound / word+number).
func registry() []style {
	return []style{
		{styleName, 18, genName},
		{styleCompound, 16, genCompound},
		{styleWordNum, 16, genWordNum},
		{styleInvented, 13, genInvented},
		{styleTech, 11, genTech},
		{styleAesthetic, 10, genAesthetic},
		{styleLeet, 8, genLeet},
		{styleInitialWord, 8, genInitialWord},
	}
}

// levelMultiplier масштабирует вес стиля под регулятор «реалистичнее↔уникальнее».
// Реалистичнее → выше name/compound/word+number; уникальнее → выше invented.
func levelMultiplier(name string, level int) float64 {
	switch level {
	case LevelRealistic:
		switch name {
		case styleName, styleCompound, styleWordNum, styleInitialWord:
			return 1.8
		case styleInvented, styleLeet:
			return 0.4
		default:
			return 0.8
		}
	case LevelUnique:
		switch name {
		case styleInvented:
			return 2.4
		case styleTech, styleAesthetic:
			return 1.4
		case styleName:
			return 0.4
		default:
			return 0.8
		}
	default:
		return 1
	}
}

// selectStyles возвращает набор стилей для батча: один конкретный (если задан и
// известен) либо весь реестр с весами, пересчитанными под уровень.
func selectStyles(name string, level int) ([]style, error) {
	all := registry()
	if name != "" {
		for _, s := range all {
			if s.name == name {
				s.weight = 1 // единственный стиль — вес не важен
				return []style{s}, nil
			}
		}
		return nil, ErrUnknownStyle
	}
	out := make([]style, 0, len(all))
	for _, s := range all {
		s.weight = max(int(float64(s.weight)*levelMultiplier(s.name, level)+0.5), 1)
		out = append(out, s)
	}
	return out, nil
}

// pickStyle выбирает стиль пропорционально весам через равномерный uniform по
// суммарному весу (без modulo-bias). При ошибке ридера отдаёт первый стиль —
// вызывающий genCtx всё равно поймает ошибку чтения ниже.
func pickStyle(styles []style, r io.Reader) style {
	if len(styles) == 1 {
		return styles[0]
	}
	total := 0
	for _, s := range styles {
		total += s.weight
	}
	n, err := uniform(r, total)
	if err != nil {
		return styles[0]
	}
	for _, s := range styles {
		if n < s.weight {
			return s
		}
		n -= s.weight
	}
	return styles[len(styles)-1]
}
