package xmr

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// PicoPerXMR — атомарных единиц (piconero) в одном XMR. Суммы только целочисленно (uint64).
const PicoPerXMR uint64 = 1_000_000_000_000 // 1e12

const xmrDecimals = 12

// FormatXMR форматирует piconero как строку XMR с 12 знаками (без float).
func FormatXMR(pico uint64) string {
	whole := pico / PicoPerXMR
	frac := pico % PicoPerXMR
	return fmt.Sprintf("%d.%012d", whole, frac)
}

// ParseXMR переводит строку суммы в XMR («0.5») в piconero БЕЗ float (строковый разбор целой и
// дробной частей ≤12 знаков).
func ParseXMR(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("укажите сумму")
	}
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" {
		whole = "0"
	}
	w, err := strconv.ParseUint(whole, 10, 64)
	if err != nil {
		return 0, errors.New("неверная сумма")
	}
	if len(frac) > xmrDecimals {
		return 0, fmt.Errorf("слишком много знаков после точки (максимум %d)", xmrDecimals)
	}
	var f uint64
	if frac != "" {
		frac += strings.Repeat("0", xmrDecimals-len(frac))
		if f, err = strconv.ParseUint(frac, 10, 64); err != nil {
			return 0, errors.New("неверная дробная часть суммы")
		}
	}
	// защита от переполнения: w*PicoPerXMR не должно переполнить uint64
	if w > (^uint64(0)-f)/PicoPerXMR {
		return 0, errors.New("слишком большая сумма")
	}
	pico := w*PicoPerXMR + f
	if pico == 0 {
		return 0, errors.New("сумма должна быть положительной")
	}
	return pico, nil
}
