package chat

import (
	"context"
	"errors"
	"time"
)

// ErrSecureUnsupported — активный транспорт не поддерживает E2E-шифрование (например loopback).
var ErrSecureUnsupported = errors.New("chat: транспорт не поддерживает E2E-шифрование")

// ErrSecureSessionPending означает, что отправка инициировала защищённую сессию, но тело
// сообщения намеренно не было поставлено в скрытую очередь: после установления OTR пользователь
// должен повторить отправку. Это исключает ложную запись «отправлено», если AKE позднее сорвётся.
var ErrSecureSessionPending = errors.New("chat: защищённая сессия устанавливается; повторите отправку")

// SMPStatus — состояние верификации собеседника по SMP (Socialist Millionaire Protocol):
// сверка общего секрета поверх OTR без раскрытия секрета и без ручного чтения отпечатков.
type SMPStatus int

const (
	SMPNone           SMPStatus = iota // верификация не запускалась
	SMPInProgress                      // идёт обмен SMP
	SMPAwaitingSecret                  // собеседник запросил проверку — нужно ввести секрет/ответ
	SMPSuccess                         // секреты совпали — личность подтверждена
	SMPFailure                         // секреты не совпали / прервано
)

// SecurityState — состояние E2E (OTR) с конкретным собеседником, для отображения в UI.
type SecurityState struct {
	Supported        bool      // транспорт умеет E2E (false для loopback/без соединения)
	Active           bool      // защищённая сессия установлена (сообщения шифруются)
	TheirFingerprint string    // отпечаток ключа собеседника (hex), пусто если сессии нет
	OurFingerprint   string    // наш отпечаток (hex)
	SMP              SMPStatus // состояние SMP-верификации
	SMPQuestion      string    // вопрос от собеседника, когда SMP == SMPAwaitingSecret
}

// Verified сообщает, подтверждена ли личность собеседника по SMP (для шаблонов).
func (s SecurityState) Verified() bool { return s.SMP == SMPSuccess }

// Verifying — идёт обмен SMP.
func (s SecurityState) Verifying() bool { return s.SMP == SMPInProgress }

// NeedSecret — собеседник запросил проверку, нужно ввести секрет/ответ.
func (s SecurityState) NeedSecret() bool { return s.SMP == SMPAwaitingSecret }

// VerifyFailed — последняя SMP-проверка не удалась.
func (s SecurityState) VerifyFailed() bool { return s.SMP == SMPFailure }

// Securable реализуется транспортом, поддерживающим E2E (OTR). Движок проксирует к активному
// транспорту, не зная деталей протокола.
type Securable interface {
	// StartSecure инициирует установление защищённой сессии с собеседником (OTR query).
	StartSecure(ctx context.Context, peer string) error
	// EndSecure завершает защищённую сессию (переход к незашифрованному обмену).
	EndSecure(ctx context.Context, peer string) error
	// SecurityState возвращает текущее состояние шифрования с собеседником.
	SecurityState(peer string) SecurityState
	// StartSMP инициирует SMP-верификацию с необязательным вопросом и общим секретом.
	StartSMP(ctx context.Context, peer, question, secret string) error
	// ProvideSMPSecret отвечает на входящий SMP-запрос общим секретом.
	ProvideSMPSecret(ctx context.Context, peer, secret string) error
	// AbortSMP прерывает текущую SMP-верификацию.
	AbortSMP(ctx context.Context, peer string) error
}

// secureOp выполняет операцию на активном Securable-транспорте с таймаутом.
func (e *Engine) secureOp(accID string, fn func(context.Context, Securable) error) error {
	e.mu.Lock()
	if e.state != Connected || e.accID != accID || e.tr == nil {
		e.mu.Unlock()
		return errNotConnected
	}
	tr, ok := e.tr.(Securable)
	if !ok {
		e.mu.Unlock()
		return ErrSecureUnsupported
	}
	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return fn(ctx, tr)
}

// StartSecure инициирует E2E-сессию с собеседником на активной учётке.
func (e *Engine) StartSecure(accID, peer string) error {
	return e.secureOp(accID, func(ctx context.Context, tr Securable) error {
		return tr.StartSecure(ctx, peer)
	})
}

// EndSecure завершает E2E-сессию с собеседником на активной учётке.
func (e *Engine) EndSecure(accID, peer string) error {
	return e.secureOp(accID, func(ctx context.Context, tr Securable) error {
		return tr.EndSecure(ctx, peer)
	})
}

// StartSMP запускает SMP-верификацию собеседника на активной учётке.
func (e *Engine) StartSMP(accID, peer, question, secret string) error {
	return e.secureOp(accID, func(ctx context.Context, tr Securable) error {
		return tr.StartSMP(ctx, peer, question, secret)
	})
}

// ProvideSMPSecret отвечает на входящий SMP-запрос.
func (e *Engine) ProvideSMPSecret(accID, peer, secret string) error {
	return e.secureOp(accID, func(ctx context.Context, tr Securable) error {
		return tr.ProvideSMPSecret(ctx, peer, secret)
	})
}

// AbortSMP прерывает SMP-верификацию.
func (e *Engine) AbortSMP(accID, peer string) error {
	return e.secureOp(accID, func(ctx context.Context, tr Securable) error {
		return tr.AbortSMP(ctx, peer)
	})
}

// SecurityState возвращает состояние шифрования с собеседником (или {Supported:false}, если
// учётка не подключена либо транспорт не поддерживает E2E).
func (e *Engine) SecurityState(accID, peer string) SecurityState {
	e.mu.Lock()
	if e.state != Connected || e.accID != accID || e.tr == nil {
		e.mu.Unlock()
		return SecurityState{}
	}
	tr, ok := e.tr.(Securable)
	if !ok {
		e.mu.Unlock()
		return SecurityState{}
	}
	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()
	return tr.SecurityState(peer)
}
