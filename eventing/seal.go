package eventing

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	cryptoutil "github.com/heliantheons/common/crypto"
)

const eventSealDomain = "heliantheons:event-seal:v1"

// SealPayload 使用 cryptoutil.Sealer 密封事件中的敏感业务载荷（如 OTP 验证码），
// 并自动将 CloudEvent 的 (source, type, id, subject) 绑定为 AAD，防止密文跨事件挪用。
func SealPayload(ctx context.Context, sealer cryptoutil.Sealer, ev Event, payload any) (cryptoutil.SealedBox, error) {
	if sealer == nil {
		return cryptoutil.SealedBox{}, errors.New("eventing: sealer is required")
	}
	aad, err := eventSealAAD(ev)
	if err != nil {
		return cryptoutil.SealedBox{}, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return cryptoutil.SealedBox{}, fmt.Errorf("eventing: marshal sealed payload: %w", err)
	}
	box, err := sealer.Seal(ctx, raw, aad)
	if err != nil {
		return cryptoutil.SealedBox{}, fmt.Errorf("eventing: seal payload: %w", err)
	}
	return box, nil
}

// OpenPayload 使用 cryptoutil.Opener 解封事件中的敏感业务载荷并校验 CloudEvent 上下文 AAD。
func OpenPayload(ctx context.Context, opener cryptoutil.Opener, ev Event, box cryptoutil.SealedBox, dst any) error {
	if opener == nil {
		return errors.New("eventing: opener is required")
	}
	if dst == nil {
		return errors.New("eventing: decode destination is nil")
	}
	aad, err := eventSealAAD(ev)
	if err != nil {
		return err
	}
	raw, err := opener.Open(ctx, box, aad)
	if err != nil {
		return fmt.Errorf("eventing: open payload: %w", err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("eventing: unmarshal sealed payload: %w", err)
	}
	return nil
}

func eventSealAAD(ev Event) ([]byte, error) {
	source := strings.TrimSpace(ev.Source())
	eventType := strings.TrimSpace(ev.Type())
	id := strings.TrimSpace(ev.ID())
	subject := strings.TrimSpace(ev.Subject())
	if source == "" || eventType == "" || id == "" {
		return nil, errors.New("eventing: event source, type, and id are required to bind sealed payload")
	}
	parts := []string{eventSealDomain, source, eventType, id, subject}
	total := len(parts) * 4
	for _, p := range parts {
		total += len(p)
	}
	buf := make([]byte, 0, total)
	for _, p := range parts {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(p)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, p...)
	}
	return buf, nil
}
