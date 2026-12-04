package eventing

import (
	"time"

	"github.com/google/uuid"
)

const (
	// SpecVersionV1 CloudEvents 1.0 规范版本
	SpecVersionV1 = "1.0"
	// ContentTypeCloudEvents CloudEvents 结构化模式 MIME 类型
	ContentTypeCloudEvents = "application/cloudevents+json"
	// ContentTypeJSON 默认事件载荷 MIME 类型
	ContentTypeJSON = "application/json"
)

// Event 标准 CloudEvents v1.0 结构化载荷
type Event struct {
	SpecVersion     string `json:"specversion"`
	Type            string `json:"type"`
	Source          string `json:"source"`
	ID              string `json:"id"`
	Subject         string `json:"subject,omitempty"`
	Time            string `json:"time"`
	DataContentType string `json:"datacontenttype"`
	Data            any    `json:"data"`
}

// NewEvent 构造带默认 ID、时间戳和版本头的 CloudEvents v1.0 事件。
// Source 留空时由 Publisher 自动填充配置的默认 Source。
func NewEvent(eventType, subject string, data any) Event {
	return Event{
		SpecVersion:     SpecVersionV1,
		Type:            eventType,
		ID:              uuid.NewString(),
		Subject:         subject,
		Time:            time.Now().UTC().Format(time.RFC3339Nano),
		DataContentType: ContentTypeJSON,
		Data:            data,
	}
}
