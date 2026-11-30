package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

type MessageType string

const (
	TypeRegister    MessageType = "register"
	TypeSubscribe   MessageType = "subscribe"
	TypeUnsubscribe MessageType = "unsubscribe"
	TypeHearthbeat  MessageType = "heartbeat"
	TypePublish     MessageType = "publish"
	TypeTask        MessageType = "task"
	TypeResult      MessageType = "result"
	TypeAck         MessageType = "ack"
	TypeError       MessageType = "error"
)

type Envelope struct {
	ID        string            `json:"id"`
	CorrID    string            `json:"corr_id,omitempty"`
	Type      MessageType       `json:"type"`
	Topic     string            `json:"topic,omitempty"`
	SenderID  string            `json:"sender_id,omitempty"`
	Timestamp int64             `json:"ts"`
	Headers   map[string]string `json:"headers,omitempty"`
	Payload   []byte            `json:"payload,omitempty"`
}

func NewEnvelope(msgType MessageType, senderID, topic string, payload []byte) *Envelope {
	return &Envelope{
		ID:        newID(),
		Type:      msgType,
		SenderID:  senderID,
		Topic:     topic,
		Timestamp: time.Now().UTC().UnixNano(),
		Payload:   payload,
	}
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
