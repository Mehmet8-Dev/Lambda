package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	v1 "github.com/Mehmet8-Dev/Lambda/api/control/v1"
	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/protocol"
	pkgproto "github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"
)

type MasterStreamHandler struct {
	v1.UnimplementedControlServiceServer
	Broker      *connection.Broker
	Codec       *protocol.PayloadCodec
	ShutdownCtx context.Context
	OnRecv      func(slaveID, peerAddr string, env pkgproto.Envelope)
}

func RegisterControlService(s *grpc.Server, h *MasterStreamHandler) {
	v1.RegisterControlServiceServer(s, h)
}

func (h *MasterStreamHandler) Stream(stream v1.ControlService_StreamServer) error {
	firstPB, err := stream.Recv()
	if err != nil {
		return err
	}
	first := FromProto(firstPB)
	if first.Type != pkgproto.TypeRegister || first.SenderID == "" {
		return errors.New("first message must be register with sender_id")
	}

	certID, err := authentication.ExtractSlaveID(stream.Context())
	if err != nil {
		return fmt.Errorf("mTLS identity verification failed: %w", err)
	}
	if certID != first.SenderID {
		return fmt.Errorf("certificate identity %q does not match sender_id %q", certID, first.SenderID)
	}

	peerAddr := first.Headers["peer_addr"]
	if peerAddr == "" {
		if p, ok := peer.FromContext(stream.Context()); ok && p.Addr != nil {
			peerAddr = p.Addr.String()
		}
	}

	sess := connection.NewSession(first.SenderID, 64)
	h.Broker.Register(sess)
	defer h.Broker.Unregister(sess)

	if h.OnRecv != nil {
		h.OnRecv(sess.ID, peerAddr, first)
	}

	errCh := make(chan error, 1)
	go func() {
		for env := range sess.SendCh {
			if h.Codec != nil && h.Codec.Enabled && len(env.Payload) > 0 {
				aad := []byte(env.SenderID + ":" + string(env.Type))
				ct, err := h.Codec.Encrypt(env.Payload, aad)
				if err != nil {
					errCh <- fmt.Errorf("encrypt payload: %w", err)
					return
				}
				env.Payload = ct
			}
			if err := stream.Send(ToProto(&env)); err != nil {
				errCh <- err
				return
			}
		}
	}()

	type recvMsg struct {
		pb  *v1.Envelope
		err error
	}
	recvCh := make(chan recvMsg, 1)
	go func() {
		for {
			pb, rErr := stream.Recv()
			select {
			case recvCh <- recvMsg{pb: pb, err: rErr}:
			case <-stream.Context().Done():
				return
			}
			if rErr != nil {
				return
			}
		}
	}()

	var shutdownDone <-chan struct{}
	if h.ShutdownCtx != nil {
		shutdownDone = h.ShutdownCtx.Done()
	}

	for {
		var pbEnv *v1.Envelope
		select {
		case <-shutdownDone:
			return nil
		case <-stream.Context().Done():
			return nil
		case wErr := <-errCh:
			return wErr
		case msg := <-recvCh:
			if msg.err != nil {
				if errors.Is(msg.err, io.EOF) {
					return nil
				}
				return msg.err
			}
			pbEnv = msg.pb
		}

		env := FromProto(pbEnv)
		if env.SenderID != sess.ID {
			return fmt.Errorf("sender identity %q does not match authenticated session %q", env.SenderID, sess.ID)
		}
		if env.Timestamp == 0 || time.Since(time.Unix(0, env.Timestamp)).Abs() > 5*time.Minute {
			return errors.New("message timestamp outside permitted clock skew")
		}
		if h.Codec != nil && h.Codec.Enabled && len(env.Payload) > 0 {
			aad := []byte(env.SenderID + ":" + string(env.Type))
			pt, err := h.Codec.Decrypt(env.Payload, aad)
			if err != nil {
				return fmt.Errorf("decrypt payload from %s: %w", sess.ID, err)
			}
			env.Payload = pt
		}
		if env.Type == pkgproto.TypePublish && env.Topic != "" {
			if !strings.HasPrefix(env.Topic, "user.") {
				return fmt.Errorf("publish to protected topic %q denied", env.Topic)
			}
			h.Broker.Publish(env)
		}
		if env.Type == pkgproto.TypeSubscribe && env.Topic != "" {
			if !strings.HasPrefix(env.Topic, "user.") {
				return fmt.Errorf("subscription to protected topic %q denied", env.Topic)
			}
			if err := h.Broker.Subscribe(sess.ID, env.Topic); err != nil {
				return fmt.Errorf("subscribe %q: %w", env.Topic, err)
			}
			ack := pkgproto.NewEnvelope(pkgproto.TypeAck, "master", "slave."+sess.ID, nil)
			ack.Headers = map[string]string{"event": "subscribed", "topic": env.Topic}
			h.Broker.Publish(*ack)
		}
		if env.Type == pkgproto.TypeUnsubscribe && env.Topic != "" {
			// Built-in delivery topics cannot be removed by a remote client.
			if env.Topic == "all" || env.Topic == "slave."+sess.ID {
				return fmt.Errorf("cannot unsubscribe from required topic %q", env.Topic)
			}
			h.Broker.Unsubscribe(sess.ID, env.Topic)
		}
		if h.OnRecv != nil {
			h.OnRecv(sess.ID, peerAddr, env)
		}
	}
}

// ToProto converts internal Envelope to generated Protobuf v1.Envelope.
func ToProto(e *pkgproto.Envelope) *v1.Envelope {
	return &v1.Envelope{
		Id:            e.ID,
		CorrelationId: e.CorrID,
		Type:          toProtoType(e.Type),
		Topic:         e.Topic,
		SenderId:      e.SenderID,
		Timestamp:     e.Timestamp,
		Headers:       e.Headers,
		Payload:       e.Payload,
	}
}

// FromProto converts generated Protobuf v1.Envelope to internal Envelope.
func FromProto(e *v1.Envelope) pkgproto.Envelope {
	if e == nil {
		return pkgproto.Envelope{}
	}
	return pkgproto.Envelope{
		ID:        e.Id,
		CorrID:    e.CorrelationId,
		Type:      fromProtoType(e.Type),
		Topic:     e.Topic,
		SenderID:  e.SenderId,
		Timestamp: e.Timestamp,
		Headers:   e.Headers,
		Payload:   e.Payload,
	}
}

func toProtoType(t pkgproto.MessageType) v1.MessageType {
	switch t {
	case pkgproto.TypeRegister:
		return v1.MessageType_REGISTER
	case pkgproto.TypeSubscribe:
		return v1.MessageType_SUBSCRIBE
	case pkgproto.TypeUnsubscribe:
		return v1.MessageType_UNSUBSCRIBE
	case pkgproto.TypeHearthbeat:
		return v1.MessageType_HEARTBEAT
	case pkgproto.TypePublish:
		return v1.MessageType_PUBLISH
	case pkgproto.TypeTask:
		return v1.MessageType_TASK
	case pkgproto.TypeResult:
		return v1.MessageType_RESULT
	case pkgproto.TypeAck:
		return v1.MessageType_ACK
	case pkgproto.TypeError:
		return v1.MessageType_ERROR
	default:
		return v1.MessageType_MESSAGE_TYPE_UNSPECIFIED
	}
}

func fromProtoType(t v1.MessageType) pkgproto.MessageType {
	switch t {
	case v1.MessageType_REGISTER:
		return pkgproto.TypeRegister
	case v1.MessageType_SUBSCRIBE:
		return pkgproto.TypeSubscribe
	case v1.MessageType_UNSUBSCRIBE:
		return pkgproto.TypeUnsubscribe
	case v1.MessageType_HEARTBEAT:
		return pkgproto.TypeHearthbeat
	case v1.MessageType_PUBLISH:
		return pkgproto.TypePublish
	case v1.MessageType_TASK:
		return pkgproto.TypeTask
	case v1.MessageType_RESULT:
		return pkgproto.TypeResult
	case v1.MessageType_ACK:
		return pkgproto.TypeAck
	case v1.MessageType_ERROR:
		return pkgproto.TypeError
	default:
		return ""
	}
}
