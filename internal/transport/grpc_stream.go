package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/protocol"
	pkgproto "github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
)

const jsonCodecName = "Lambda-json"

func init() {
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error)      { return json.Marshal(v) }
func (jsonCodec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
func (jsonCodec) Name() string                       { return jsonCodecName }

type ControlStream interface {
	Send(*pkgproto.Envelope) error
	Recv() (*pkgproto.Envelope, error)
	Context() context.Context
}

type serverStreamWrapper struct {
	grpc.ServerStream
}

func (s *serverStreamWrapper) Send(m *pkgproto.Envelope) error {
	return s.ServerStream.SendMsg(m)
}

func (s *serverStreamWrapper) Recv() (*pkgproto.Envelope, error) {
	out := new(pkgproto.Envelope)
	if err := s.ServerStream.RecvMsg(out); err != nil {
		return nil, err
	}
	return out, nil
}

type clientStreamWrapper struct {
	grpc.ClientStream
}

func (c *clientStreamWrapper) Send(m *pkgproto.Envelope) error {
	return c.ClientStream.SendMsg(m)
}

func (c *clientStreamWrapper) Recv() (*pkgproto.Envelope, error) {
	out := new(pkgproto.Envelope)
	if err := c.ClientStream.RecvMsg(out); err != nil {
		return nil, err
	}
	return out, nil
}

type ControlServiceServer interface{}

type MasterStreamHandler struct {
	Broker *connection.Broker
	Codec  *protocol.PayloadCodec
	OnRecv func(slaveID string, env pkgproto.Envelope)
}

func RegisterControlService(s *grpc.Server, h *MasterStreamHandler) {
	sd := grpc.ServiceDesc{
		ServiceName: "lambda.control.v1.ControlService",
		HandlerType: (*ControlServiceServer)(nil),
		Streams: []grpc.StreamDesc{
			{
				StreamName:    "Stream",
				Handler:       h.handleStream,
				ServerStreams: true,
				ClientStreams: true,
			},
		},
	}
	s.RegisterService(&sd, h)
}

func (h *MasterStreamHandler) handleStream(_ any, stream grpc.ServerStream) error {
	cs := &serverStreamWrapper{ServerStream: stream}

	first, err := cs.Recv()
	if err != nil {
		return err
	}
	if first.Type != pkgproto.TypeRegister || first.SenderID == "" {
		return errors.New("first message must be register with sender_id")
	}

	certID, err := authentication.ExtractSlaveID(cs.Context())
	if err != nil {
		return fmt.Errorf("mTLS identity verification failed: %w", err)
	}
	if certID != first.SenderID {
		return fmt.Errorf("certificate identity %q does not match sender_id %q", certID, first.SenderID)
	}

	sess := connection.NewSession(first.SenderID, 64)
	h.Broker.Register(sess)
	defer h.Broker.Unregister(sess)

	errCh := make(chan error, 1)
	go func() {
		for env := range sess.SendCh {
			if err := cs.Send(&env); err != nil {
				errCh <- err
				return
			}
		}
	}()

	for {
		env, err := cs.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if env.Type == pkgproto.TypePublish && env.Topic != "" {
			h.Broker.Publish(*env)
		}
		if h.OnRecv != nil {
			h.OnRecv(sess.ID, *env)
		}
		select {
		case wErr := <-errCh:
			return wErr
		default:
		}
	}
}
