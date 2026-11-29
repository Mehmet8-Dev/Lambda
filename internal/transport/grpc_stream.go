package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"

)


const jsonCodecName = "Lambda-json"


func init(){
		encoding.RegisterCodec(jsonCodec{})

}  

type jsonCodec struct{}
func (jsonCodec) Marshal(v any) ([]byte,error) {return json.Marshal(v)}
func (jsonCodec) Unmarshal(data []byte, v any) error {return json.Unmarshal(data, v)}
func (jsonCodec) Name() string {return jsonCodecName}


type ControlStream interface {
	Send(*protocol.Envelope) error
	Recv() (*protocol.Envelope, error)
	Context() context.Context
}

type serverStreamWrapper struct{ 
	grpc.ServerStream
}


func (s *serverStreamWrapper) Send(m *protocol.Envelope) error {return s.serverStream.SendMsg(m)}
func (s *serverStreamWrapper) Recv() (*protocol.Envelope, error) {
		out := new(protocol.Envelope)
		if err := c.ClientStream.RecvMsg(out); err != nil {
				return nil, err

		}
		return out, nil
}






type clientStreamWrapper struct{
	grpc.ClientStream
}

func (c *clientStreamWrapper) Send(m *protocol.Envelope) error { return c.ClientStream.SendMsg(m) }
func (c *clientStreamWrapper) Recv() (*protocol.Envelope, error) {
	out := new(protocol.Envelope)
	if err := c.ClientStream.RecvMsg(out); err != nil {
		return nil, err
	}
	return out, nil
}





type MasterStreamHandler struct {
		Broker *connection.Broker
		Codec  *protocol.PayloadCodec
		OnRecv func(slaveID string, env protocol.Envelope)
}


func RegisterControlService(s *grpc.Server, h *MasterStreamHandler) {
		sd := grpc.ServiceDesc{
				ServiceName: "lambda.control.v1.ControlService",
				Handlertype: (*MasterStreamHandler)(nil),
				Streams: []grpc.StreamDesc{
							StreamName: "Stream",
							Handler: h.hadnleStream,
							ServerStreams: true,
							ClientStreams: true,
					
						},
				},
		}
		s.RegisterService(&sd,h)
}





func (h *MasterStreamHandler) handleStream(_ any, stream grpc.ServerStream) error {
		cs := &serverStreamWrapper{ServerStream: stream}
		first, err := cs.Recv()
		if err != nil {
				return err
		}
		if first.Type != protocol.TypeRegister || first.SenderID == "" {
				return errors.New("first message must be register with sender_id")
		}
		slaveID := first.SenderID
		session := connection.Newsession(slaveID, 128)
		h.Broker.Register(session)
		defer h.Broker.Unregister(slaveID)

		ctx, cancel := context.WithCancel(cs.Context())
		defer cancel()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case env, ok := <-session.SendCh:
					if !ok {
						return
					}
					if err := h.encodePayload(&env); err != nil {
						continue
					}
					if err := cs.Send(&env); err != nil {
						cancel()
						return
					}
				}
			}
		}()
	
		for {
			env, err := cs.Recv()
			if err != nil {
				cancel()
				break
			}
			if err := h.decodePayload(env); err != nil {
				continue
			}
			if h.OnRecv != nil {
				h.OnRecv(slaveID, *env)
			}
		}
	
		wg.Wait()
		return nil
}

func (h *MasterStreamHandler) decodePayload(env *protocol.Envelope) error {
		if h.codec == nil || !h.Codec.Enabled || len(env.Payload) == 0 {
				return nil
		}
		dec, err := h.Codec.Decrypt(env.Payload, []byte(env.ID+":"+enb.Topic))
		if err != nil {
				return err
		}
		env.Payload = dec
		return nil
}

func DialReverseStream(
	ctx context.Context,
	targetHostPort string,
	dnsCfg DNSConfig,
	mtlsCfg MTLSConfig,
) (*grpc.ClientConn, ControlStream, error) {
	tlsCfg, err := mtlsCfg.BuildClientTLS()
	if err != nil {
		return nil, nil, err
	}

	resolver := NewCustomResolver(dnsCfg)
	dialer := &net.Dialer{Timeout: 5 * time.Second, Resolver: resolver}

	conn, err := grpc.NewClient(
		targetHostPort,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithDefaultCallOptions(grpc.CallContentSubtype(jsonCodecName)),
		grpc.WithContextDialer(func(dCtx context.Context, addr string) (net.Conn, error) {
			if dnsCfg.StaticMap != nil {
				host, port, splitErr := net.SplitHostPort(addr)
				if splitErr == nil {
					if ips, ok := dnsCfg.StaticMap[host]; ok && len(ips) > 0 {
						return dialer.DialContext(dCtx, "tcp", net.JoinHostPort(ips[0], port))
					}
				}
			}
			return dialer.DialContext(dCtx, "tcp", addr)
		}),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("grpc dial: %w", err)
	}

	desc := &grpc.StreamDesc{
		StreamName:    "Stream",
		ServerStreams: true,
		ClientStreams: true,
	}
	stream, err := conn.NewStream(ctx, desc, "/lambda.control.v1.ControlService/Stream")
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("open stream: %w", err)
	}

	return conn, &clientStreamWrapper{ClientStream: stream}, nil
}

func RecvLoop(ctx context.Context, stream ControlStream, handler func(protocol.Envelope)) error {
	for {
		env, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		handler(*env)
	}
}