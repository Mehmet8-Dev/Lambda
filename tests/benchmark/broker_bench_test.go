package benchmark

import (
	"bytes"
	"testing"

	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/protocol"
	pkgproto "github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func BenchmarkBrokerPublish(b *testing.B) {
	br := connection.NewBroker()
	s := connection.NewSession("slave-bench", 1024)
	br.Register(s)
	defer br.Unregister(s)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range s.SendCh {
		}
	}()

	env := *pkgproto.NewEnvelope(pkgproto.TypeTask, "master", "slave.slave-bench", []byte("ping"))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		br.Publish(env)
	}
	b.StopTimer()
	br.Unregister(s)
	<-done
}

func BenchmarkPayloadCodecEncrypt(b *testing.B) {
	codec, err := protocol.NewPayloadCodec(true, bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		b.Fatal(err)
	}
	plain := bytes.Repeat([]byte("a"), 256)
	aad := []byte("slave-01")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := codec.Encrypt(plain, aad); err != nil {
			b.Fatal(err)
		}
	}
}
