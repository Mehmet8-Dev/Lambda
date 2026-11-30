package main 


import (
                
	"context"                                                                             
	"flag"                                                                                
	"log"                                                                                 
	"net"                                                                                 
	"os/signal"                                                                           
	"syscall"                                                                             
																					   
	"github.com/Mehmet8-Dev/Lambda/internal/connection"                                   
	"github.com/Mehmet8-Dev/Lambda/internal/transport"                                    
	"github.com/Mehmet8-Dev/Lambda/internal/authentication"                               
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"                                          
	"google.golang.org/grpc"                                                              
	"google.golang.org/grpc/credentials"       



)


func main() {
	addr := flag.String("addr", ":8443", "listen address")                                
	cert := flag.String("cert", "certs/master.crt", "master cert")                        
	key := flag.String("key", "certs/master.key", "master key")                           
	ca := flag.String("ca", "certs/ca.crt", "CA cert")                                    
	flag.Parse()                                                                          
																					   
	tlsCfg, err := authentication.LoadMasterTLSConfig(*cert, *key, *ca)  

	if err != nil {
		lof.Fatalf("tls config: %v" , err)
	}
	lis , err := net. Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("Listen %s: %v", *addr, err)
	}
	broker := connection.NewBroker()
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))

	handler := &transport.MasterStreamHandler{
		Broker: broker,

		OnRecv: func(slaveID string, env protocol.Envelope){
			log.Printf("[master] recv from=%s type=%s topic=%s", slaveID, env.Type, env.Topic)
		},
	}
	transport.RegisterControlService(grpcServer, handler)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SİGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("[Master listening on %s (mtls)]", *addr)

		if err := grpcServer.Serve(lis); err != nil {

			log.Printf("Master serve demi yok ya  serve error: %v", errs)
		}
	                                                 
	}()
	<-ctx.Done()                                                                          
	log.Println("[master] shutting down...")                                              
	grpcServer.GracefulStop()   
}
