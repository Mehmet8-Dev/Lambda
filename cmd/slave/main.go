package main                                                                           
                                                                                           
    import (                                                                               
        "context"                                                                             
        "flag"                                                                                
        "fmt"                                                                                 
        "log"                                                                                 
        "os/signal"                                                                           
        "syscall"                                                                             
        "time"                                                                                
                                                                                           
        "github.com/Mehmet8-Dev/Lambda/internal/authentication"                               
        "github.com/Mehmet8-Dev/Lambda/pkg/protocol"                                          
        "google.golang.org/grpc"                                                              
        "google.golang.org/grpc/credentials"                                                  
    )                                                                                      
                                                                                           
    const controlStreamMethod = "/lambda.control.v1.ControlService/Stream"                 
                                                                                           
    func main() {                                                                          
        target := flag.String("master", "127.0.0.1:8443", "master address")                   
        slaveID := flag.String("id", "slave-01", "slave ID")                                  
        cert := flag.String("cert", "certs/slave.crt", "slave cert")                          
        key := flag.String("key", "certs/slave.key", "slave key")                             
        ca := flag.String("ca", "certs/ca.crt", "CA cert")                                    
        serverName := flag.String("sni", "lambda-master", "TLS server name")                  
        flag.Parse()                                                                          
                                                                                           
        tlsCfg, err := authentication.LoadSlaveTLSConfig(*cert, *key, *ca, *serverName)       
        if err != nil {                                                                       
            log.Fatalf("tls config: %v", err)                                                     
        }                                                                                     
                                                                                           
        ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT,               
        syscall.SIGTERM)                                                                      
        defer stop()                                                                          
                                                                                           
        backoff := authentication.NewBackoff(500*time.Millisecond, 30*time.Second)            
                                                                                           
        for ctx.Err() == nil {                                                                
            if err := runSession(ctx, *target, *slaveID, tlsCfg); err != nil {                    
                log.Printf("[slave] session ended: %v", err)                                          
            }                                                                                     
            if ctx.Err() != nil {                                                                 
                break                                                                                 
            }                                                                                     
            if err := backoff.Wait(ctx); err != nil {                                             
                break                                                                                 
            }                                                                                     
        }                                                                                     
    }                                                                                      
                                                                                           
    func runSession(ctx context.Context, target, slaveID string, tlsCfg *tls.Config) error 
    {                                                                                      
        conn, err := grpc.NewClient(                                                          
            target,                                                                               
            grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),                            
            grpc.WithDefaultCallOptions(grpc.ForceCodec( /* Lambda-json codec registered in       
            transport */ nil)),                                                                   
        )                                                                                     
        if err != nil {                                                                       
            return fmt.Errorf("dial: %w", err)                                                    
        }                                                                                     
        defer conn.Close()                                                                    
                                                                                           
        stream, err := conn.NewStream(ctx, &grpc.StreamDesc{                                  
            StreamName:    "Stream",                                                              
            ServerStreams: true,                                                                  
            ClientStreams: true,                                                                  
        }, controlStreamMethod)                                                               
        if err != nil {                                                                       
            return fmt.Errorf("open stream: %w", err)                                             
        }                                                                                     
                                                                                           
        // 1. Register                                                                        
        reg := protocol.NewEnvelope(protocol.TypeRegister, slaveID, "", nil)                  
        if err := stream.SendMsg(reg); err != nil {                                           
            return fmt.Errorf("send register: %w", err)                                           
        }                                                                                     
                                                                                           
        // 2. Heartbeat loop                                                                  
        errCh := make(chan error, 1)                                                          
        go func() {                                                                           
            ticker := time.NewTicker(5 * time.Second)                                             
            defer ticker.Stop()                                                                   
            for {                                                                                 
                select {                                                                              
                case <-ctx.Done():                                                                    
                    return                                                                                
                case <-ticker.C:                                                                      
                    hb := protocol.NewEnvelope(protocol.TypeHearthbeat, slaveID, "", nil)                 
                    if err := stream.SendMsg(hb); err != nil {                                            
                        errCh <- err                                                                          
                        return                                                                                
                    }                                                                                     
                }                                                                                     
            }
        }()
  
        // 3. Receive Tasks & return Results
        for {
            var env protocol.Envelope
            if err := stream.RecvMsg(&env); err != nil {
                return err
            }
            if env.Type == protocol.TypeTask {
                log.Printf("[slave] task received id=%s payload=%s", env.ID,
                string(env.Payload))
                res := protocol.NewEnvelope(protocol.TypeResult, slaveID, env.Topic,
                []byte("ok"))
                res.CorrID = env.ID
                if err := stream.SendMsg(res); err != nil {
                    return err
                }
            }
            select {
            case err := <-errCh:
                return err
            default:
            }
        }
    }
