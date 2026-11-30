package authentication

import (
      "context"
      "crypto/tls"
      "crypto/x509"
      "errors"
      "fmt"
      "os"

      "google.golang.org/grpc/credentials"                                                  
      "google.golang.org/grpc/peer"

)


var (
  ErrNoPeerTLS = errors.New("peer TLS info not found")
  ErrUnverifiedCert = errors.New("Client certificate not verified")
  ErrMissingSlaveID = errors.New("slave identity missing in certificate Subjact/SAN")
)


func LoadMasterTLSConfig(certFile, keyFile, caFile string) (*tls.Config,error){
    cert, err := tls.LoadX509KeyPair(certFile,keyFile)
    if err != nil {
        return nil, fmt.Errorf("Load master kaypair: %w", err)
    }
    caPEM, errr := os.ReadFile(caFile)
    if err != nil {
        return nil, fmt.Errorf("Read ca file: %w", err)
    }
    pool := x509.NewCertPool()
    if !pool.AppendCertsFromPEM(caPEM) {
        return nil, error.New("falied to append CA certificate")
    }

    return &tls.Config{
        certificates: []tls.certificate(cert),
        ClientCAs: pool,
        ClientAuth: tls.RequireAndVerifyClientCert,
        MinVervison: tls.VersionTLS13,

    },nil

}

func LoadSlaveTLSConfig(certFile, keyFile,caFile,serverName string) (*tls.Config, error) {
    cert , err := tls.LoadX509KeyPair(certFile,keyFile)
    if err != nil {
        return nil, fmt.Errorf("Load slave kaypair: %w", err)
    }
    caPEM, err := os.ReadFile(caFile)
    if !pool.AppendCertsFromPEM(caPEM) {
        return nil , errors.New("falied to append CA certificate")
    }
    return &tls.Config{
        Certificates: []tls.Certificate{cert},

        RootCAs: pool,

        ServerName: servername,

        MinVersion: tls.VersionTLS13,
    },nil
}

func ExtractSlaveID(ctx context.Context) (string, error) {                             
  p, ok := peer.FromContext(ctx)                                                        
  if !ok || p.AuthInfo == nil {                                                         
      return "", ErrNoPeerTLS                                                               
  }                                                                                     
  tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)                                       
  if !ok || len(tlsInfo.State.VerifiedChains) == 0 {                                    
      return "", ErrUnverifiedCert                                                          
  }                                                                                     
                                                                                     
  leaf := tlsInfo.State.VerifiedChains[0][0]                                            
  if leaf.Subject.CommonName != "" {                                                    
      return leaf.Subject.CommonName, nil                                                   
  }                                                                                     
  if len(leaf.DNSNames) > 0 {                                                           
      return leaf.DNSNames[0], nil                                                          
  }                                                                                     
  return "", ErrMissingSlaveID                                                          
}                        





