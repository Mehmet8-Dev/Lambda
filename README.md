# Lambda

Go ile sıfırdan geliştirilen, eğitim amaçlı, ultra hafif ve yüksek performanslı **Master-Slave** dağıtık yönetim sunucusu.

## Dizin Yapısı
- `cmd/master`: Merkezi kontrol sunucusu
- `cmd/slave`: İstemci / simülatör düğümü
- `cmd/benchmark`: Yük ve gecikme test aracı
- `internal/`: Modüler çekirdek bileşenler (`transport`, `protocol`, `connection`, `scheduler`, `telemetry`, `authentication`, `authorization`, `storage`, `metrics`)
- `pkg/protocol`: Paylaşılan protokol tanımları
- `tests/`: Entegrasyon, benchmark ve stres testleri
- `docs/`: Mimari ([ARCHITECTURE.md](docs/ARCHITECTURE.md)), protokol ([PROTOCOL.md](docs/PROTOCOL.md)) ve benchmark ([BENCHMARKS.md](docs/BENCHMARKS.md)) dokümantasyonu

## Dağıtık çalışma özellikleri

- Peer listeleri kayıt ve TTL ile offline geçişlerinde `all` konusuna yayılır; slave düğümleri bunları oturum boyunca bellek içi önbellekte tutar.
- `POST /api/v1/shards`, parçaları kalıcı `tasks` kayıtları olarak dağıtır. İstek biçimi: `{"job_id":"import-42","action":"ping","capability":"ping","chunks":[{"part":1},{"part":2}]}`.
- Master instance'ları `masters` tablosuna kayıt olur, lider durumunu ve heartbeat'ini günceller.
- Kontrol API’si varsayılan olarak yalnızca loopback’te dinler ve açılması için `-control-token-file /run/secrets/lambda-control-token` gerekir. İsteklerde `Authorization: Bearer <token>` kullanın.
- İsteğe bağlı uçtan uca payload şifrelemesi için her iki süreçte aynı anahtarı, süreç listesine sızmaması için dosyadan kullanın: `-payload-key-file /run/secrets/lambda-payload-key`. `-payload-key-hex` yalnızca yerel geliştirme içindir.
- Slave DNS çözümlemesi `-dns-resolver 1.1.1.1:53` ve/veya `-dns-static master.internal=10.0.0.8` ile yapılandırılabilir. Ek pub/sub konuları `-subscribe metrics,events` ile istenebilir.
