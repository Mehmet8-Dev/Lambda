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
