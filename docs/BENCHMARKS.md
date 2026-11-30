# Lambda — Performans ve Benchmark Raporları

Bu doküman, Lambda Master-Slave mimarisinin yük altındaki davranışını ve ölçüm sonuçlarını kayıt altına almak için kullanılır.

## Çalıştırma
```bash
go test -bench=. -benchmem ./tests/benchmark
go run ./cmd/benchmark -conns 100 -msgs 10
```

## Ölçülen Mikro-Benchmark Sonuçları (AMD Ryzen 5 5600H, Linux)
| Benchmark | Süre / İşlem | Bellek / İşlem | Allocation |
| :--- | :--- | :--- | :--- |
| `BenchmarkBrokerPublish-12` | `117.6 ns/op` | `0 B/op` | `0 allocs/op` |
| `BenchmarkPayloadCodecEncrypt-12` | `333.3 ns/op` | `304 B/op` | `2 allocs/op` |
