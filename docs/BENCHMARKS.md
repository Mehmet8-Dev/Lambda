# Lambda — Performans ve Benchmark Raporları

Bu doküman, Lambda Master-Slave mimarisinin yük altındaki davranışını ve ölçüm sonuçlarını kayıt altına almak için kullanılır.

## İzlenecek Temel Metrikler
- **Active Connections:** Eşzamanlı aktif Slave bağlantısı
- **Connections/sec:** Saniyelik yeni bağlantı kurma hızı
- **Messages/sec:** Saniyelik işlenen mesaj sayısı
- **Average & P99 Latency:** Ortalama ve %99 gecikme süreleri
- **Heap Allocation & GC Pause:** Bellek tahsisi ve Garbage Collector duraklamaları
- **Goroutines & CPU Usage:** Aktif goroutine sayısı ve işlemci kullanımı
