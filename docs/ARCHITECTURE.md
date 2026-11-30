# Lambda — Master-Slave Dağıtık Yönetim Mimarisi

Bu belge, **Lambda** projesinin **Master-Slave** mimarisini, yüksek performanslı Go sistem tasarımını ve dosya/dizin yapısındaki **modülerlik** prensiplerini tanımlar.

## 1. Genel Bakış (Master-Slave Modeli)

Lambda, yetkili laboratuvar ortamlarında istemci-sunucu iletişimini, görev kuyruğunu, telemetriyi, kimlik doğrulamayı ve dağıtık bağlantı yönetimini öğrenmek amacıyla sıfırdan geliştirilen ultra hafif bir sistemdir.

* **Master (`cmd/master`):** Bağlantıları kabul eden, kimlik doğrulama/yetkilendirme yapan, görevleri zamanlayan (`scheduler`), telemetri ve metrikleri toplayan merkezi kontrol düğümüdür.
* **Slave (`cmd/slave`):** Master'a bağlanan, heartbeat ve sistem telemetrisi (CPU, RAM, sistem bilgisi vb.) gönderen, yalnızca önceden tanımlanmış ve yetkilendirilmiş sağlık/yönetim görevlerini çalıştıran uç düğüm (veya simülatör) bileşenidir.
* **Benchmark (`cmd/benchmark`):** Sunucunun bağlantı, mesajlaşma ve gecikme (P99, throughput) sınırlarını ölçen yük üretecidir.

## 2. Dizin ve Dosya Yapısında Modülerlik Prensipleri

Proje, Go standartlarına uygun olarak **gevşek bağlı (loosely coupled)** ve **yüksek uyumlu (high cohesion)** modüllerden oluşur:

1. **Bağımlılık Yönü (Dependency Rule):**
   * `cmd/` altındaki yürütülebilir giriş noktaları (`master`, `slave`, `benchmark`) yalnızca orkestrasyon yapar; iş mantığı içermez.
   * `internal/` altındaki paketler dışarıya kapalıdır ve birbirleriyle somut tipler yerine **arayüzler (interfaces)** üzerinden haberleşir.
   * `pkg/protocol/` dış dünyayla veya Master-Slave arasında paylaşılan ortak veri yapılarını ve sözleşmeleri barındırır.

2. **Tek Sorumluluk (Single Responsibility):**
   Her `internal/` paketi yalnızca tek bir teknik alandan sorumludur:

| Modül | Sorumluluk | Değiştirilebilirlik / İzolasyon |
| :--- | :--- | :--- |
| `internal/transport` | Ham ağ iletişimi (TCP, HTTP, mTLS, gRPC vb.) | Üst katmanlar ağ protokolünden bağımsızdır. |
| `internal/protocol` | Mesaj şifreleme, Envelope dönüşümü ve doğrulama | ChaCha20-Poly1305 payload codec’i ile transport katmanını tamamlar. |
| `internal/connection` | Bağlantı yaşam döngüsü, pool yönetimi, backpressure | Sınırlı worker pool ve `context.Context` ile kontrol edilir. |
| `internal/scheduler` | Yetkili görevlerin kuyruklanması ve zamanlanması | Bounded (sınırlı) kuyruk yapısı ile bellek taşmasını önler. |
| `internal/telemetry` | Slave düğümlerden gelen heartbeat ve sağlık verileri | Asenkron ve non-blocking olarak işlenir. |
| `internal/authentication` | Kimlik doğrulama (mTLS, token vb.) | Transport katmanına takılabilir (pluggable) yapıdadır. |
| `internal/authorization` | İşlem bazlı yetkilendirme (yalnızca tanımlı komutlar) | Her Slave yalnızca kendisine atanan işlemleri yürütebilir. |
| `internal/storage` | PostgreSQL kalıcılığı, migration ve liderlik kilidi | Lease tabanlı task durumları ve PostgreSQL advisory lock kullanır. |
| `internal/metrics` | Prometheus metrikleri | Heartbeat, task yaşam döngüsü, broker drop, heap/GC ve PostgreSQL istatistikleri. |

3. **Test İzolasyonu (`tests/`):**
   * Birim testleri (unit tests) ilgili modülün kendi dizininde (`*_test.go`) yer alır.
   * `tests/integration/`, `tests/benchmark/` ve `tests/stress/` dizinleri ise modüller arası uçtan uca doğrulama ve yük testleri için ayrılmıştır.
