# Lambda — İletişim Protokolü Tasarımı

Bu doküman, Master ve Slave düğümleri arasındaki mesajlaşma protokolünün teknik spesifikasyonunu içerir.

> **Durum:** Taslak — Protokol detayları (framing, binary/JSON formatı, versiyonlama) geliştirme aşamasında birlikte belirlenecektir.

## Planlanan Başlıklar
- Mesaj Başlığı (Header) ve Yük (Payload) Yapısı
- Çerçeveleme (Length-prefixed framing)
- Heartbeat ve Keepalive Mekanizması
- Hata Kodları ve Yeniden Bağlanma (Reconnect / Backoff)
- Bellek Optimizasyonu (`sync.Pool` ve zero-copy yaklaşımları)
