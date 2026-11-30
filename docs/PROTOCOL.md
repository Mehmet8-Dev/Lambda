# Lambda — İletişim Protokolü Tasarımı

Bu doküman, Master ve Slave düğümleri arasındaki mesajlaşma protokolünün teknik spesifikasyonunu içerir.

## Mesaj tipleri

gRPC stream içindeki `Envelope`, `REGISTER`, `HEARTBEAT`, `PUBLISH`, `TASK`, `RESULT`, `ACK`, `ERROR`, `SUBSCRIBE` ve `UNSUBSCRIBE` tiplerini taşır. Her slave, kendi `slave.<id>` ve `all` konularına otomatik abonedir; ek konular için `SUBSCRIBE` kullanır. Bu iki zorunlu konudan çıkış kabul edilmez.

Stream açılırken sertifika CN'i ile `REGISTER.SenderID` eşleşmelidir; sonraki her iletide de `SenderID` aynı oturum kimliği olmak zorundadır. Slave'ler yalnızca `user.` ön ekli uygulama topic’lerine publish/subscribe olabilir; `slave.*`, `all` ve diğer sistem topic’leri master denetimindedir. İleti zaman damgaları beş dakikalık saat sapması dışında kabul edilmez.

Payload anahtarı etkin olduğunda `REGISTER` dışında payload taşıyan iletiler ChaCha20-Poly1305 ile şifrelenir. AAD değeri `SenderID:Type` olduğundan, içerik farklı gönderici veya ileti türü altında doğrulanamaz.

Task teslimatı lease tabanlıdır: `pending → leased → delivered → completed|failed`. Slave task’ı aldığı anda `ACK(event=task_received)` gönderir. Lease süresi dolarsa task yeniden kuyruklanır; beş başarısız denemeden sonra `dead_letter` durumuna geçer.

## Planlanan Başlıklar
- Mesaj Başlığı (Header) ve Yük (Payload) Yapısı
- Çerçeveleme (Length-prefixed framing)
- Heartbeat ve Keepalive Mekanizması
- Hata Kodları ve Yeniden Bağlanma (Reconnect / Backoff)
- Bellek Optimizasyonu (`sync.Pool` ve zero-copy yaklaşımları)
