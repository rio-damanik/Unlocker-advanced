# Roadmap

Rencana pengembangan Unlocker-advanced. Urutan dapat berubah berdasarkan umpan balik.

## v1.0.0 — rilis stabil pertama ✅

- [x] Parser header RAR5 `HEAD_CRYPT` + ekstraksi hash `$rar5$`
- [x] Verifier PBKDF2 + XOR-fold dengan self-test
- [x] Serangan CPU (dictionary + rule, mask, brute-force) + checkpoint
- [x] Hashcat ter-embed (mode otomatis 13000 / 23700 / 12500)
- [x] Ekstraksi arsip via UnRAR / 7-Zip
- [x] Mode terminal `--crack-hashcat`
- [x] UI baru + dokumentasi (README, SDLC, arsitektur)

## v1.1.0 — ekstraksi native

- [ ] Dekripsi rantai header `-hp` secara native (tanpa UnRAR)
- [ ] Parsing record `FHEXTRA_CRYPT` per file + AES-256-CBC native
- [ ] Daftar isi arsip tampil di GUI sebelum ekstraksi
- [ ] Fallback otomatis: native → UnRAR → 7-Zip

## v1.2.0 — serangan lanjutan

- [ ] Hybrid attack (wordlist + mask) di GUI
- [ ] Aturan Indonesia (nama + tahun, nama + angka)
- [ ] Estimasi ETA berbasis keyspace
- [ ] Rate limit CPU (slider)

## v1.3.0 — distribusi

- [ ] Ikon aplikasi + installer (Inno Setup)
- [ ] Auto-update dari GitHub Releases
- [ ] Build CI Windows untuk setiap tag (sudah ada, perlu diuji)
- [ ] Terjemahan UI (English)

## Ide jangka panjang

- Dukungan RAR3 `-hp` penuh
- Multi-volume & arsip > 4 GB
- Mode portable (tanpa `dl\`, wordlist diunduh otomatis)
