# Kernalith V2.0 — Oturum Kapanış & Devam Rehberi (`2026-12-08`)

Bu dosya, yeni bir oturumda sıfır bağlam kaybıyla doğrudan kaldığın yerden devam etmen için Kernalith V2.0'ın kesin durumunu, doğrulanmış bounty paketlerini ve sıradaki hamleleri özetler.

---

## 1. Mevcut Durum (V2.0 — Tamamlandı & Doğrulandı)

- **Proje Dizini:** `/Users/atakankarakas/projects/Kernalith` (`main` dalı, `v0.2.0`)
- **Kurulu Release Binary:** `/Users/atakankarakas/.cargo/bin/kernalith` (17 alt komut, 8 MCP aracı)
- **Motor Yükseltmeleri (V1.0 -> V2.0):**
  - `verus_syn` gerçek Verus AST motoru + Verus geçişli dilimleyici + çoklu dosya `slice-workspace`
  - Saldırı-dayanıklı CFG/AST Kapısı (`KRN-001`..`KRN-107`, 10 teknikli red-team testli + sentez delta kapısı `audit_verus_candidate_delta`)
  - `rag.rs` içindeki tüm sabitlenmiş benchmark cevapları temizlendi; `1.074` resmi `vstd` lemmalı BM25 indeksi (`.kernalith/vstd_index.json`) eklendi
  - Tier-0 paralel 0-token Verus kanıtlayıcısı + kalıcı Best-First arama ağacı + AST-seviye Compositional Crossover + alan-genel Kani & Verus onarım motoru
  - `verify-std`, `VeriFast`, `Flux`, `Verus --output-json --profile` arka uçları + yetim `cbmc`/`z3` önleyen Unix process-group (`process_group(0)` + `kill -9 -pgid`) zaman aşımı koruması
  - Paralel Kani (`unsafe-ptr` OOB dahil) + Verus `exec fn` mutasyon öldürme motoru
  - Gerçek Ed25519 kriptografik sertifika imzalama (`kernalith.proof-certificate.v2`) & çevrimdışı doğrulama (`kernalith verify-cert`, anahtar: `.kernalith/signing.key`)

## 2. Doğrulanmış `verify-rust-std` Bounty Kanıt Paketleri (`bounties/`)

Toplam **32 / 32 kanıt doğrulandı (25 Kani + 7 Verus sınırsız), %100 mutasyon öldürme, 5 / 5 Ed25519 sertifikası `VALID`**:

1. **`bounties/challenge-30-int-log10/` (Challenge 30 `#728`, `int_log10`/`ilog2`/`ilog10`):** 10/10 sınırsız Kani harness, 3/3 (%100) `u32_impl` mutasyon öldürme, `proof.cert.json` `VALID`.
2. **`bounties/challenge-08-smallsort/` (Challenge 8 `#56`, \$10.000 `SmallSort`):** 8/8 Kani harness (Knuth 0-1 Prensibi ile `sort9_optimal` & `sort13_optimal` tam polimorfik kanıt), 4/4 (%100) Kani `unsafe-ptr` OOB mutasyon öldürme + 3/3 sınırsız Verus `Multiset` kanıtı (4/4 Verus mutasyon öldürme), `kani.cert.json` + `verus.cert.json` `VALID`.
3. **`bounties/challenge-10-string/` (Challenge 10 `#61`, \$10.000 `String`):** 7/7 Kani harness (3.707 CBMC kontrolü, 15/15 `kani::cover!`), 4/4 (%100) `insert_str` mutasyon öldürme + 4/4 sınırsız Verus UTF-8 kanıtı, `kani.cert.json` + `verus.cert.json` `VALID`.

## 3. Dürüst Sıfır-Sızıntılı Benchmark Sonuçları (`--no-memory`)

- **100 Görevlik Resmi `VeruSAGE-Bench` (`tasks-sampled-100`, yalnızca Tier-0, 0 LLM token):** **7 / 100 (%7,0)** doğrulandı (`$0.0000`, `136,0s` — 6 yeni 0-token çözüm, Atmosphere OS 9 fonksiyonlu container-tree değişmezi dahil). Rapor: `benchmarks/results/verusage-100-v2-tier0-clean.md`.
- **Yerel 7B Sınır Testi (`qwen2.5-coder:7b`):** Sızıntılar temizlendiğinde tek başına 7B modelin çok-adımlı tümevarımlı Verus ve karmaşık Kani sentezinde ek kazanım üretmediği (0/4 Kani, 0 ek Verus) ampirik olarak doğrulandı; üretim sentezi için `KERNALITH_API_URL` / `KERNALITH_API_MODEL` / `KERNALITH_API_KEY` ile frontier API eskalasyonu kullanılmalıdır.

## 4. Hızlı Kontrol Komutları (Sıfır Ollama, Hafif)

```bash
cd /Users/atakankarakas/projects/Kernalith

# 1. Tüm 5 Ed25519 bounty sertifikasını anında doğrula (<1s)
for c in \
  bounties/challenge-30-int-log10/proof.cert.json \
  bounties/challenge-08-smallsort/kani.cert.json \
  bounties/challenge-08-smallsort/verus.cert.json \
  bounties/challenge-10-string/kani.cert.json \
  bounties/challenge-10-string/verus.cert.json; do
  kernalith verify-cert --cert "$c"
done

# 2. 8 aşamalı canlı demo (~15s, $0 maliyet)
./scripts/demo.sh

# 3. Tüm workspace testleri ve clippy
cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```

## 5. Sıradaki 4 Dış Aksiyon (Senin Onayınla GitHub'a Çıkış)

1. **Kernalith V2.0'ı GitHub'da Yayınla:** Public repo açıp `git push -u origin main`.
2. **PR 0 (Sıfır Riskli Güven PR'ı):** `model-checking/verify-rust-std` fork'unda `kernalith gate`'in yakaladığı 9 upstream ihlale (`core/ptr/non_null.rs`, `core/slice/ascii.rs`, `core/slice/memchr.rs`) `kani::cover!` ekle.
3. **PR 1 -> PR 2 -> PR 3 (Bounty PR'ları):** Sırasıyla **Challenge 30 (`#728`)**, **Challenge 8 (`#56`, \$10.000)** ve **Challenge 10 (`#61`, \$10.000)** paketlerini fork'a port edip `kernalith verify-std` ile doğrulayarak PR aç.
4. **Show HN + Hibeler:** `docs/03-sf-launch-and-grant-kit.md` kılavuzuyla Show HN çıkışı + el yazısı Emergent Ventures + Thiel Fellowship / YC başvuruları.
