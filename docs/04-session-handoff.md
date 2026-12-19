# Kernalith V3.0 Oturum Kapanış ve Devam Rehberi (`2026-12-19`)

Bu dosya, Kernalith kod tabanının ve açık `verify-rust-std` / `verifast` PR'larının güncel durumunu özetler.

---

## 1. Kernalith Kod Tabanı (V3.0, `main`)

- **Proje Dizini:** `/Users/atakankarakas/projects/Kernalith`
- **CLI ve MCP:** 23 alt komutlu CLI + 14 araçlı JSON-RPC 2.0 MCP stdio sunucusu (`kernalith mcp`).
- **VeriFast Anti-Tampering Gate (`KRN-201`..`KRN-210`):**
  - 4 `verify-rust-std` PR'ındaki 5 tur denetimin sertleştirme kuralları `crates/kernalith-ast/src/verifast_gate.rs` içine taşındı:
    - Rust VeriFast `lem` / `lem_auto` ve C/Java `lemma` gövdesiz aksiyom tespiti (`KRN-204`),
    - Kaçış kapıları (`#[verifast::trusted]`, `assume_correct`, `__VeriFast_wrapper`, `allow_assume`, `ignore_ref_creation`, `trusted_safe_trait_contract`, `KRN-206`),
    - Normal-form denetimi: kod sonrası satır içi `//@`, hayalet blok içi `/*`/`*/`, dengesiz `/*@`/`@*/`, kontrol ve bidi karakterleri (`KRN-207`),
    - Kaynak ekleme engeli: `#[path]`, `include!`, `include_str!`, `include_bytes!` (`KRN-208`),
    - Denetimsiz `type_pred_def` / `type_proj_def` kontrolü (`KRN-209`),
    - Dizin düzeyi bütünlük ve SHA-256 sabitleme (`kernalith gate <DIR> --pin-manifest <JSON>` / `--write-pin-manifest <JSON>`, `KRN-210`: sembolik bağ, dot-dosya, dosya türü, `.rsspec` SHA-256, anahtar sözcük sayısı ve sıralı satır SHA-256).
  - Gerçek `verify-rust-std` 5. tur kanıt dizinleri üzerinde doğrulandı (`#842` Ch4 ve `#836` Ch18 sıfır yanlış pozitif ile doğrudan `PASS`).
- **CI Notu:** `atakankarakas/Kernalith` public reposunda GitHub Actions şu an hesap düzeyinde faturalandırma kilidi nedeniyle koşmuyor (`account is locked due to a billing issue`). Workflow dosyası `.github/workflows/kernalith-proof-gate.yml` V3.0'a güncellendi; kilit açıldığında doğrudan çalışmaya hazır.
- **Draft ve Yama Arşivi:** `docs/drafts/` `.gitignore` içine alındı; 1–5. tur yamaları ve `HANDOFF-2026-12-15.md` yerelde korunuyor.

---

## 2. Açık `model-checking/verify-rust-std` PR'ları (19 Aralık 2026)

| PR | Challenge | Head (5. tur) | Negatif Paket | CI | Durum |
|---|---|---|---|---|---|
| `#842` | Ch4 (`btree::node`) | `c50b32b11bc` | 26/26 | 17/17 yeşil | OPEN, REVIEW_REQUIRED |
| `#837` | Ch16 (`core::iter::adapters`) | `bfb68d8bcbe` | 36/36 | 17/17 yeşil | OPEN, REVIEW_REQUIRED |
| `#840` | Ch17 (`core::slice` + `rotate.rs`) | `65d09ea5c51` | 44/44 | 17/17 yeşil | OPEN, REVIEW_REQUIRED |
| `#836` | Ch18 (`core::slice::iter`) | `323c3d070de` | 29/29 | 17/17 yeşil | OPEN, REVIEW_REQUIRED |
| `#833` | Anti-vacuity `kani::cover!` probes | `00437ad06bf` | N/A | Open | OPEN |

### Kritik Bekleyenler
- **`#797` (`sync-2026-11-23`):** 18 Aralık 23:42 UTC'de `lucasccordeiro` tarafından **APPROVED** oldu (hâlâ OPEN, `9d7035b8ecc`). `library/core/src/slice/mod.rs` hâlâ eski head ile birebir aynı (`diff` 0). `#797` birleşir birleşmez kullanıcı onayıyla `docs/drafts/upstream-2026-12/verify-rust-std-840-post797-r5.patch` `#840`'a gönderilecek.
- **`#280` komite sorusu:** Yamalı VeriFast 26.10 politikası sorusu (15 Aralık) hâlâ yanıtsız.
- **`verifast/verifast`:** `master` hâlâ `0a83dba42d` (9 Ekim). 28 PR (`#1083`–`#1118`) ve 4 issue (`#1092`, `#1115`, `#1116`, `#1117`) açık, 0 bakımcı yorumu.

---

## 3. Yerel Doğrulama Komutları

```bash
cd /Users/atakankarakas/projects/Kernalith
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo install --path crates/kernalith-cli --force
```
