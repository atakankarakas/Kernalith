# Kernalith V1.0 — Oturum Kapanış & Devam Rehberi (`2026-12-08`)

Bu dosya, yeni bir oturum açıldığında hiçbir bağlam kaybı olmadan kaldığın yerden saniyeler içinde devam edebilmen için mevcut sistem durumunu ve sıradaki adımları özetler.

---

## 1. Mevcut Durum (Tamamlandı & Doğrulandı)

- **Proje Dizini:** `/Users/atakankarakas/projects/Kernalith` (`main` dalı, temiz Git geçmişi)
- **Kurulu Binary:** `/Users/atakankarakas/.cargo/bin/kernalith` (`--release` derlemesi)
- **Derleme & Test Durumu:**
  - `cargo clippy --workspace --all-targets -- -D warnings` -> **0 uyarı**
  - `cargo test --workspace` -> **15 / 15 geçti** (6 `ast`, 4 `CLI/MCP/Certify` entegrasyon, 1 `mutate`, 3 `search`, 1 `verifier`)
  - `./scripts/demo.sh` -> **7 / 7 aşama sıfır hatayla geçti**
- **Yerel Önbellek / Bellek (`.kernalith/`, diskte korunuyor):**
  - `.kernalith/memory.jsonl` — doğrulanmış Verus kanıt hafızası (7,7 KB)
  - `.kernalith/ring_buffer.cert.json` & `.kernalith/verus_allocator.cert.json` — canlı üretilmiş SHA-256 sertifikaları

## 2. Kurulu Apple Silicon Araç Zinciri (\$0 Maliyet)

| Araç | Sürüm / Konum |
|---|---|
| `rustc` / `cargo` | `1.100.1` (`~/.cargo/bin`) |
| **AWS Kani** | `0.68.0` (`cargo-kani` + CBMC) |
| **Verus** | `0.2026.12.06.d8ac11a` (`~/.local/verus`, symlink: `~/.cargo/bin/verus`) |
| **Z3** | `5.5.0` (`/opt/homebrew/bin/z3`) |
| **Ollama (MLX)** | `0.40.21` (`/opt/homebrew/bin/ollama`) + `qwen2.5-coder:7b` (4,7 GB yerel model) |

> **Yeni oturumda yerel AI kanıt sentezi (`prove` / `prove-verus` / `bench-verus`) çalıştırmadan önce Ollama servisi kapalıysa başlat:**
> ```bash
> export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
> OLLAMA_FLASH_ATTENTION="1" ollama serve
> ```

## 3. Hızlı Kontrol Komutları

```bash
cd /Users/atakankarakas/projects/Kernalith

# 15 saniyelik canlı 7 aşamalı demo (Kani, Mutasyon, Verus, SHA-256 Sertifika)
./scripts/demo.sh

# Tüm birim + CLI + MCP + Certify entegrasyon testleri
cargo test --workspace

# MCP Proof Gate sunucusunu test et
kernalith mcp
```

## 4. Bir Sonraki Oturum İçin Sıradaki Hamleler (Öncelik Sırasıyla)

1. **GitHub Yayını:** GitHub'da `Kernalith` public reposunu açıp `git remote add origin ... && git push -u origin main` ile V1.0'ı yayınla.
2. **İlk Resmi PR (`verify-rust-std`):** [docs/02-verify-rust-std-target-playbook.md](02-verify-rust-std-target-playbook.md) içindeki **Challenge 30 (`int_log10` / `ilog2`)** veya **Challenge 13 (`CStr`, \$10.000 ödül)** hedefine ilk gerçek kanıt PR'ını hazırla (ek hızlı güven PR'ı: `core::ptr::NonNull` içindeki `KRN-005` tespitli 4 harness'a `kani::cover!` eklenmesi).
3. **Show HN + PR-First Dağıtım:** [docs/03-sf-launch-and-grant-kit.md](03-sf-launch-and-grant-kit.md) içindeki Show HN şablonu + 4 cümlelik PR-First mesajıyla ilk 5 Rust kritik altyapı reposuna (`redb`, `rkyv`, `alloy`, `crossbeam`, `ring`) canlı kanıt PR'ı aç.
4. **Hibe & SF Başvuruları:** Kendi doğal İngilizcenle (LLM cilası olmadan!) Emergent Ventures başvurusunu gönder; ilk birleştirilmiş PR'ların ardından Thiel Fellowship ve YC başvurularına `./scripts/demo.sh` ekran kaydıyla gir.
