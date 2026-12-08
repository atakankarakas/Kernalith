# Kernalith — 3 Yargıçlı Bağımsız Jüri Oybirliği Kararı & V0.1 Ana Mimari

- **Tarih:** 2026-12-08
- **Karar Durumu:** **3/3 TAM OYBİRLİĞİ (`ONAYLIYORUM`)** — Yargıç 1 (YC/a16z Ortağı), Yargıç 2 (0 TL & B1 Gerçekçilik Denetçisi), Yargıç 3 (Baş AI & Sistem Mimarı)
- **Güvenlik & Uygulanabilirlik Durumu:** **%100 Savunma/Yapıcı Derleyici & Matematiksel Doğrulama Mühendisliği** — sıfır ofansif güvenlik, sıfır binary tersine mühendislik/exploit, tek Apple Silicon MacBook'ta %100 uçtan uca kodlanabilir.

---

## 1. Nihai Tez (Tek Cümle)

> **Kernalith:** Üretim `unsafe` Rust ve kritik sistem altyapısı (işletim sistemi çekirdekleri, veritabanları, depolama motorları, bellek yöneticileri, konsensüs/finansal çekirdekler) için **sıfır-insan-lemmalı, karşı-örnek güdümlü, açık kaynak Otonom Formal Doğrulama Motoru (`Kani` + `Verus`) ve AI-Ajan "Proof Gate" CI/CD Platformu.**

### 2100 Medeniyet Misyonu
2027–2100 arasında AI ajanları kod yazma maliyetini sıfıra indirirken **insan kod incelemesi (human code review) tamamen çökecek.** Frontier LLM'ler (GPT-6, Claude 6, Gemini 5) doğası gereği olasılıksaldır — tek başlarına matematiksel bellek/veri/mantık güvenliği garantisi veremezler. LLM'ler ne kadar güçlenip ucuzlarsa, AI'ın yazdığı kritik kodu üretime almadan önce makine-denetimli matematiksel kanıttan geçiren **Kernalith Verification Kernel**'e olan talep katlanarak artacaktır.

---

## 2. İki Turlu Bağımsız Jüri & Canlı Web Doğrulama Özeti

### İlk 6 Aday ve Neden Elendikleri
1. **Aday 3 (Açık Kaynak AI Çip/EDA):** TSMC/Samsung 3nm NDA PDK duvarı, Vivado (x86 Linux), $30M+ tape-out kredibilitesi, SigmanticAI + Harmonic Verilog. → **3/3 RET.**
2. **Aday 4 (Robotik Fiziksel Güvenlik CI/CD):** CUDA/Ubuntu/ROS2 MacBook uyumsuzluğu, sim-to-real şüpheciliği, Asim (YC F26) gerçek robotlarla sahada, Genesis AI ($3.5B). → **3/3 RET.**
3. **Aday 5 (Mühendislik Fiziği / Veri Merkezi CFD):** 16GB MacBook OOM + 50M hücre HPC duvarı, rüzgar tüneli/termal kalibrasyon zorunluluğu, Standard Physics (YC W26) + PhysicsX ($500M+). → **3/3 RET.**
4. **Aday 6 (AB CRA SBOM/VEX SaaS):** 2100 vizyonu sıfır, Aikido/Endor Labs/Socket/Snyk/GitHub kırmızı okyanusu, CISO/hukuk/SOC2 satış duvarı. → **3/3 RET.**
5. **Aday 2 (Yatay OpenEvolve / AlphaEvolve-as-a-Service):** `pip install openevolve` kolay klonlama riski, Google DeepMind + $40M Hiverge rekabeti, Gurobi enterprise duvarı. → **ELENDİ.**
6. **Aday 1 (Saf C→Rust Göçü / DARPA TRACTOR):** Tek başına sonlu bir göç projesi (2100 tuzağı), büyük C++'da 0 TL token patlaması, küçük C'nin Rust muadili zaten var. → **Ana çekirdek değil; Faz 2 modülü olarak Kernalith'in içine alındı.**
7. **Seçenek B (Açık Kaynak Antithesis / Drop-In DST Hipervizörü — Tur 1 Yargıç 1 Önerisi):** Apple Silicon `Hypervisor.framework` donanım PMU talimat-kesme determinizmini vermediği için (Mozilla `rr` bile çalışmaz) tek MacBook + 0 TL ile drop-in hipervizör **fiziksel olarak imkânsız**; Antithesis $182M fon ve 5+ yıllık x86 KVM/FoundationDB çekirdeğiyle kuruldu. → **Tur 2'de Yargıç 1 kendi önerisini geri çekti; 3/3 teknik veto. Yalnızca hafif kullanıcı-uzayı DST (`madsim`/`turmoil`), Faz 2'de ek katman olarak bırakıldı.**

### Neden `Kani + Verus` (Faz 1) 3/3 Oybirliği Kazandı?
- **Sıfır Semantik Çeviri Uçurumu:** `Kani` (CBMC bit-kesin MIR model denetleyicisi) ve `Verus` (`rustc`-entegre Z3/SMT dedüktif doğrulayıcı) doğrudan gerçek üretim Rust derleyicisinin içinde, Apple Silicon'da **%100 native** çalışır.
- **Harmonic ($1.45B) ve Cajal (YC W26) İle Çarpışmama:** Devler GPU kümeleriyle **Lean 4** cephesinde yarışıyor. Faz 1'de **Lean 4 kesinlikle dışarıda** bırakılarak üretim Rust sistem kodu + AI-ajan CI/CD "Proof Gate" boşluğu sahipleniliyor.
- **Canlı 2026 Doğrulanmış Arenalar (Sıfır Aksan, Sıfır Diploma Bariyeri):**
  - **`VeruSAGE-Bench`:** 8 gerçek üretim Rust sisteminden (OS çekirdekleri `NRKernel/ATMO`, K8s kontrolcüsü `Anvil`, `IronKV`, allocator, depolama, `Vest`) 849 sistem-seviyesi görev + açık liderlik tablosu (`tasks-no-lemma` setinde ham LLM'ler görev başına \$13–\$96 yakıyor — asıl maliyet/başarı fırsatı burada!).
  - **`model-checking/verify-rust-std` (AWS + Rust Foundation):** Gerçek Rust standart kütüphanesi (`core`, `alloc`, `std`) için açık doğrulama challenge'ları ve \$10.000–\$20.000'lık ödüller (PhD ekipleriyle rekabet sert olduğu için tek nakit umudu yapılmadan prestijli merge edilmiş PR'lar ve alt challenge'lar hedeflenir).

---

## 3. Hafta Sonu Klonlanamaz V0.1 Teknik Çekirdek Mimarisi (5 Modül)

**Kapsam (Gün 1–90):** Yalnızca üretim Rust (`Kani` + `Verus` + `Miri`), Apple Silicon native, ~3.500–5.000 satır çekirdek sistem kodu.

1. **Modül 1 — `verus-syn` / Rust AST Sembol & Minimal Kanıt Dilimleyici:**
   - `verus! { ... }` bloklarındaki `spec fn`, `proof fn`, `exec fn`, `requires`, `ensures`, `invariant`, `broadcast proof fn` tanımlarını bağımlılık grafiğine indeksler.
   - 50.000 satır repoyu LLM'e yığmak yerine yalnızca **Minimal Yeterli Kanıt Dilimini (Minimal Proof Slice)** çıkarır → token maliyetini %85 düşürür.
2. **Modül 2 — 0-Token `Miri` + Deterministik Property Ön-Süzgeci & Kademeli `rlimit` Önbelleği:**
   - Aday değişmezleri/harness'leri pahalı LLM çağrısından önce lokalde milisaniyeler içinde `Miri` ve deterministik testlerle çürütmeye çalışır (\$0 token).
   - Fonksiyon AST hash'i ile içerik-adresli önbellekleme + kademeli Z3 `rlimit` bütçesi (önce 2 sn eleme, ilerleyen dallara 15–30 sn).
3. **Modül 3 — Yapısal Z3 Profil & CBMC Karşı-Örnek Ayrıştırıcı (`Diagnostics → CEGIS`):**
   - `verus --output-json --profile` (Z3 quantifier-instantiation sıcak noktaları) ve `kani --concrete-playback` çıktılarını 4 kesin arıza sınıfına böler: (i) kırılan assertion & somut karşı-örnek, (ii) eksik döngü `invariant`/`decreases`, (iii) Z3 quantifier-trigger patlaması, (iv) ghost/tracked borrow uyuşmazlığı.
4. **Modül 4 — En-İyi-Önce Kanıt Ağacı (Best-First Proof Search) & Alt-Hedef Parçalayıcı:**
   - Başarısız `proof fn`'i otomatik `assert(P) by { ... }` alt-hedeflerine bölerek her alt-ispatı izole Z3 oturumunda çözer.
   - **0 TL Hibrit Yönlendirici:** Taslakları Apple Silicon yerel MLX (`Qwen-Coder` / `DeepSeek-R1-Distill`) + ücretsiz API kotalarıyla üretir; yalnızca 3 kez takılan düğümlerde özetlenmiş karşı-örnek ile üst modele çıkar.
5. **Modül 5 — Zorunlu Sıfır-Hile & "Anti-Vacuous" Güvenlik Kapısı (Sıfır AI-Slop):**
   - **AST Yasağı:** Orijinal `requires`/`ensures` spesifikasyonunu değiştiren veya `assume(false)`, `admit()`, `#[verifier::external_body]`, `kani::assume(false)` ekleyen her adayı reddeder.
   - **Test A (`kani::cover!` Erişilebilirlik):** Her `kani::assume(...)` sonrası fonksiyonun ana yürütme yollarına gerçekten ulaşılabildiği makine-onaylı kanıtlanır.
   - **Test B (Otomatik Mutasyon Öldürme Testi):** Hedef fonksiyona 1 yapay hata enjekte edilir; üretilen harness bu yapay hatayı **FAIL** ederek yakalayamıyorsa totolojiktir ve otomatik çöpe atılır.

---

## 4. 90 Günlük Sıfır-Fantezi İcra ve San Francisco Planı

- **Gün 1–7 (`Kani` Çekirdeği & Kalibrasyon — Sıfır Canlı PR Yasağı):**
  - `rustup`, `kani`, `miri`, `verus`, `z3` ve yerel MLX model katmanını MacBook'a kur.
  - Modül 1–5'in Kani hattını + Anti-Vacuous/Mutasyon kapısını yaz.
  - `verify-rust-std` üzerinde **daha önce merge edilmiş 20 gerçek PR** üzerinde motoru yerel olarak kalibre et (ilk 10 gün canlı repoya PR açmak yasak!).
- **Gün 8–45 (Çift Hatlı Aksansız Dünya Kanıtı):**
  - **Hat 1 (Garanti/Otomatik Arena):** `Verus` Z3 profiler + alt-hedef parçalayıcıyı **`VeruSAGE-Bench` (`tasks-no-lemma`, 849 görev)** üzerine bağla → ham GPT/Claude taban çizgisini geçen başarı + **5x–10x daha düşük \$/ispat Pareto rekoru** (tekrarlanabilir açık CLI).
  - **Hat 2 (AWS / Rust Foundation Prestiji + Ödül Şansı):** `model-checking/verify-rust-std` üzerinde mutasyon-testli, temiz **3–8 gerçek Kani PR'ı** merge ettir (ve mümkün olan açık \$10K+ challenge'lara saldır).
- **Gün 46–65 (İlk Nakit — 0 Telefon, "PR-First" Asenkron Gelir):**
  - **Show HN + r/rust + X** yayını (2.000+ yıldız hedefi; terminalde 15 sn canlı ispat + maliyet grafiği).
  - İyi fonlanmış açık kaynak Rust altyapı/veritabanı/kripto/AI-infra projelerinin en kritik `unsafe` modülüne **çalışan, mutasyon-testli Kani/Verus PR'ını bedava aç** → \$1.500–\$3.000 sabit ücretli asenkron CI "Proof Gate" kurulumu teklif et (2 ekip = \$3K–\$6K ilk öz-sermaye, 0 telefon satışı).
- **Gün 66–90 (San Francisco'ya Fırlatma — 3 Paralel Kapı):**
  1. **Emergent Ventures (\$10K–\$30K):** Türkiye'ye %100 açık. *(Sert kural: Başvuruyu kesinlikle LLM'e yazdırma — kendi sade, dürüst B1 İngilizcenle yaz; asıl işi GitHub + benchmark linklerin yapsın.)*
  2. **Thiel Fellowship (\$250K Hissesiz — <=22 yaş ise):** Uluslararası/Türkiye'ye açık.
  3. **Y Combinator (\$500K + Vize Sponsorluğu):** 10 dakikalık mülakatta 2 cümlelik net rakamlar + 15 saniyelik canlı Kani/Verus ispat demosu + merge edilmiş Rust stdlib PR'ları + `VeruSAGE-Bench` Pareto liderliği + ilk PR-First gelir/LOI'ler.

### Faz 2 → 2100 Genişleme Yolu (Tohum Yatırım Sonrası)
1. **AI Kodlama Ajanı Zorunlu "Proof Gate" (GitHub Action + MCP):** Claude Code, Codex ve Devin'in ürettiği kritik Rust PR'larını otomatik kanıtlayıp onaylayan merge kapısı.
2. **Ek Modüller:** `DARPA TRACTOR` C→Doğrulanmış Rust göç modülü, Ethereum Foundation hibeleri için `hax → Lean 4` katmanı ve dağıtık sistemler için kullanıcı-uzayı DST (`madsim`/`turmoil` → otomatik Verus invaryant sentezi).
3. **2100 Misyonu:** İnsanlığın tüm otonom altyapısı (OS, enerji, finans, robotik, uzay) için evrensel **Kanıt-Taşıyan Derleme ve Doğrulama Çekirdeği**.
