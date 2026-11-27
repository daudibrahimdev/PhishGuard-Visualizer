# Catatan Kesiapan Program & Algoritma PhishGuard

## 1. Kesiapan Program (Teori, Teknologi, dan Algoritma)

Secara teori dan implementasi:

* **Teknologi Sudah Ada & Valid:** Menggunakan standar resmi Chrome Extension Manifest V3 (MV3), Vanilla JavaScript (ES6+), Web APIs (`MutationObserver`, `Notification`, `webNavigation`, `downloads`, `storage`), dan arsitektur eksekusi 100% *client-side* tanpa dependensi/bundler eksternal.
* **Algoritma Sudah Siap Digunakan:** Seluruh fungsi matematika, parsing domain, normalisasi karakter, penghitungan jarak string, hingga inferensi model Machine Learning yang dikompilasi ke JavaScript murni sudah tertanam penuh dan siap mengevaluasi input secara instan di browser.
* **Status Kesiapan Pakai Ekstensi:** Fondasi, background service worker (Phase 3), API interceptor (Phase 4), model ML & utilitas (Phase 2), serta antarmuka popup (Phase 5) sudah utuh dan valid. Namun, untuk integrasi *end-to-end* di halaman web secara otomatis, script `content/content_isolated.js` saat ini masih berfungsi sebagai jembatan dasar (bridge notifikasi), sehingga orchestrator DOM & pemanggil overlay penuhnya belum dihubungkan 100% di file tersebut.

---

## 2. Algoritma yang Digunakan

1. **Random Forest Classifier Inference (Machine Learning):**
   * Pohon keputusan ensemble (50 decision trees) hasil konversi dari Python (`m2cgen`) berbasis dataset PhiUSIIL (UCI ID 967). Menghasilkan probabilitas klasifikasi (*phishing probability*) melalui kalkulasi *vector addition* dan *scaling* dari 17 fitur numerik URL.

2. **Levenshtein Distance (Dynamic Programming):**
   * Mengukur jarak edit minimum (penyisipan, penghapusan, atau substitusi karakter) antara domain yang dikunjungi dengan domain resmi untuk mendeteksi *typosquatting*.

3. **Normalized String Similarity Ratio:**
   * Formula normalisasi jarak Levenshtein:
     $$\text{Similarity} = 1 - \frac{\text{LevenshteinDistance}(s_1, s_2)}{\max(\text{len}(s_1), \text{len}(s_2))}$$
   * Digunakan dengan threshold $\ge 0.85$ guna mencegah *false positive* pada domain pendek.

4. **Shannon Entropy Formula:**
   * Formula teori informasi:
     $$H(X) = -\sum p(x_i) \log_2 p(x_i)$$
   * Digunakan untuk mengukur keacakan distribusi karakter (*randomness*) pada string URL dan hostname (mendeteksi domain hasil DGA/Domain Generation Algorithm atau URL terenkripsi acak).

5. **eTLD+1 Parsing & Suffix Tree / Set Lookup Algorithm:**
   * Algoritma ekstraksi *registrable domain* berbasis *lookahead rule-matching* untuk multi-part ccTLD (`.co.id`, `.ac.id`, `.co.uk`, dll.) guna membedakan subdomain, nama brand, dan ekstensi domain.

6. **Homograph & Punycode Normalization Algorithm:**
   * Deteksi awalan `xn--` (IDN Homograph) serta pemetaan substitusi visual (*lookalike character replacement*: misal `0` $\rightarrow$ `o`, `1`/`l` $\rightarrow$ `i`, `vv` $\rightarrow$ `w`, `rn` $\rightarrow$ `m`, `@` $\rightarrow$ `a`) sebelum string dikomparasi.

7. **Hash Set Lookup ($O(1)$ Time Complexity):**
   * Pencocokan instan domain terhadap whitelist, blacklist, TLD berbahaya, dan ekstensi file berisiko tinggi.

8. **Stateful Cross-Feature Correlation & Event Heuristics:**
   * Algoritma korelasi state berbasis tab registry (`Map`/`Session Storage`) untuk menghubungkan riwayat ancaman halaman dengan event download (Rule A & B: Drive-by download & HTML Smuggling detection) dan navigasi redirect tak terduga.
