/**
 * PhishGuard Visualizer — Bilingual Dictionary (ID / EN)
 * Supports both Presentation Mode (non-technical) and Dev Deep-Dive Mode.
 */

export const I18N = {
  id: {
    brandTitle: 'PhishGuard',
    brandSub: 'Visualizer',
    tabs: {
      architecture: 'Arsitektur MV3',
      pipeline: 'Simulator Pipeline',
      ml_forest: 'ML Forest (50 Pohon)',
      algo_lab: 'Lab Algoritma'
    },
    modes: {
      presentation: 'Presentasi',
      dev: 'Dev Deep-Dive'
    },
    common: {
      inspectCode: 'Lihat Kode Asli',
      close: 'Tutup',
      ready: 'Siap dieksplorasi',
      treesLoaded: '50 Pohon ML Terhubung',
      phaseNote: 'Fondasi Phase 1 aktif — Modul interaktif siap diisi pada Phase berikutnya.'
    },
    views: {
      architecture: {
        title: 'Arsitektur Chrome Extension MV3 & Alur Eksekusi',
        subtitlePres: 'Pahami bagaimana PhishGuard bekerja di balik layar saat pengguna membuka sebuah situs web, tanpa istilah teknis yang rumit.',
        subtitleDev: 'Eksplorasi komunikasi runtime antar MAIN world, ISOLATED world, Service Worker, dan Popup beserta kontrak pesan JSON.'
      },
      pipeline: {
        title: 'Simulator Pipeline Deteksi Multi-Lapis',
        subtitlePres: 'Uji coba langsung bagaimana PhishGuard menyaring URL dari daftar aman hingga kecerdasan buatan secara bertahap.',
        subtitleDev: 'Evaluasi real-time 6 tahap: O(1) lookup, eTLD+1, Levenshtein >= 0.85, 17-fitur PhiUSIIL, dan inferensi score(input).'
      },
      ml_forest: {
        title: 'Eksplorasi Random Forest (50 Pohon, 17 Fitur)',
        subtitlePres: 'Lihat bagaimana 50 "juri" pohon keputusan memberikan suara untuk menentukan apakah sebuah URL aman atau phishing.',
        subtitleDev: 'Inspeksi graf AST var0..var49 dari core/ml_model.js, jalur threshold aktif, dan distribusi voting × 0.02.'
      },
      algo_lab: {
        title: 'Laboratorium Matematika & String',
        subtitlePres: 'Simulasi interaktif untuk memahami cara sistem mendeteksi domain tiruan, huruf acak, dan karakter pengecoh.',
        subtitleDev: 'Matriks Dynamic Programming Levenshtein, kalkulasi Shannon Entropy H(X), normalizer Punycode, dan parser eTLD+1.'
      }
    }
  },
  en: {
    brandTitle: 'PhishGuard',
    brandSub: 'Visualizer',
    tabs: {
      architecture: 'MV3 Architecture',
      pipeline: 'Pipeline Simulator',
      ml_forest: 'ML Forest (50 Trees)',
      algo_lab: 'Algorithm Lab'
    },
    modes: {
      presentation: 'Presentation',
      dev: 'Dev Deep-Dive'
    },
    common: {
      inspectCode: 'Inspect Source Code',
      close: 'Close',
      ready: 'Ready to explore',
      treesLoaded: '50 ML Trees Connected',
      phaseNote: 'Phase 1 foundation active — Interactive modules will be populated in subsequent phases.'
    },
    views: {
      architecture: {
        title: 'Chrome Extension MV3 Architecture & Lifecycle',
        subtitlePres: 'Understand how PhishGuard protects the browser step-by-step when a user opens a webpage, explained clearly for reports.',
        subtitleDev: 'Explore runtime message passing across MAIN world, ISOLATED world, Service Worker, and Popup with exact JSON contracts.'
      },
      pipeline: {
        title: 'Multi-Layer Detection Pipeline Simulator',
        subtitlePres: 'Test any URL live and watch how PhishGuard filters threats from trusted lists up to Machine Learning.',
        subtitleDev: 'Real-time 6-stage evaluation: O(1) lookup, eTLD+1, Levenshtein >= 0.85, 17 PhiUSIIL features, and score(input) inference.'
      },
      ml_forest: {
        title: 'Random Forest Explorer (50 Trees, 17 Features)',
        subtitlePres: 'See how 50 independent decision trees vote together to decide whether a URL is safe or phishing.',
        subtitleDev: 'Inspect var0..var49 AST graphs from core/ml_model.js, active threshold paths, and ensemble voting × 0.02.'
      },
      algo_lab: {
        title: 'Math & String Algorithm Lab',
        subtitlePres: 'Interactive playground demonstrating how PhishGuard catches lookalike domains, random strings, and visual spoofing.',
        subtitleDev: '2D Levenshtein DP matrix, Shannon Entropy H(X) breakdown, Punycode/Homograph normalizer, and eTLD+1 parser.'
      }
    }
  }
};
