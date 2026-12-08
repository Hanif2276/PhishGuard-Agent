
/* =====================================
   PHISHGUARD AGENT
   TAHAP 5 - URL ANALYZER & RULE ENGINE
===================================== */

// Mengambil elemen HTML
const scanForm = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const scanButton = document.getElementById("scanButton");

const resultCard = document.getElementById("resultCard");
const resultMessage = document.getElementById("resultMessage");
const resultDetails = document.getElementById("resultDetails");


// =====================================
// 1. DATA REFERENSI PHISHING
// =====================================

// Isi daftar ini hanya dengan URL yang sudah diverifikasi
// dari sumber referensi tepercaya.
// Untuk saat ini daftar masih kosong.
const KNOWN_PHISHING_URLS = [];


// =====================================
// 2. VALIDASI URL
// =====================================

function validateURL(input) {
    let url = input.trim();

    if (url === "") {
        return {
            valid: false,
            message: "Silakan masukkan alamat website terlebih dahulu."
        };
    }

    // Menambahkan HTTPS jika protokol belum ditulis
    if (!/^https?:\/\//i.test(url)) {
        url = "https://" + url;
    }

    try {
        const parsedURL = new URL(url);

        if (
            parsedURL.protocol !== "http:" &&
            parsedURL.protocol !== "https:"
        ) {
            return {
                valid: false,
                message: "Protokol URL tidak diperbolehkan."
            };
        }

        if (
            !parsedURL.hostname ||
            !parsedURL.hostname.includes(".")
        ) {
            return {
                valid: false,
                message: "Nama domain tidak valid."
            };
        }

        return {
            valid: true,
            url: parsedURL.href,
            hostname: parsedURL.hostname
        };

    } catch (error) {
        return {
            valid: false,
            message: "Format URL tidak valid. Periksa kembali alamat website."
        };
    }
}


// =====================================
// 3. FUNGSI MEMERIKSA ALAMAT IP
// =====================================

function isIPv4(hostname) {
    const parts = hostname.split(".");

    if (parts.length !== 4) {
        return false;
    }

    return parts.every(function(part) {
        return /^\d+$/.test(part) &&
            Number(part) >= 0 &&
            Number(part) <= 255;
    });
}


// =====================================
// 4. URL ANALYZER
// =====================================

function analyzeURL(url) {
    const parsedURL = new URL(url);
    const hostname = parsedURL.hostname;

    const ipAddress = isIPv4(hostname);

    // R-02 checks the URL text because URL parsing separates user info.
    const containsAtSymbol = url.includes("@");

    // Memeriksa panjang URL
    const longURL = url.length > 100;

    // Menghitung perkiraan jumlah subdomain
    let subdomainCount = 0;

    if (!ipAddress) {
        const domainParts = hostname.split(".");
        subdomainCount = Math.max(0, domainParts.length - 2);
    }

    const unusualSubdomain = subdomainCount > 3;

    // Memeriksa protokol
    const usesHTTPS = parsedURL.protocol === "https:";

    return {
        hostname: hostname,
        ipAddress: ipAddress,
        containsAtSymbol: containsAtSymbol,
        longURL: longURL,
        subdomainCount: subdomainCount,
        unusualSubdomain: unusualSubdomain,
        usesHTTPS: usesHTTPS
    };
}


// =====================================
// 5. RULE-BASED DETECTION
// =====================================

function evaluateRules(url, analysis) {
    let score = 0;
    const reasons = [];

    // R-05: Pencocokan URL dengan referensi phishing
    const isKnownPhishing = KNOWN_PHISHING_URLS.some(function(item) {
        try {
            return new URL(item).href === url;
        } catch (error) {
            return false;
        }
    });

    // Jika cocok dengan referensi terverifikasi
    if (isKnownPhishing) {
        return {
            category: "Terindikasi Phishing",
            score: 100,
            referenceStatus: "Cocok dengan referensi phishing terverifikasi.",
            reasons: [
                "URL cocok dengan daftar referensi phishing yang telah diverifikasi."
            ]
        };
    }

    // R-01: URL menggunakan alamat IP sebagai host
    if (analysis.ipAddress) {
        score += 2;
        reasons.push(
            "R-01: Website menggunakan alamat IP langsung sebagai host."
        );
    }

    // R-02: URL menggunakan simbol @ pada bagian informasi login
    if (analysis.containsAtSymbol) {
        score += 2;
        reasons.push(
            "R-02: URL mengandung informasi login atau simbol @ pada bagian alamat."
        );
    }

    // R-03: URL memiliki panjang tidak biasa
    if (analysis.longURL) {
        score += 1;
        reasons.push(
            "R-03: Panjang URL lebih dari 100 karakter."
        );
    }

    // R-04: Subdomain tidak lazim
    if (analysis.unusualSubdomain) {
        score += 1;
        reasons.push(
            "R-04: URL memiliki lebih dari 3 subdomain."
        );
    }

    // R-06: Informasi protokol HTTPS
    if (!analysis.usesHTTPS) {
        score += 1;
        reasons.push(
            "R-06: URL menggunakan HTTP, bukan HTTPS. Ini hanya indikator tambahan."
        );
    } else {
        reasons.push(
            "R-06: URL menggunakan HTTPS. Namun, HTTPS tidak menjamin website tepercaya."
        );
    }

    // Menentukan kategori berdasarkan gabungan indikator
    let category;

    if (score >= 3) {
        category = "Mencurigakan";
    } else {
        category = "Tidak Ditemukan Indikasi Phishing";
    }

    if (reasons.length === 0) {
        reasons.push("Tidak ditemukan karakteristik yang diperiksa.");
    }

    return {
        category: category,
        score: score,
        referenceStatus: KNOWN_PHISHING_URLS.length === 0
            ? "Daftar referensi terverifikasi belum tersedia; kecocokan belum dapat dipastikan."
            : "Tidak cocok dengan daftar referensi phishing terverifikasi.",
        reasons: reasons
    };
}


// =====================================
// 6. SARAN TINDAKAN
// =====================================

function getRecommendation(category) {
    if (category === "Terindikasi Phishing") {
        return "Hindari membuka tautan dan jangan memasukkan kata sandi atau informasi pribadi. Verifikasi melalui kanal resmi.";
    }

    if (category === "Mencurigakan") {
        return "Periksa kembali nama domain dan sumber tautan. Jangan memasukkan data pribadi sebelum memastikan keasliannya.";
    }

    return "Tidak ditemukan indikasi berdasarkan aturan yang tersedia. Tetap periksa alamat domain dan pastikan sumber website tepercaya.";
}


// =====================================
// 7. MENAMPILKAN HASIL
// =====================================

function displayResult(title, message, details) {
    resultCard.style.display = "block";

    resultMessage.textContent = title + " - " + message;

    resultDetails.replaceChildren();

    details.forEach(function(detail) {
        const paragraph = document.createElement("p");
        paragraph.textContent = detail;
        resultDetails.appendChild(paragraph);
    });

    document.getElementById("hasil").scrollIntoView({
        behavior: "smooth"
    });
}


// =====================================
// 8. PROSES UTAMA PEMERIKSAAN URL
// =====================================

// Let the application show its own empty-input message in the result section.
scanForm.noValidate = true;

scanForm.addEventListener("submit", function(event) {
    event.preventDefault();

    const startedAt = performance.now();
    const input = urlInput.value;

    try {
        const validation = validateURL(input);

        if (!validation.valid) {
            const responseTime = (performance.now() - startedAt).toFixed(2);

            displayResult(
                "Input Tidak Valid",
                validation.message,
                [
                    "Domain: Tidak tersedia",
                    "URL: " + (input.trim() || "(kosong)"),
                    "Skor indikator: Tidak dihitung",
                    "Waktu respons: " + responseTime + " ms",
                    "Status referensi phishing: Tidak diperiksa karena URL tidak valid.",
                    "Alasan: " + validation.message,
                    "Saran: Masukkan URL dengan domain yang valid, misalnya https://example.com."
                ]
            );

            return;
        }

        const analysis = analyzeURL(validation.url);
        const result = evaluateRules(validation.url, analysis);
        const responseTime = (performance.now() - startedAt).toFixed(2);

        const details = [
            "Domain: " + analysis.hostname,
            "URL: " + validation.url,
            "Skor indikator: " + result.score,
            "Waktu respons: " + responseTime + " ms",
            "Status referensi phishing: " + result.referenceStatus,
            "",
            "Alasan pemeriksaan:"
        ];

        result.reasons.forEach(function(reason) {
            details.push("- " + reason);
        });

        details.push("");
        details.push(
            "Saran: " + getRecommendation(result.category)
        );
        details.push(
            "Catatan: Hasil ini merupakan pemeriksaan awal, bukan jaminan keamanan website."
        );

        displayResult(
            result.category,
            "Pemeriksaan URL selesai.",
            details
        );

        console.log("Hasil Analisis:", analysis);
        console.log("Hasil Rule-Based Detection:", result);
    } catch (error) {
        const responseTime = (performance.now() - startedAt).toFixed(2);
        console.error("Kesalahan saat memeriksa URL:", error);

        displayResult(
            "Pemeriksaan Gagal",
            "Terjadi kesalahan saat memproses URL. Silakan coba lagi.",
            [
                "URL: " + (input.trim() || "(kosong)"),
                "Waktu respons: " + responseTime + " ms",
                "Status referensi phishing: Tidak dapat diperiksa.",
                "Saran: Periksa kembali alamat URL dan coba lagi."
            ]
        );
    }
});


// =====================================
// 9. INFORMASI SISTEM
// =====================================

console.log("=================================");
console.log("PHISHGUARD AGENT");
console.log("URL Analyzer aktif.");
console.log("Rule-Based Detection aktif.");
console.log("Sistem siap digunakan.");
console.log("=================================");
