/**
 * Client-side interactivity for Software Supply Chain Attack Detection System
 * - Prevent bfcache restoring protected pages after logout (Back button)
 * - Mobile sidebar toggle
 * - Drag-and-drop file upload feedback
 * - Scan loading spinner state
 * - Results table risk filter & search
 */

window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
        window.location.reload();
    }
});

document.addEventListener("DOMContentLoaded", () => {
    // 1. Mobile Sidebar Toggle
    const sidebar = document.getElementById("cyberSidebar");
    const toggleBtn = document.getElementById("sidebarToggle");
    if (sidebar && toggleBtn) {
        toggleBtn.addEventListener("click", () => {
            sidebar.classList.toggle("open");
        });
    }

    // 2. Upload Dropzone Handling
    const dropzone = document.getElementById("uploadDropzone");
    const fileInput = document.getElementById("dependency_file");
    const fileLabel = document.getElementById("selectedFileName");

    if (dropzone && fileInput) {
        dropzone.addEventListener("click", () => fileInput.click());

        fileInput.addEventListener("change", () => {
            if (fileInput.files && fileInput.files.length > 0 && fileLabel) {
                const file = fileInput.files[0];
                fileLabel.textContent = `Selected: ${file.name} (${(file.size / 1024).toFixed(2)} KB)`;
                fileLabel.classList.remove("text-muted");
                fileLabel.classList.add("text-info", "fw-semibold");
            }
        });

        dropzone.addEventListener("dragover", (e) => {
            e.preventDefault();
            dropzone.classList.add("dragover");
        });

        dropzone.addEventListener("dragleave", () => {
            dropzone.classList.remove("dragover");
        });

        dropzone.addEventListener("drop", (e) => {
            e.preventDefault();
            dropzone.classList.remove("dragover");
            if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                fileInput.files = e.dataTransfer.files;
                fileInput.dispatchEvent(new Event("change"));
            }
        });
    }

    // 3. Scan Confirmation Loading Indicator
    const scanForm = document.getElementById("confirmScanForm");
    const scanBtn = document.getElementById("confirmScanBtn");
    if (scanForm && scanBtn) {
        scanForm.addEventListener("submit", () => {
            scanBtn.disabled = true;
            scanBtn.innerHTML =
                '<span class="spinner-border spinner-border-sm me-2" role="status"></span>Scanning Dependencies & Checking Advisories...';
        });
    }

    // 4. Results Table Filter & Search
    const searchInput = document.getElementById("resultSearch");
    const riskFilter = document.getElementById("riskFilter");
    const resultsTable = document.getElementById("resultsTable");

    if (resultsTable && (searchInput || riskFilter)) {
        const rows = resultsTable.querySelectorAll("tbody tr.result-row");
        const applyFilters = () => {
            const term = (searchInput ? searchInput.value : "").trim().toLowerCase();
            const risk = riskFilter ? riskFilter.value : "ALL";

            rows.forEach((row) => {
                const pkg = (row.dataset.package || "").toLowerCase();
                const rowRisk = row.dataset.risk || "";
                const matchesSearch = !term || pkg.includes(term);
                const matchesRisk = risk === "ALL" || rowRisk === risk;
                row.style.display = matchesSearch && matchesRisk ? "" : "none";
            });
        };

        if (searchInput) searchInput.addEventListener("input", applyFilters);
        if (riskFilter) riskFilter.addEventListener("change", applyFilters);
    }
});
