document.addEventListener('DOMContentLoaded', () => {
    // --- Navigation ---
    const navItems = document.querySelectorAll('.nav-item');
    const views = document.querySelectorAll('.view');
    const newScanBtn = document.getElementById('newScanBtn');

    function switchView(viewId) {
        views.forEach(v => v.classList.remove('active'));
        navItems.forEach(n => n.classList.remove('active'));

        const targetView = document.getElementById(`${viewId}View`);
        const targetNav = document.querySelector(`[data-view="${viewId}"]`);

        if (targetView) targetView.classList.add('active');
        if (targetNav) targetNav.classList.add('active');
    }

    navItems.forEach(item => {
        item.addEventListener('click', () => {
            switchView(item.dataset.view);
        });
    });

    newScanBtn.addEventListener('click', () => {
        switchView('scanner');
    });

    // --- Scanner Logic ---
    const startScanBtn = document.getElementById('startScanBtn');
    const apiUrlInput = document.getElementById('apiUrlInput');
    const methodSelect = document.getElementById('methodSelect');
    const scanTerminal = document.getElementById('scanTerminal');
    const findingsList = document.getElementById('findingsList');
    const findingCount = document.getElementById('findingCount');
    const globalLoader = document.getElementById('globalLoader');

    let currentFindings = [];

    async function runAudit() {
        const url = apiUrlInput.value.trim();
        const method = methodSelect.value;

        if (!url) {
            logTerminal('ERROR: No target URL specified.', 'error');
            return;
        }

        // Reset UI
        scanTerminal.innerHTML = '';
        findingsList.innerHTML = '';
        currentFindings = [];
        findingCount.textContent = '0';
        
        logTerminal(`[!] INITIATING SECURITY AUDIT: ${method} ${url}`, 'info');
        logTerminal(`[+] RESOLVING TARGET ARCHITECTURE...`, 'system');
        
        startScanBtn.disabled = true;
        startScanBtn.textContent = 'AUDITING...';

        try {
            const startTime = Date.now();
            
            // Step 1: Connectivity Test
            logTerminal(`[>] TESTING CONNECTIVITY...`, 'system');
            
            const response = await fetch(url, { 
                method: method,
                headers: { 'Accept': 'application/json' }
            }).catch(err => {
                throw new Error(`Connection failed: ${err.message}`);
            });

            const duration = Date.now() - startTime;
            logTerminal(`[+] CONNECTION ESTABLISHED: HTTP ${response.status} (${duration}ms)`, 'success');

            // Step 2: Header Analysis
            logTerminal(`[>] INTERCEPTING RESPONSE HEADERS...`, 'system');
            const headers = Array.from(response.headers.entries());
            
            await sleep(800);
            analyzeHeaders(response.headers);

            // Step 3: Payload Analysis
            logTerminal(`[>] ANALYZING PAYLOAD SCHEMA...`, 'system');
            const data = await response.json();
            await sleep(600);
            analyzePayload(data, response.headers);

            // Step 4: Auth Check
            logTerminal(`[>] PROBING AUTHENTICATION REQUIREMENTS...`, 'system');
            await sleep(1000);
            checkAuthentication(response.status, url);

            // Finalizing
            logTerminal(`[!] AUDIT COMPLETED. ${currentFindings.length} VULNERABILITIES IDENTIFIED.`, currentFindings.length > 0 ? 'warning' : 'success');
            
            if (currentFindings.length === 0) {
                findingsList.innerHTML = `
                    <div class="empty-state">
                        <svg viewBox="0 0 24 24" width="48" height="48" stroke="var(--success)" stroke-width="1" fill="none"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>
                        <p>No critical security risks detected in this endpoint.</p>
                    </div>`;
            } else {
                addDownloadButton();
            }

        } catch (error) {
            logTerminal(`[X] CRITICAL FAILURE: ${error.message}`, 'error');
            addFinding({
                title: 'Audit Interruption',
                severity: 'warning',
                description: 'The audit could not be completed normally. This might be due to CORS restrictions or endpoint downtime.',
                remediation: 'Ensure the endpoint allows cross-origin requests or run the audit from a localized proxy.'
            });
        } finally {
            startScanBtn.disabled = false;
            startScanBtn.textContent = 'INITIALIZE AUDIT';
        }
    }

    function analyzeHeaders(headers) {
        const h = {};
        headers.forEach((v, k) => h[k.toLowerCase()] = v);

        // Security Header Check
        const missing = [];
        if (!h['strict-transport-security']) missing.push('HSTS');
        if (!h['content-security-policy']) missing.push('CSP');
        if (!h['x-content-type-options']) missing.push('X-Content-Type-Options');
        if (!h['x-frame-options']) missing.push('X-Frame-Options');

        if (missing.length > 0) {
            logTerminal(`[!] WARNING: Missing Security Headers: ${missing.join(', ')}`, 'warning');
            addFinding({
                title: 'Missing Security Headers',
                severity: 'warning',
                description: `The following security headers are missing: ${missing.join(', ')}. This can expose the API to various injection and protocol attacks.`,
                remediation: 'Configure the web server to include all recommended OWASP security headers recursively.'
            });
        }

        // Information Leakage
        if (h['server'] || h['x-powered-by']) {
            logTerminal(`[!] INFO: Server Details Leaked: ${h['server'] || h['x-powered-by']}`, 'warning');
            addFinding({
                title: 'Information Disclosure',
                severity: 'info',
                description: 'The "Server" or "X-Powered-By" headers reveal underlying technology stack details.',
                remediation: 'Disable or mask version/server headers to prevent fingerprinting by attackers.'
            });
        }

        // Rate Limiting
        if (!h['x-ratelimit-limit'] && !h['ratelimit-limit']) {
            logTerminal(`[!] WARNING: No Rate Limit Headers Detected.`, 'warning');
            addFinding({
                title: 'Unrestricted Resource Consumption',
                severity: 'warning',
                description: 'No rate limiting headers were found. This endpoint may be vulnerable to denial-of-service (DoS) or brute-force attacks.',
                remediation: 'Implement API rate limiting to protect resources from abuse.'
            });
        }
    }

    function analyzePayload(data, headers) {
        const jsonStr = JSON.stringify(data);
        const sizeKB = (jsonStr.length / 1024).toFixed(2);
        
        logTerminal(`[+] PAYLOAD SIZE: ${sizeKB} KB`, 'system');

        if (sizeKB > 50) {
            logTerminal(`[!] ALERT: Excessive Data Exposure (Large Payload)`, 'warning');
            addFinding({
                title: 'Excessive Data Exposure',
                severity: 'warning',
                description: `The API response is unusually large (${sizeKB} KB). It may be returning more object properties than the client requires.`,
                remediation: 'Implement field filtering and ensure only necessary object properties are serialized and returned.'
            });
        }
    }

    function checkAuthentication(status, url) {
        if (status === 200 || status === 201) {
            logTerminal(`[!] WARNING: Unauthenticated Access Allowed`, 'error');
            addFinding({
                title: 'Open API Endpoint',
                severity: 'critical',
                description: 'This endpoint is accessible without any authentication tokens (Bearer/JWT). Sensitive data may be exposed to the public.',
                remediation: 'Implement mandatory authentication (OAuth 2.0 / API Keys) for all sensitive resource endpoints.'
            });
        }
    }

    function logTerminal(message, type = 'system') {
        const line = document.createElement('div');
        line.className = `terminal-line ${type}`;
        line.textContent = `[${new Date().toLocaleTimeString()}] ${message}`;
        scanTerminal.appendChild(line);
        scanTerminal.scrollTop = scanTerminal.scrollHeight;
    }

    function addFinding(finding) {
        currentFindings.push(finding);
        findingCount.textContent = currentFindings.length;

        const card = document.createElement('div');
        card.className = `finding-card ${finding.severity}`;
        card.innerHTML = `
            <div class="finding-top">
                <span class="finding-title">${finding.title}</span>
                <span class="finding-severity sev-${finding.severity}">${finding.severity}</span>
            </div>
            <div class="finding-desc">${finding.description}</div>
            <div class="finding-remediation">
                <strong>Remediation:</strong> ${finding.remediation}
            </div>
        `;
        findingsList.appendChild(card);
    }

    function addDownloadButton() {
        const btnContainer = document.createElement('div');
        btnContainer.style.padding = '10px 0';
        btnContainer.innerHTML = `<button class="btn btn-primary btn-glow" id="downloadReportBtn" style="width: 100%">DOWNLOAD SECURITY AUDIT REPORT (.TXT)</button>`;
        findingsList.prepend(btnContainer);

        document.getElementById('downloadReportBtn').addEventListener('click', downloadReport);
    }

    function downloadReport() {
        const url = apiUrlInput.value;
        let report = `====================================================\n`;
        report += `APEXSCAN API SECURITY AUDIT REPORT\n`;
        report += `Generated: ${new Date().toLocaleString()}\n`;
        report += `Target: ${url}\n`;
        report += `====================================================\n\n`;
        
        report += `SUMMARY of FINDINGS:\n`;
        report += `Total Vulnerabilities: ${currentFindings.length}\n`;
        const criticals = currentFindings.filter(f => f.severity === 'critical').length;
        report += `Critical Risks: ${criticals}\n\n`;

        report += `DETAILED FINDINGS:\n`;
        currentFindings.forEach((f, i) => {
            report += `${i + 1}. [${f.severity.toUpperCase()}] ${f.title}\n`;
            report += `   Description: ${f.description}\n`;
            report += `   Remediation: ${f.remediation}\n`;
            report += `----------------------------------------------------\n`;
        });

        report += `\nDISCLAIMER: This report is for security assessment purposes only.\n`;

        const blob = new Blob([report], { type: 'text/plain' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = `ApexScan_Report_${new Date().getTime()}.txt`;
        link.click();
    }

    function sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    startScanBtn.addEventListener('click', runAudit);

    // --- Mock Reports ---
    const reportsGrid = document.getElementById('reportsGrid');
    const mockReports = [
        { name: 'Core SaaS API Audit', date: '2026-04-12', risks: 4, score: '82%' },
        { name: 'Identity Provider Security', date: '2026-04-09', risks: 1, score: '94%' },
        { name: 'Public Asset Probe', date: '2026-04-05', risks: 12, score: '45%' }
    ];

    mockReports.forEach(report => {
        const card = document.createElement('div');
        card.className = 'report-card';
        card.innerHTML = `
            <h4>${report.name}</h4>
            <div class="report-row"><span class="label">Date:</span><span>${report.date}</span></div>
            <div class="report-row"><span class="label">Total Risks:</span><span class="${report.risks > 5 ? 'text-red' : ''}">${report.risks}</span></div>
            <div class="report-row"><span class="label">Compliance Score:</span><span>${report.score}</span></div>
            <button class="btn btn-secondary" style="width: 100%; margin-top: 20px;">GENERATE PDF</button>
        `;
        reportsGrid.appendChild(card);
    });

    // Handle global loader
    window.addEventListener('load', () => {
        setTimeout(() => {
            globalLoader.classList.add('hidden');
        }, 1500);
    });
});
