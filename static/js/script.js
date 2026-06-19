/**
 * Mobile App Risk Analyzer - Interactive JavaScript
 * Handles file upload, analysis, and results display
 */

// DOM Elements
const uploadArea = document.getElementById('uploadArea');
const fileInput = document.getElementById('fileInput');
const browseBtn = document.getElementById('browseBtn');
const uploadCard = document.getElementById('uploadCard');
const fileSelected = document.getElementById('fileSelected');
const fileName = document.getElementById('fileName');
const fileSize = document.getElementById('fileSize');
const changeBtn = document.getElementById('changeBtn');
const analyzeBtn = document.getElementById('analyzeBtn');
const loading = document.getElementById('loading');
const resultsSection = document.getElementById('resultsSection');
const newAnalysisBtn = document.getElementById('newAnalysisBtn');

let selectedFile = null;

// Initialize event listeners
document.addEventListener('DOMContentLoaded', function() {
    initializeEventListeners();
});

function initializeEventListeners() {
    // Browse button click
    browseBtn.addEventListener('click', (e) => {
        // Prevent the click from bubbling up to the uploadArea,
        // which would trigger a second fileInput.click()
        e.stopPropagation();
        fileInput.click();
    });
    
    // Upload area click
    uploadArea.addEventListener('click', () => fileInput.click());
    
    // File input change
    fileInput.addEventListener('change', handleFileSelect);
    
    // Drag and drop events
    uploadArea.addEventListener('dragover', handleDragOver);
    uploadArea.addEventListener('dragleave', handleDragLeave);
    uploadArea.addEventListener('drop', handleDrop);
    
    // Change file button
    if (changeBtn) {
        changeBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            fileInput.click();
        });
    }
    
    // Analyze button
    if (analyzeBtn) {
        analyzeBtn.addEventListener('click', analyzeFile);
    }
    
    // New analysis button
    if (newAnalysisBtn) {
        newAnalysisBtn.addEventListener('click', resetAnalysis);
    }
}

// Drag and drop handlers
function handleDragOver(e) {
    e.preventDefault();
    e.stopPropagation();
    uploadArea.classList.add('dragover');
}

function handleDragLeave(e) {
    e.preventDefault();
    e.stopPropagation();
    uploadArea.classList.remove('dragover');
}

function handleDrop(e) {
    e.preventDefault();
    e.stopPropagation();
    uploadArea.classList.remove('dragover');
    
    const files = e.dataTransfer.files;
    if (files.length > 0) {
        const file = files[0];
        if (file.name.endsWith('.apk')) {
            selectedFile = file;
            displaySelectedFile(file);
        } else {
            showNotification('Please select an APK file', 'error');
        }
    }
}

// File selection handler
function handleFileSelect(e) {
    const file = e.target.files[0];
    if (file) {
        if (file.name.endsWith('.apk')) {
            selectedFile = file;
            displaySelectedFile(file);
        } else {
            showNotification('Please select an APK file', 'error');
        }
    }
}

// Display selected file information
function displaySelectedFile(file) {
    const sizeInMB = (file.size / (1024 * 1024)).toFixed(2);
    fileName.textContent = file.name;
    fileSize.textContent = `${sizeInMB} MB`;
    
    // Hide upload area, show file details
    uploadArea.style.display = 'none';
    fileSelected.style.display = 'block';
}

// Analyze the selected file
async function analyzeFile() {
    if (!selectedFile) {
        showNotification('Please select a file first', 'error');
        return;
    }
    
    // Show loading state
    uploadCard.style.display = 'none';
    loading.style.display = 'block';
    
    // Prepare form data
    const formData = new FormData();
    formData.append('apk_file', selectedFile);
    
    try {
        // Send to server
        const response = await fetch('/analyze', {
            method: 'POST',
            body: formData
        });
        
        const result = await response.json();
        
        if (response.ok) {
            // Display results
            displayResults(result);
        } else {
            throw new Error(result.error || 'Analysis failed');
        }
    } catch (error) {
        console.error('Analysis error:', error);
        showNotification(`Error: ${error.message}`, 'error');
        // Reset to upload state - restore the file selected view
        loading.style.display = 'none';
        uploadCard.style.display = 'block';
        // Make sure the file selected section is still visible
        if (selectedFile) {
            fileSelected.style.display = 'block';
            uploadArea.style.display = 'none';
        } else {
            fileSelected.style.display = 'none';
            uploadArea.style.display = 'block';
        }
    }
}

// Display analysis results
function displayResults(result) {
    // Hide loading
    loading.style.display = 'none';
    
    // Show results section
    resultsSection.style.display = 'block';
    
    // Scroll to results
    resultsSection.scrollIntoView({ behavior: 'smooth' });
    
    // Set risk level
    const riskDisplay = document.getElementById('riskDisplay');
    const riskLevel = result.risk_level || 'unknown';
    riskDisplay.className = 'risk-display ' + riskLevel;
    
    // Update risk level text
    const riskLevelText = riskLevel.charAt(0).toUpperCase() + riskLevel.slice(1) + ' Risk';
    document.getElementById('riskLevel').textContent = riskLevelText;
    
    // Update risk message
    document.getElementById('riskMessage').textContent = result.message || 'Analysis complete';
    
    // Update risk icon
    updateRiskIcon(riskLevel);
    
    // Update risk score
    const riskScore = result.risk_score || 0;
    document.getElementById('riskScore').textContent = riskScore;
    document.getElementById('scoreFill').style.width = riskScore + '%';

    // Show ML malicious probability if provided by backend
    const mlConfidence = document.getElementById('mlConfidence');
    const mlProbSpan = document.getElementById('mlProb');
    if (typeof result.ml_malicious_probability === 'number') {
        const pct = Math.round(result.ml_malicious_probability * 100);
        mlProbSpan.textContent = pct;
        mlConfidence.style.display = 'block';
    } else {
        mlConfidence.style.display = 'none';
    }
    
    // Update app info
    document.getElementById('appName').textContent = result.app_name || 'Unknown';
    document.getElementById('packageName').textContent = result.package_name || 'Unknown';
    document.getElementById('appVersion').textContent = result.version || 'Unknown';
    document.getElementById('permissionCount').textContent = result.permission_count || 0;
    
    // Display permissions
    displayPermissions(result);
    
    // Display recommendations
    displayRecommendations(result.details?.recommendations || []);
}

// Update risk icon based on level
function updateRiskIcon(riskLevel) {
    const riskIcon = document.getElementById('riskIcon');
    
    let iconSVG = '';
    if (riskLevel === 'low') {
        iconSVG = `
            <circle cx="12" cy="12" r="10" stroke="white" stroke-width="2" fill="none"/>
            <path d="M8 12L11 15L16 10" stroke="white" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>
        `;
    } else if (riskLevel === 'medium') {
        iconSVG = `
            <path d="M12 2L2 22H22L12 2Z" stroke="white" stroke-width="2" fill="none"/>
            <path d="M12 9V13" stroke="white" stroke-width="2.5" stroke-linecap="round"/>
            <circle cx="12" cy="17" r="1" fill="white"/>
        `;
    } else if (riskLevel === 'high') {
        iconSVG = `
            <circle cx="12" cy="12" r="10" stroke="white" stroke-width="2" fill="none"/>
            <path d="M15 9L9 15M9 9L15 15" stroke="white" stroke-width="2.5" stroke-linecap="round"/>
        `;
    }
    
    riskIcon.innerHTML = iconSVG;
}

// Display permissions by category
function displayPermissions(result) {
    const details = result.details || {};
    
    // Dangerous permissions
    const dangerousPerms = details.dangerous_permissions || [];
    const dangerousSection = document.getElementById('dangerousSection');
    const dangerousList = document.getElementById('dangerousList');
    const dangerousCount = document.getElementById('dangerousCount');
    
    if (dangerousPerms.length > 0) {
        dangerousSection.style.display = 'block';
        dangerousCount.textContent = dangerousPerms.length;
        dangerousList.innerHTML = dangerousPerms.map(perm => `
            <div class="permission-item dangerous">
                <h6>${perm.name}</h6>
                <p>${perm.description}</p>
            </div>
        `).join('');
    } else {
        dangerousSection.style.display = 'none';
    }
    
    // Moderate permissions
    const moderatePerms = details.moderate_permissions || [];
    const moderateSection = document.getElementById('moderateSection');
    const moderateList = document.getElementById('moderateList');
    const moderateCount = document.getElementById('moderateCount');
    
    if (moderatePerms.length > 0) {
        moderateSection.style.display = 'block';
        moderateCount.textContent = moderatePerms.length;
        moderateList.innerHTML = moderatePerms.map(perm => `
            <div class="permission-item moderate">
                <h6>${perm.name}</h6>
                <p>${perm.description}</p>
            </div>
        `).join('');
    } else {
        moderateSection.style.display = 'none';
    }
    
    // Safe permissions
    const safePerms = details.safe_permissions || [];
    const safeSection = document.getElementById('safeSection');
    const safeList = document.getElementById('safeList');
    const safeCount = document.getElementById('safeCount');
    
    if (safePerms.length > 0) {
        safeSection.style.display = 'block';
        safeCount.textContent = safePerms.length;
        safeList.innerHTML = safePerms.map(perm => `
            <div class="permission-item safe">
                <h6>${perm.name}</h6>
                <p>${perm.description}</p>
            </div>
        `).join('');
    } else {
        safeSection.style.display = 'none';
    }
}

// Display recommendations
function displayRecommendations(recommendations) {
    const recommendationList = document.getElementById('recommendationList');
    
    if (recommendations && recommendations.length > 0) {
        recommendationList.innerHTML = recommendations.map(rec => `
            <li>${rec}</li>
        `).join('');
        document.getElementById('recommendationsSection').style.display = 'block';
    } else {
        document.getElementById('recommendationsSection').style.display = 'none';
    }
}

// Reset to upload state
function resetToUpload() {
    loading.style.display = 'none';
    uploadCard.style.display = 'block';
    fileSelected.style.display = 'none';
    uploadArea.style.display = 'block';
    selectedFile = null;
    fileInput.value = '';
}

// Reset analysis
function resetAnalysis() {
    resultsSection.style.display = 'none';
    resetToUpload();
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// Show notification with toast
function showNotification(message, type) {
    // Create notification element
    const notification = document.createElement('div');
    notification.className = `notification ${type}`;
    notification.innerHTML = `
        <div class="notification-content">
            <span class="notification-icon">${type === 'error' ? '⚠️' : 'ℹ️'}</span>
            <span class="notification-message">${message}</span>
        </div>
    `;
    
    // Add to body
    document.body.appendChild(notification);
    
    // Show notification
    setTimeout(() => notification.classList.add('show'), 100);
    
    // Remove after 5 seconds
    setTimeout(() => {
        notification.classList.remove('show');
        setTimeout(() => notification.remove(), 300);
    }, 5000);
}

// Add smooth scroll behavior
document.querySelectorAll('a[href^="#"]').forEach(anchor => {
    anchor.addEventListener('click', function (e) {
        e.preventDefault();
        const target = document.querySelector(this.getAttribute('href'));
        if (target) {
            target.scrollIntoView({ behavior: 'smooth' });
        }
    });
});
