// PhishGuard Pro Content Script - Fixed Version v2
class PhishGuardContent {
  constructor() {
    this.isWarningShown = false;
    this.safeIndicatorShown = false;
    this.setupMessageListener();
    console.log('🛡️ PhishGuard Content Script loaded');
  }

  setupMessageListener() {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      console.log('📨 Content script received message:', message.type);
      
      try {
        switch (message.type) {
          case 'SHOW_THREAT_WARNING':
            this.showThreatWarning(message.url, message.scanResult);
            sendResponse({ success: true });
            break;
          case 'SCAN_RESULT':
            this.handleScanResult(message.result);
            sendResponse({ success: true });
            break;
          default:
            sendResponse({ error: 'Unknown message type' });
        }
      } catch (error) {
        console.error('❌ Content script error:', error);
        sendResponse({ error: error.message });
      }
      return true;
    });
  }

  showThreatWarning(url, scanResult) {
    if (this.isWarningShown) {
      console.log('⚠️ Warning already shown, skipping');
      return;
    }
    
    this.isWarningShown = true;
    console.log('🚨 Showing threat warning for:', url);

    const existing = document.getElementById('phishguard-warning');
    if (existing) existing.remove();

    const warningHtml = `
      <div id="phishguard-warning" style="
        position: fixed;
        top: 0;
        left: 0;
        width: 100vw;
        height: 100vh;
        background: linear-gradient(135deg, #1e1b4b 0%, #312e81 100%);
        z-index: 2147483647;
        display: flex;
        align-items: center;
        justify-content: center;
        font-family: system-ui, -apple-system, sans-serif;
        color: white;
      ">
        <div style="
          background: rgba(255, 255, 255, 0.1);
          backdrop-filter: blur(20px);
          border-radius: 24px;
          padding: 48px;
          max-width: 600px;
          width: 90%;
          text-align: center;
          border: 1px solid rgba(255, 255, 255, 0.2);
          box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
        ">
          <div style="
            width: 120px;
            height: 120px;
            background: #dc2626;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0 auto 32px;
            animation: pulseAnimation 2s infinite;
            font-size: 64px;
          ">
            ⚠️
          </div>
          
          <h1 style="
            font-size: 32px;
            font-weight: 700;
            margin-bottom: 16px;
            color: #fee2e2;
          ">
            PHISHING THREAT DETECTED
          </h1>
          
          <p style="
            font-size: 18px;
            margin-bottom: 24px;
            color: #fecaca;
            line-height: 1.6;
          ">
            This website has been identified as potentially dangerous and may be attempting to steal your personal information.
          </p>
          
          <div style="
            background: rgba(220, 38, 38, 0.2);
            border: 1px solid #dc2626;
            border-radius: 12px;
            padding: 20px;
            margin-bottom: 32px;
            text-align: left;
          ">
            <h3 style="margin: 0 0 12px 0; color: #fecaca;">Threat Details:</h3>
            <p style="margin: 0; font-size: 14px; word-break: break-all; color: #fed7d7;">
              <strong>URL:</strong> ${this.escapeHtml(url)}
            </p>
            <p style="margin: 8px 0 0 0; font-size: 14px; color: #fed7d7;">
              <strong>Risk Score:</strong> ${scanResult.riskScore}/100
            </p>
            ${scanResult.threats && scanResult.threats.length > 0 ? `
              <p style="margin: 8px 0 0 0; font-size: 14px; color: #fed7d7;">
                <strong>Detected Threats:</strong> ${this.escapeHtml(scanResult.threats.join(', '))}
              </p>
            ` : ''}
          </div>
          
          <div style="display: flex; gap: 16px; justify-content: center; flex-wrap: wrap;">
            <button id="phishguard-go-back" style="
              background: #16a34a;
              color: white;
              border: none;
              padding: 16px 32px;
              border-radius: 12px;
              font-size: 16px;
              font-weight: 600;
              cursor: pointer;
              transition: all 0.2s ease;
              box-shadow: 0 4px 14px 0 rgba(22, 163, 74, 0.4);
            ">
              🛡️ Go Back to Safety
            </button>
            
            <button id="phishguard-proceed" style="
              background: rgba(255, 255, 255, 0.1);
              color: white;
              border: 1px solid rgba(255, 255, 255, 0.3);
              padding: 16px 32px;
              border-radius: 12px;
              font-size: 16px;
              font-weight: 600;
              cursor: pointer;
              transition: all 0.2s ease;
            ">
              ⚠️ Proceed Anyway (Risky)
            </button>
          </div>
          
          <p style="
            margin-top: 24px;
            font-size: 12px;
            color: #d1d5db;
            opacity: 0.8;
          ">
            Protected by PhishGuard Pro • Real-time threat detection
          </p>
        </div>
      </div>
      
      <style>
        @keyframes pulseAnimation {
          0%, 100% { transform: scale(1); opacity: 1; }
          50% { transform: scale(1.05); opacity: 0.9; }
        }
        #phishguard-go-back:hover {
          background: #15803d !important;
          transform: translateY(-2px);
        }
        #phishguard-proceed:hover {
          background: rgba(255, 255, 255, 0.2) !important;
        }
      </style>
    `;

    const container = document.createElement('div');
    container.innerHTML = warningHtml;
    document.body.appendChild(container);

    // Add event listeners
    const goBackBtn = document.getElementById('phishguard-go-back');
    const proceedBtn = document.getElementById('phishguard-proceed');

    if (goBackBtn) {
      goBackBtn.addEventListener('click', () => {
        console.log('🔙 User clicked Go Back');
        if (window.history.length > 1) {
          window.history.back();
        } else {
          window.location.href = 'about:blank';
        }
      });
    }

    if (proceedBtn) {
      proceedBtn.addEventListener('click', () => {
        console.log('⚠️ User clicked Proceed Anyway');
        chrome.runtime.sendMessage({
          type: 'PROCEED_TO_SITE',
          url: url
        }, (response) => {
          console.log('📨 Proceed response:', response);
          if (response && response.success) {
            console.log('✅ Proceeding to:', url);
            window.location.href = url;
          } else {
            console.error('❌ Failed to proceed:', response);
            alert('Failed to proceed. Please refresh and try again.');
          }
        });
      });
    }
  }

  handleScanResult(result) {
    console.log('📊 Handling scan result:', result);
    
    if (!result.isThreat && !result.error) {
      console.log('✅ Site is safe, showing indicator');
      this.showSafeIndicator();
    } else if (result.error) {
      console.log('⚠️ Scan had error:', result.error);
    }
  }

  showSafeIndicator() {
    // Don't show if already shown
    if (this.safeIndicatorShown) {
      console.log('✅ Safe indicator already shown');
      return;
    }

    if (document.getElementById('phishguard-safe-indicator')) {
      console.log('✅ Safe indicator already exists in DOM');
      return;
    }

    this.safeIndicatorShown = true;
    console.log('✅ Showing safe indicator');

    const indicator = document.createElement('div');
    indicator.id = 'phishguard-safe-indicator';
    indicator.innerHTML = `
      <div style="
        position: fixed;
        top: 20px;
        right: 20px;
        background: #16a34a;
        color: white;
        padding: 12px 20px;
        border-radius: 8px;
        box-shadow: 0 4px 14px 0 rgba(22, 163, 74, 0.3);
        z-index: 999999;
        font-family: system-ui, sans-serif;
        font-size: 14px;
        font-weight: 600;
        display: flex;
        align-items: center;
        gap: 8px;
        animation: slideInAnimation 0.3s ease;
        cursor: pointer;
      ">
        🛡️ Site Verified Safe by PhishGuard
      </div>
      
      <style>
        @keyframes slideInAnimation {
          from { transform: translateX(100%); opacity: 0; }
          to { transform: translateX(0); opacity: 1; }
        }
        @keyframes slideOutAnimation {
          from { transform: translateX(0); opacity: 1; }
          to { transform: translateX(100%); opacity: 0; }
        }
      </style>
    `;

    document.body.appendChild(indicator);

    // Click to dismiss
    indicator.addEventListener('click', () => {
      console.log('👆 User dismissed safe indicator');
      indicator.style.animation = 'slideOutAnimation 0.3s ease forwards';
      setTimeout(() => {
        indicator.remove();
        this.safeIndicatorShown = false;
      }, 300);
    });

    // Auto-hide after 5 seconds
    setTimeout(() => {
      const el = document.getElementById('phishguard-safe-indicator');
      if (el) {
        console.log('⏱️ Auto-hiding safe indicator');
        el.style.animation = 'slideOutAnimation 0.3s ease forwards';
        setTimeout(() => {
          el.remove();
          this.safeIndicatorShown = false;
        }, 300);
      }
    }, 5000);
  }

  escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }
}

// Initialize content script
try {
  const phishGuardContent = new PhishGuardContent();
} catch (error) {
  console.error('❌ Failed to initialize PhishGuard content script:', error);
}