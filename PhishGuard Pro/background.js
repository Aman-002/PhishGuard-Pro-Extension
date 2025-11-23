// background.js - Fixed Version v2
class PhishGuardBackground {
  constructor() {
    this.backendUrl = 'http://127.0.0.1:8000';
    this.isEnabled = true;
    this.statistics = {
      totalScanned: 0,
      threatsBlocked: 0,
      safeSites: 0,
      lastUpdate: Date.now()
    };
    this.allowedUrls = new Set();
    this.pendingScans = new Map();
    this.initializeExtension();
  }

  async initializeExtension() {
    try {
      const result = await chrome.storage.sync.get([
        'isEnabled', 
        'backendUrl', 
        'totalScanned', 
        'threatsBlocked', 
        'safeSites', 
        'lastUpdate'
      ]);
      
      this.isEnabled = result.isEnabled !== undefined ? result.isEnabled : true;
      this.backendUrl = result.backendUrl || this.backendUrl;
      this.statistics = {
        totalScanned: result.totalScanned || 0,
        threatsBlocked: result.threatsBlocked || 0,
        safeSites: result.safeSites || 0,
        lastUpdate: result.lastUpdate || Date.now()
      };

      console.log('PhishGuard initialized:', this.statistics);
      this.setupEventListeners();
    } catch (error) {
      console.error('Initialization error:', error);
      this.setupEventListeners();
    }
  }

  setupEventListeners() {
    // Use onCommitted for reliable navigation detection
    chrome.webNavigation.onCommitted.addListener(
      (details) => this.handleNavigation(details),
      { url: [{ schemes: ['http', 'https'] }] }
    );
    
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      this.handleMessage(message, sender, sendResponse);
      return true;
    });
  }

  async handleNavigation(details) {
    if (details.frameId !== 0) return;
    if (!this.isEnabled) return;

    if (details.url.startsWith('chrome://') || 
        details.url.startsWith('chrome-extension://') ||
        details.url.startsWith('about:') ||
        details.url.startsWith('edge://')) {
      return;
    }

    // Check if this URL is in the allowed list
    if (this.allowedUrls.has(details.url)) {
      console.log('✅ URL allowed by user:', details.url);
      this.allowedUrls.delete(details.url);
      return;
    }

    if (this.pendingScans.has(details.url)) {
      console.log('⏳ Scan already in progress for:', details.url);
      return;
    }

    try {
      this.pendingScans.set(details.url, true);
      console.log('🔍 Scanning URL:', details.url);
      
      const scanResult = await this.scanUrl(details.url);
      
      if (scanResult.isThreat) {
        console.log('🚨 THREAT DETECTED:', details.url, 'Risk:', scanResult.riskScore);
        await this.blockThreatUrl(details.tabId, details.url, scanResult);
      } else {
        console.log('✅ SAFE:', details.url);
        // Send message to content script with a delay to ensure page is loaded
        setTimeout(() => {
          this.sendMessageToTab(details.tabId, { 
            type: 'SCAN_RESULT', 
            result: scanResult 
          });
        }, 1000);
      }

      this.updateStatistics(scanResult);
    } catch (error) {
      console.error('Navigation handling error:', error);
    } finally {
      this.pendingScans.delete(details.url);
    }
  }

  async scanUrl(url) {
    if (!url) {
      console.error('scanUrl called with empty URL');
      return { 
        url: '', 
        isThreat: false, 
        riskScore: 0, 
        threats: [], 
        scanTime: Date.now(), 
        error: 'Empty URL' 
      };
    }

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 10000);

      const response = await fetch(`${this.backendUrl}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      if (!response.ok) {
        throw new Error(`Backend error: ${response.status}`);
      }

      const result = await response.json();
      console.log('📊 Scan result:', result);

      return {
        url,
        isThreat: result.is_threat,
        riskScore: result.risk_score,
        threats: result.threats || [],
        analysisDetails: result.analysis_details || {},
        scanTime: Date.now()
      };
    } catch (error) {
      console.error('❌ URL scan error:', error);
      
      // If backend is down, allow navigation
      return { 
        url, 
        isThreat: false, 
        riskScore: 0, 
        threats: [], 
        scanTime: Date.now(), 
        error: error.message 
      };
    }
  }

  // async blockThreatUrl(tabId, url, scanResult) {
  //   try {
  //     // Wait a bit for the page to start loading
  //     await new Promise(resolve => setTimeout(resolve, 100));

  //     // Inject the warning page
  //     await chrome.scripting.executeScript({
  //       target: { tabId },
  //       func: (scanData) => {
  //         // Stop the page from loading further
  //         window.stop();
          
  //         // Clear everything
  //         document.documentElement.innerHTML = '';
          
  //         // Create the warning page
  //         const html = `
  //           <!DOCTYPE html>
  //           <html>
  //           <head>
  //             <meta charset="UTF-8">
  //             <meta name="viewport" content="width=device-width, initial-scale=1.0">
  //             <title>⚠️ PhishGuard Warning</title>
  //             <style>
  //               * { margin: 0; padding: 0; box-sizing: border-box; }
  //               body {
  //                 font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  //                 background: linear-gradient(135deg, #1e1b4b 0%, #312e81 100%);
  //                 color: white;
  //                 display: flex;
  //                 align-items: center;
  //                 justify-content: center;
  //                 min-height: 100vh;
  //                 padding: 20px;
  //               }
  //               .container {
  //                 background: rgba(255, 255, 255, 0.1);
  //                 backdrop-filter: blur(20px);
  //                 border-radius: 24px;
  //                 padding: 48px;
  //                 max-width: 600px;
  //                 width: 100%;
  //                 text-align: center;
  //                 border: 1px solid rgba(255, 255, 255, 0.2);
  //                 box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
  //               }
  //               .icon {
  //                 width: 120px;
  //                 height: 120px;
  //                 background: #dc2626;
  //                 border-radius: 50%;
  //                 display: flex;
  //                 align-items: center;
  //                 justify-content: center;
  //                 margin: 0 auto 32px;
  //                 font-size: 64px;
  //                 animation: pulse 2s infinite;
  //               }
  //               @keyframes pulse {
  //                 0%, 100% { transform: scale(1); }
  //                 50% { transform: scale(1.05); }
  //               }
  //               h1 {
  //                 font-size: 32px;
  //                 font-weight: 700;
  //                 margin-bottom: 16px;
  //                 color: #fee2e2;
  //               }
  //               p {
  //                 font-size: 18px;
  //                 margin-bottom: 24px;
  //                 color: #fecaca;
  //                 line-height: 1.6;
  //               }
  //               .details {
  //                 background: rgba(220, 38, 38, 0.2);
  //                 border: 1px solid #dc2626;
  //                 border-radius: 12px;
  //                 padding: 20px;
  //                 margin-bottom: 32px;
  //                 text-align: left;
  //               }
  //               .details h3 {
  //                 margin: 0 0 12px 0;
  //                 color: #fecaca;
  //                 font-size: 16px;
  //               }
  //               .details p {
  //                 margin: 8px 0;
  //                 font-size: 14px;
  //                 color: #fed7d7;
  //                 word-break: break-all;
  //               }
  //               .buttons {
  //                 display: flex;
  //                 gap: 16px;
  //                 justify-content: center;
  //                 flex-wrap: wrap;
  //               }
  //               button {
  //                 padding: 16px 32px;
  //                 border-radius: 12px;
  //                 font-size: 16px;
  //                 font-weight: 600;
  //                 cursor: pointer;
  //                 border: none;
  //                 transition: all 0.2s ease;
  //               }
  //               .safe-btn {
  //                 background: #16a34a;
  //                 color: white;
  //                 box-shadow: 0 4px 14px 0 rgba(22, 163, 74, 0.4);
  //               }
  //               .safe-btn:hover {
  //                 background: #15803d;
  //                 transform: translateY(-2px);
  //               }
  //               .proceed-btn {
  //                 background: rgba(255, 255, 255, 0.1);
  //                 color: white;
  //                 border: 1px solid rgba(255, 255, 255, 0.3);
  //               }
  //               .proceed-btn:hover {
  //                 background: rgba(255, 255, 255, 0.2);
  //               }
  //               .footer {
  //                 margin-top: 24px;
  //                 font-size: 12px;
  //                 color: #d1d5db;
  //                 opacity: 0.8;
  //               }
  //             </style>
  //           </head>
  //           <body>
  //             <div class="container">
  //               <div class="icon">⚠️</div>
  //               <h1>PHISHING THREAT DETECTED</h1>
  //               <p>This website has been identified as potentially dangerous and may be attempting to steal your personal information.</p>
                
  //               <div class="details">
  //                 <h3>Threat Details:</h3>
  //                 <p><strong>URL:</strong> ${scanData.url}</p>
  //                 <p><strong>Risk Score:</strong> ${scanData.riskScore}/100</p>
  //                 ${scanData.threats.length > 0 ? `
  //                   <p><strong>Detected Threats:</strong> ${scanData.threats.join(', ')}</p>
  //                 ` : ''}
  //               </div>
                
  //               <div class="buttons">
  //                 <button class="safe-btn" id="goBackBtn">
  //                   🛡️ Go Back to Safety
  //                 </button>
  //                 <button class="proceed-btn" id="proceedBtn">
  //                   ⚠️ Proceed Anyway (Risky)
  //                 </button>
  //               </div>
                
  //               <p class="footer">Protected by PhishGuard Pro • Real-time threat detection</p>
  //             </div>
              
  //             <script>
  //               const targetUrl = '${scanData.url.replace(/'/g, "\\'")}';
                
  //               document.getElementById('goBackBtn').addEventListener('click', () => {
  //                 if (window.history.length > 1) {
  //                   window.history.back();
  //                 } else {
  //                   window.location.href = 'about:blank';
  //                 }
  //               });
                
  //               document.getElementById('proceedBtn').addEventListener('click', () => {
  //                 chrome.runtime.sendMessage({
  //                   type: 'PROCEED_TO_SITE',
  //                   url: targetUrl
  //                 }, (response) => {
  //                   if (response && response.success) {
  //                     window.location.href = targetUrl;
  //                   } else {
  //                     console.error('Failed to proceed:', response);
  //                     alert('Failed to proceed. Please try again.');
  //                   }
  //                 });
  //               });
  //             </script>
  //           </body>
  //           </html>
  //         `;
          
  //         document.documentElement.innerHTML = html;
  //       },
  //       args: [{ 
  //         url, 
  //         riskScore: scanResult.riskScore, 
  //         threats: scanResult.threats 
  //       }]
  //     });

  //   } catch (error) {
  //     console.error('❌ Error blocking threat URL:', error);
  //   }
  // }

  async blockThreatUrl(tabId, url, scanResult) {
  try {
    // Small delay ensures the page is loading before we stop it
    await new Promise(res => setTimeout(res, 100));

    // 1️⃣ Inject the HTML Warning Page (WITHOUT inline script)
    await chrome.scripting.executeScript({
      target: { tabId },
      func: (scanData) => {
        window.stop();
        document.documentElement.innerHTML = `
          <!DOCTYPE html>
          <html>
          <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>⚠️ PhishGuard Warning</title>
            <style>
              * { margin: 0; padding: 0; box-sizing: border-box; }
              body {
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                background: linear-gradient(135deg, #1e1b4b 0%, #312e81 100%);
                color: white;
                display: flex;
                align-items: center;
                justify-content: center;
                min-height: 100vh;
                padding: 20px;
              }
              .container {
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(20px);
                border-radius: 24px;
                padding: 48px;
                max-width: 600px;
                width: 100%;
                text-align: center;
                border: 1px solid rgba(255, 255, 255, 0.2);
                box-shadow: 0 25px 50px -12px rgba(0,0,0,0.5);
              }
              .icon {
                width: 120px;
                height: 120px;
                background: #dc2626;
                border-radius: 50%;
                display: flex;
                align-items: center;
                justify-content: center;
                margin: 0 auto 32px;
                font-size: 64px;
                animation: pulse 2s infinite;
              }
              @keyframes pulse {
                0%, 100% { transform: scale(1); }
                50% { transform: scale(1.05); }
              }
              h1 { font-size: 32px; margin-bottom: 16px; color: #fee2e2; }
              p { font-size: 18px; margin-bottom: 24px; color: #fecaca; line-height: 1.6; }
              .details {
                background: rgba(220, 38, 38, 0.2);
                border: 1px solid #dc2626;
                border-radius: 12px;
                padding: 20px;
                margin-bottom: 32px;
                text-align: left;
              }
              .buttons { display: flex; gap: 16px; justify-content: center; flex-wrap: wrap; }
              button {
                padding: 16px 32px;
                border-radius: 12px;
                font-size: 16px;
                font-weight: 600;
                cursor: pointer;
                border: none;
                transition: all .2s ease;
              }
              .safe-btn {
                background: #16a34a;
                color: white;
                box-shadow: 0 4px 14px rgba(22,163,74,0.4);
              }
              .safe-btn:hover { background: #15803d; transform: translateY(-2px); }
              .proceed-btn {
                background: rgba(255,255,255,0.1);
                color: white;
                border: 1px solid rgba(255,255,255,0.3);
              }
            </style>
          </head>

          <body data-url="${scanData.url}">
            <div class="container">
              <div class="icon">⚠️</div>
              <h1>PHISHING THREAT DETECTED</h1>
              <p>This website is potentially dangerous.</p>

              <div class="details">
                <p><strong>URL:</strong> ${scanData.url}</p>
                <p><strong>Risk Score:</strong> ${scanData.riskScore}/100</p>
                ${scanData.threats.length ? `<p><strong>Threats:</strong> ${scanData.threats.join(", ")}</p>` : ""}
              </div>

              <div class="buttons">
                <button class="safe-btn" id="goBackBtn">🛡️ Go Back to Safety</button>
                <button class="proceed-btn" id="proceedBtn">⚠️ Proceed Anyway</button>
              </div>
            </div>
          </body>
          </html>
        `;
      },
      args: [{
        url,
        riskScore: scanResult.riskScore,
        threats: scanResult.threats
      }]
    });

    // 2️⃣ Inject the JS file that handles the buttons
    await chrome.scripting.executeScript({
      target: { tabId },
      files: ["warningControls.js"]
    });

  } catch (err) {
    console.error("❌ Error injecting warning page:", err);
  }
}


  sendMessageToTab(tabId, message) {
    chrome.tabs.sendMessage(tabId, message)
      .then(() => console.log('✅ Message sent to tab:', message.type))
      .catch(err => console.log('⚠️ Failed to send message to tab:', err.message));
  }

  updateStatistics(scanResult) {
    this.statistics.totalScanned++;
    if (scanResult.isThreat) {
      this.statistics.threatsBlocked++;
    } else {
      this.statistics.safeSites++;
    }
    this.statistics.lastUpdate = Date.now();

    console.log('📊 Updated stats:', this.statistics);

    // Save to storage
    chrome.storage.sync.set({
      totalScanned: this.statistics.totalScanned,
      threatsBlocked: this.statistics.threatsBlocked,
      safeSites: this.statistics.safeSites,
      lastUpdate: this.statistics.lastUpdate
    }).then(() => {
      console.log('💾 Statistics saved to storage');
    }).catch(err => console.error('❌ Storage error:', err));
  }

  async handleMessage(message, sender, sendResponse) {
    console.log('📨 Message received:', message.type);
    
    try {
      switch (message.type) {
        case 'TOGGLE_ENABLED':
          this.isEnabled = !this.isEnabled;
          await chrome.storage.sync.set({ isEnabled: this.isEnabled });
          console.log('🔄 Protection toggled:', this.isEnabled);
          sendResponse({ isEnabled: this.isEnabled });
          break;

        case 'UPDATE_BACKEND_URL':
          this.backendUrl = message.url;
          await chrome.storage.sync.set({ backendUrl: this.backendUrl });
          sendResponse({ success: true });
          break;

        case 'PROCEED_TO_SITE':
          if (message.url) {
            this.allowedUrls.add(message.url);
            console.log('✅ User allowed URL:', message.url);
            sendResponse({ success: true });
          } else {
            sendResponse({ success: false, error: 'No URL provided' });
          }
          break;

        case 'GET_STATISTICS':
          sendResponse({ statistics: this.statistics });
          break;

        default:
          sendResponse({ error: 'Unknown message type' });
      }
    } catch (error) {
      console.error('❌ Message handling error:', error);
      sendResponse({ error: error.message });
    }
  }
}

// Initialize the extension
const phishGuard = new PhishGuardBackground();
console.log('🚀 PhishGuard Pro initialized');