document.addEventListener("DOMContentLoaded", () => {
  console.log('🚀 Popup loaded');
  
  const threatsBlockedEl = document.getElementById("threats-blocked");
  const totalScannedEl = document.getElementById("total-scanned");
  const statusIndicator = document.getElementById("status-dot");
  const toggleBtn = document.getElementById("toggle-btn");
  const protectionTitle = document.getElementById("protection-title");
  const protectionSubtitle = document.getElementById("protection-subtitle");
  const dashboardBtn = document.getElementById("dashboard-btn");

  // Load initial data
  loadData();

  // Listen for real-time changes from background script
  chrome.storage.onChanged.addListener((changes, area) => {
    console.log('📊 Storage changed:', changes);
    
    if (area === 'sync') {
      if (changes.totalScanned) {
        totalScannedEl.textContent = changes.totalScanned.newValue || 0;
      }
      if (changes.threatsBlocked) {
        threatsBlockedEl.textContent = changes.threatsBlocked.newValue || 0;
      }
      if (changes.isEnabled !== undefined) {
        updateProtectionUI(changes.isEnabled.newValue);
      }
    }
  });

  // Toggle protection
  toggleBtn.addEventListener("click", () => {
    console.log('🔄 Toggle button clicked');
    chrome.storage.sync.get("isEnabled", (data) => {
      const currentState = data.isEnabled !== undefined ? data.isEnabled : true;
      const newState = !currentState;
      console.log('🔄 Toggling from', currentState, 'to', newState);
      
      chrome.storage.sync.set({ isEnabled: newState }, () => {
        updateProtectionUI(newState);
        
        // Send message to background script
        chrome.runtime.sendMessage({ type: 'TOGGLE_ENABLED' }, (response) => {
          console.log('✅ Toggle response:', response);
        });
      });
    });
  });

  // Dashboard button
  dashboardBtn.addEventListener("click", () => {
    console.log('📊 Opening dashboard');
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
  });

  function loadData() {
    chrome.storage.sync.get(
      ['isEnabled', 'totalScanned', 'threatsBlocked', 'safeSites', 'lastUpdate'],
      (result) => {
        console.log('📊 Loaded data:', result);
        
        threatsBlockedEl.textContent = result.threatsBlocked || 0;
        totalScannedEl.textContent = result.totalScanned || 0;

        const isEnabled = result.isEnabled !== undefined ? result.isEnabled : true;
        updateProtectionUI(isEnabled);
      }
    );
  }

  function updateProtectionUI(enabled) {
    console.log('🔄 Updating UI, enabled:', enabled);
    
    if (enabled) {
      statusIndicator.classList.remove("inactive");
      protectionTitle.textContent = "Protection Active";
      protectionSubtitle.textContent = "Real-time scanning enabled";
      toggleBtn.classList.remove("disabled");
    } else {
      statusIndicator.classList.add("inactive");
      protectionTitle.textContent = "Protection Paused";
      protectionSubtitle.textContent = "Click toggle to enable";
      toggleBtn.classList.add("disabled");
    }
  }
});