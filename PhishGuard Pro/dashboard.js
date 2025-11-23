// PhishGuard Pro Dashboard Script - Fixed Version v2
class PhishGuardDashboard {
  constructor() {
    this.statistics = {
      totalScanned: 0,
      threatsBlocked: 0,
      safeSites: 0,
      lastUpdate: 0
    };
    this.activityLog = [];
    this.chartData = [];
    this.initialize();
  }

  async initialize() {
    console.log('🚀 Dashboard initializing...');
    await this.loadStatsFromStorage();
    this.setupEventListeners();
    this.updateUI();
    this.setupChart();
    this.startAutoRefresh();
    this.setupStorageListener();
    console.log('✅ Dashboard initialized');
  }

  setupStorageListener() {
    // Listen for real-time updates
    chrome.storage.onChanged.addListener((changes, area) => {
      console.log('📊 Storage changed in dashboard:', changes);
      
      if (area === 'sync') {
        let updated = false;
        
        if (changes.totalScanned) {
          this.statistics.totalScanned = changes.totalScanned.newValue || 0;
          updated = true;
        }
        if (changes.threatsBlocked) {
          this.statistics.threatsBlocked = changes.threatsBlocked.newValue || 0;
          updated = true;
        }
        if (changes.safeSites) {
          this.statistics.safeSites = changes.safeSites.newValue || 0;
          updated = true;
        }
        if (changes.lastUpdate) {
          this.statistics.lastUpdate = changes.lastUpdate.newValue || Date.now();
          updated = true;
        }
        
        if (updated) {
          console.log('🔄 Updating dashboard UI with new stats:', this.statistics);
          this.updateUI();
          this.updateChart();
        }
      }
    });
  }

  async loadStatsFromStorage() {
    return new Promise((resolve) => {
      chrome.storage.sync.get(
        ['totalScanned', 'threatsBlocked', 'safeSites', 'lastUpdate'],
        (result) => {
          console.log('📊 Loaded stats from storage:', result);
          
          this.statistics.totalScanned = result.totalScanned || 0;
          this.statistics.threatsBlocked = result.threatsBlocked || 0;
          this.statistics.safeSites = result.safeSites || 0;
          this.statistics.lastUpdate = result.lastUpdate || Date.now();
          
          resolve();
        }
      );
    });
  }

  setupEventListeners() {
    document.getElementById('refresh-btn').addEventListener('click', () => {
      console.log('🔄 Refresh button clicked');
      this.refreshData();
    });
    
    document.getElementById('clear-activity').addEventListener('click', () => {
      console.log('🗑️ Clear activity clicked');
      this.clearActivity();
    });
    
    document.getElementById('threat-period').addEventListener('change', (e) => {
      console.log('📊 Period changed:', e.target.value);
      this.updateChart();
    });
  }

  async refreshData() {
    console.log('🔄 Refreshing data...');
    await this.loadStatsFromStorage();
    this.updateUI();
    this.updateChart();
    console.log('✅ Data refreshed');
  }

  updateUI() {
    console.log('🖼️ Updating UI with stats:', this.statistics);
    
    // Update overview cards
    document.getElementById('threats-count').textContent = this.statistics.threatsBlocked;
    document.getElementById('scanned-count').textContent = this.statistics.totalScanned;
    document.getElementById('safe-count').textContent = this.statistics.safeSites;

    // Calculate protection rate
    const total = this.statistics.totalScanned || 1;
    const rate = Math.round((this.statistics.safeSites / total) * 100);
    document.getElementById('protection-rate').textContent = `${rate}%`;

    // Update category counts
    const categoryItems = document.querySelectorAll('.category-item');
    if (categoryItems.length >= 3) {
      categoryItems[0].querySelector('.category-count').textContent = this.statistics.safeSites;
      categoryItems[1].querySelector('.category-count').textContent = this.statistics.threatsBlocked;
      
      const suspicious = total - (this.statistics.safeSites + this.statistics.threatsBlocked);
      categoryItems[2].querySelector('.category-count').textContent = Math.max(0, suspicious);
    }

    // Update "today" changes
    document.getElementById('threats-change').textContent = `+${this.statistics.threatsBlocked} total`;
    document.getElementById('scanned-change').textContent = `+${this.statistics.totalScanned} total`;
    document.getElementById('safe-change').textContent = `+${this.statistics.safeSites} total`;

    console.log('✅ UI updated');
  }

  setupChart() {
    const canvas = document.getElementById('threat-chart');
    if (!canvas) {
      console.error('❌ Canvas not found');
      return;
    }
    
    const ctx = canvas.getContext('2d');
    const rect = canvas.getBoundingClientRect();
    
    canvas.width = rect.width * window.devicePixelRatio;
    canvas.height = rect.height * window.devicePixelRatio;
    ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
    
    this.canvas = canvas;
    this.ctx = ctx;
    
    this.generateChartData();
    this.updateChart();
    
    console.log('📊 Chart setup complete');
  }

  generateChartData() {
    this.chartData = [];
    const now = new Date();
    
    // Generate sample data for the last 24 hours
    for (let i = 23; i >= 0; i--) {
      const hour = new Date(now.getTime() - (i * 60 * 60 * 1000));
      this.chartData.push({
        time: hour,
        threats: Math.floor(Math.random() * (this.statistics.threatsBlocked / 10 + 1)),
        scanned: Math.floor(Math.random() * (this.statistics.totalScanned / 10 + 5))
      });
    }
    
    console.log('📊 Chart data generated:', this.chartData.length, 'points');
  }

  updateChart() {
    if (!this.ctx || !this.canvas) {
      console.log('⚠️ Canvas not ready for chart update');
      return;
    }
    
    const ctx = this.ctx;
    const rect = this.canvas.getBoundingClientRect();
    const width = rect.width;
    const height = rect.height;
    const padding = 40;
    
    // Clear canvas
    ctx.clearRect(0, 0, width, height);

    const chartWidth = width - padding * 2;
    const chartHeight = height - padding * 2;
    const maxValue = Math.max(...this.chartData.map(d => d.scanned), 1);

    // Draw grid lines
    ctx.strokeStyle = 'rgba(0, 0, 0, 0.1)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 5; i++) {
      const y = padding + (i * chartHeight / 5);
      ctx.beginPath();
      ctx.moveTo(padding, y);
      ctx.lineTo(padding + chartWidth, y);
      ctx.stroke();
    }

    // Draw scanned line (blue)
    ctx.strokeStyle = '#2563eb';
    ctx.lineWidth = 2;
    ctx.beginPath();
    this.chartData.forEach((data, index) => {
      const x = padding + (index * chartWidth / (this.chartData.length - 1));
      const y = padding + chartHeight - ((data.scanned / maxValue) * chartHeight);
      if (index === 0) {
        ctx.moveTo(x, y);
      } else {
        ctx.lineTo(x, y);
      }
    });
    ctx.stroke();

    // Draw threats line (red)
    ctx.strokeStyle = '#dc2626';
    ctx.lineWidth = 2;
    ctx.beginPath();
    this.chartData.forEach((data, index) => {
      const x = padding + (index * chartWidth / (this.chartData.length - 1));
      const y = padding + chartHeight - ((data.threats / maxValue) * chartHeight);
      if (index === 0) {
        ctx.moveTo(x, y);
      } else {
        ctx.lineTo(x, y);
      }
    });
    ctx.stroke();
    
    console.log('📊 Chart updated');
  }

  clearActivity() {
    this.activityLog = [];
    const activityList = document.getElementById('activity-list');
    activityList.innerHTML = `
      <div class="activity-item">
        <div class="activity-icon safe">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M9 12l2 2 4-4"/>
          </svg>
        </div>
        <div class="activity-content">
          <div class="activity-title">Activity cleared</div>
          <div class="activity-subtitle">All activity logs have been removed</div>
        </div>
        <div class="activity-time">Just now</div>
      </div>
    `;
    console.log('🗑️ Activity cleared');
  }

  startAutoRefresh() {
    // Refresh every 30 seconds
    setInterval(() => {
      console.log('⏱️ Auto-refreshing dashboard...');
      this.refreshData();
    }, 30000);
    
    console.log('⏱️ Auto-refresh started (30s interval)');
  }
}

// Initialize dashboard when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
  console.log('🚀 DOM loaded, initializing dashboard...');
  new PhishGuardDashboard();
});