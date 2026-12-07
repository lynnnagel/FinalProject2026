// LURA Background Service Worker
const API_URL = 'http://localhost:8000';

// Installation handler
chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === 'install') {
    console.log('LURA installed successfully!');

    // Set default settings
    chrome.storage.local.set({
      enabled: true,
      guardianMode: false,
      autoScan: true,
      notificationsEnabled: true,
      stats: {
        totalScanned: 0,
        phishingBlocked: 0,
        riskScore: 0
      }
    });

    // Show welcome notification
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'icons/icon128.png',
      title: 'ברוכים הבאים ל-LURA!',
      message: 'התוסף מוכן להגן עליך מפני פישינג בזמן אמת. פתח Gmail כדי להתחיל.',
      priority: 2
    });
  }
});

// Message handler from content scripts
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'getSettings') {
    chrome.storage.local.get(['enabled', 'guardianMode', 'autoScan'], (settings) => {
      sendResponse(settings);
    });
    return true;
  }
});

// Badge updates based on risk. The bands match risk_levels.py on the server
// (caution 42, phishing 70); the content script colours each email badge
// from the server's own risk_level, so only this summary icon uses numbers.
chrome.storage.onChanged.addListener((changes, namespace) => {
  if (namespace === 'local' && changes.stats) {
    const stats = changes.stats.newValue;
    const riskScore = stats.riskScore || 0;

    // Update badge
    if (riskScore >= 70) {
      chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });
      chrome.action.setBadgeText({ text: '!' });
    } else if (riskScore >= 42) {
      chrome.action.setBadgeBackgroundColor({ color: '#f97316' });
      chrome.action.setBadgeText({ text: String(stats.phishingBlocked) });
    } else {
      chrome.action.setBadgeBackgroundColor({ color: '#22c55e' });
      chrome.action.setBadgeText({ text: '' });
    }
  }
});

// Periodic stats sync with server
chrome.alarms.create('syncStats', { periodInMinutes: 30 });

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'syncStats') {
    // /stats needs the sign-in token, same as the popup. Without a token
    // there is nothing to sync, so skip instead of getting a 401.
    chrome.storage.local.get(['lura_token', 'lura_email'], async (data) => {
      if (!data.lura_token || !data.lura_email) return;
      try {
        const response = await fetch(`${API_URL}/stats/${encodeURIComponent(data.lura_email)}`, {
          headers: { Authorization: `Bearer ${data.lura_token}` },
        });
        if (response.ok) {
          const serverStats = await response.json();
          chrome.storage.local.set({
            stats: {
              totalScanned: serverStats.total_scanned,
              phishingBlocked: serverStats.phishing_blocked,
              riskScore: serverStats.risk_score
            }
          });
        }
      } catch (error) {
        console.error('Failed to sync stats:', error);
      }
    });
  }
});

console.log('LURA background service started');
