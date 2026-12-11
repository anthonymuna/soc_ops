import React, { useState, useEffect } from 'react';
import { 
  Settings as SettingsIcon, Shield, Moon, Sun, Monitor, 
  Key, User, CheckCircle, AlertTriangle, RefreshCw, Server, Copy
} from 'lucide-react';
import { getToken } from '../auth';

export default function Settings({ onUnauth }) {
  const [activeTab, setActiveTab] = useState('appearance');
  const [isDark, setIsDark] = useState(true);
  
  // Password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordStatus, setPasswordStatus] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [os, setOs] = useState('linux');
  const [copied, setCopied] = useState('');

  // Initialize theme
  useEffect(() => {
    const theme = localStorage.getItem('theme');
    if (theme === 'light') {
      setIsDark(false);
      document.documentElement.classList.remove('dark');
    } else {
      setIsDark(true);
      document.documentElement.classList.add('dark');
    }
  }, []);

  const toggleTheme = (dark) => {
    setIsDark(dark);
    if (dark) {
      document.documentElement.classList.add('dark');
      localStorage.setItem('theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('theme', 'light');
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPasswordStatus(null);

    if (newPassword !== confirmPassword) {
      setPasswordStatus({ type: 'error', message: 'New passwords do not match.' });
      return;
    }

    if (newPassword.length < 8) {
      setPasswordStatus({ type: 'error', message: 'Password must be at least 8 characters long.' });
      return;
    }

    setIsLoading(true);
    const token = getToken();
    if (!token) {
      if (onUnauth) onUnauth();
      return;
    }

    try {
      const response = await fetch('/api/auth/password/change/', {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword
        })
      });

      const data = await response.json();

      if (response.ok) {
        setPasswordStatus({ type: 'success', message: 'Password updated successfully.' });
        setCurrentPassword('');
        setNewPassword('');
        setConfirmPassword('');
      } else {
        setPasswordStatus({ type: 'error', message: data.error || 'Failed to update password.' });
      }
    } catch (err) {
      setPasswordStatus({ type: 'error', message: 'Network error. Please try again later.' });
    } finally {
      setIsLoading(false);
    }
  };

  const copyText = async (id, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      setTimeout(() => setCopied(''), 1500);
    } catch {
      setCopied('');
    }
  };

  const installSteps = {
    linux: [
      {
        title: 'Wazuh agent',
        note: 'Preferred. Replace the manager address, then name the agent for the unit.',
        command: `curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt update
sudo WAZUH_MANAGER="<wazuh-manager-ip>" WAZUH_AGENT_NAME="mombasa-dc-02" apt install -y wazuh-agent
sudo systemctl enable --now wazuh-agent`,
      },
      {
        title: 'Lightweight collector',
        note: 'Use only if a Wazuh agent cannot be installed. One container is one unit.',
        command: `cd collectors/ngao_collector
docker build -t ngao-collector .
docker run -d --name ngao-collector \\
  -e NGAO_SITE_ID=Mombasa \\
  -e KAFKA_BOOTSTRAP_SERVERS=<soc-host>:9092 \\
  -e WATCH_FILE=/var/log/auth.log \\
  -p 5514:5514/udp \\
  -v /var/log/auth.log:/var/log/auth.log:ro \\
  ngao-collector`,
      },
    ],
    windows: [
      {
        title: 'Wazuh agent',
        note: 'Run in an elevated PowerShell. Replace the manager address and agent name.',
        command: `Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi -OutFile wazuh-agent-4.14.11-1.msi
msiexec.exe /i wazuh-agent-4.14.11-1.msi /q WAZUH_MANAGER="<wazuh-manager-ip>" WAZUH_AGENT_NAME="mombasa-dc-02"
Start-Service wazuhsvc`,
      },
      {
        title: 'Lightweight collector',
        note: 'Needs Docker on the Windows server. Point that site’s syslog at UDP 5514.',
        command: `cd collectors\\ngao_collector
docker build -t ngao-collector .
docker run -d --name ngao-collector \`
  -e NGAO_SITE_ID=Mombasa \`
  -e KAFKA_BOOTSTRAP_SERVERS=<soc-host>:9092 \`
  -p 5514:5514/udp \`
  ngao-collector`,
      },
    ],
  };

  return (
    <div className="flex flex-col h-full bg-transparent text-slate-200 font-sans space-y-6">
      
      {/* Top Header */}
      <div className="flex items-center gap-3 border-b border-[#1e2d3d] pb-4 shrink-0">
        <SettingsIcon className="w-6 h-6 text-cyan-400" />
        <h1 className="text-xl font-bold tracking-widest text-slate-100 uppercase">System Settings</h1>
      </div>

      <div className="flex flex-col md:flex-row gap-8 flex-1 overflow-hidden">
        
        {/* Settings Navigation Menu */}
        <div className="w-full md:w-64 glass-panel p-4 rounded-xl border border-slate-800/80 bg-[#0d1520]/80 h-fit shrink-0">
          <nav className="flex flex-col space-y-2">
            {[
              { id: 'collectors', label: 'Collectors', icon: Server },
              { id: 'appearance', label: 'Appearance', icon: Monitor },
              { id: 'account', label: 'Account & Security', icon: User },
              { id: 'apikeys', label: 'API Integrations', icon: Key },
              { id: 'system', label: 'System Info', icon: Shield },
            ].map(tab => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-3 px-4 py-3 rounded-lg text-sm font-semibold transition-all ${
                  activeTab === tab.id 
                    ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20' 
                    : 'text-slate-400 hover:text-slate-200 hover:bg-[#121824] border border-transparent'
                }`}
              >
                <tab.icon className="w-4 h-4" />
                {tab.label}
              </button>
            ))}
          </nav>
        </div>

        {/* Settings Content Area */}
        <div className="flex-1 overflow-y-auto pr-2 pb-8">
          
          {/* Collector install */}
          {activeTab === 'collectors' && (
            <div className="space-y-6 max-w-3xl">
              <div className="glass-panel p-6 rounded-xl border border-slate-800/80 bg-[#0d1520]/80">
                <h2 className="text-sm font-bold uppercase tracking-widest text-slate-300 border-b border-slate-800 pb-3 mb-4">Install a collector</h2>
                <p className="text-sm text-slate-400 leading-relaxed">
                  Install this on each Linux or Windows server you want watched. The agent sends logs to your Wazuh manager.
                  NGAO SOC reads them through the Wazuh connector and analyzes them. Use the lightweight collector only when a Wazuh agent cannot be installed.
                </p>
                <div className="mt-4 flex gap-2">
                  {['linux', 'windows'].map(item => (
                    <button
                      key={item}
                      type="button"
                      onClick={() => setOs(item)}
                      className={`px-4 py-2 rounded-lg text-xs font-bold uppercase tracking-wider border ${
                        os === item ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40' : 'text-slate-400 border-slate-700'
                      }`}
                    >
                      {item}
                    </button>
                  ))}
                </div>
              </div>

              {installSteps[os].map(block => (
                <div key={block.title} className="glass-panel p-6 rounded-xl border border-slate-800/80 bg-[#0d1520]/80">
                  <div className="flex items-start justify-between gap-3 mb-3">
                    <div>
                      <h3 className="text-sm font-bold uppercase tracking-widest text-slate-200">{block.title}</h3>
                      <p className="text-xs text-slate-500 mt-1">{block.note}</p>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText(block.title, block.command)}
                      className="shrink-0 inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-700 text-xs text-slate-300"
                    >
                      <Copy className="w-3.5 h-3.5" />
                      {copied === block.title ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-lg bg-[#0a0f1a] border border-slate-800 p-4 text-xs text-cyan-200 leading-relaxed whitespace-pre-wrap">{block.command}</pre>
                </div>
              ))}

              <div className="glass-panel p-6 rounded-xl border border-slate-800/80 bg-[#0d1520]/80 text-sm text-slate-400 space-y-2">
                <p>Set the agent or <span className="text-slate-200">NGAO_SITE_ID</span> to the site name shown in the dashboard, such as Mombasa.</p>
                <p>Kafka inside the stack is only reachable as <span className="text-slate-200">kafka:9092</span>. A collector on another base must use a private address for the SOC host. Do not publish port 9092 on the internet. Wazuh agents avoid this because they talk to the manager.</p>
                <p>New events should appear in <span className="text-slate-200">ngao-logs-*</span> within about 15 seconds. Then choose Wazuh or Unit collector and the unit site on the analyst desk.</p>
              </div>
            </div>
          )}

          {/* Appearance Tab */}
          {activeTab === 'appearance' && (
            <div className="space-y-6 max-w-3xl">
              <div className="glass-panel p-6 rounded-xl border border-slate-800/80 bg-[#0d1520]/80">
                <h2 className="text-sm font-bold uppercase tracking-widest text-slate-300 border-b border-slate-800 pb-3 mb-6">Interface Theme</h2>
                
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  
                  {/* Dark Mode Option */}
                  <button
                    onClick={() => toggleTheme(true)}
                    className={`flex flex-col items-center justify-center p-6 border-2 rounded-xl transition-all ${
                      isDark ? 'border-cyan-500 bg-[#0f172a]' : 'border-slate-800 bg-[#1e293b] hover:border-slate-600'
                    }`}
                  >
                    <Moon className={`w-8 h-8 mb-3 ${isDark ? 'text-cyan-400' : 'text-slate-400'}`} />
                    <span className="font-bold text-slate-200">Dark Mode</span>
                    <span className="text-xs text-slate-500 mt-1">NGAO SOC Default</span>
                    {isDark && <CheckCircle className="w-4 h-4 text-cyan-400 mt-3" />}
                  </button>

                  {/* Light Mode Option */}
                  <button
                    onClick={() => toggleTheme(false)}
                    className={`flex flex-col items-center justify-center p-6 border-2 rounded-xl transition-all ${
                      !isDark ? 'border-cyan-500 bg-white' : 'border-slate-200 bg-slate-50 hover:border-slate-300'
                    }`}
                  >
                    <Sun className={`w-8 h-8 mb-3 ${!isDark ? 'text-cyan-500' : 'text-slate-500'}`} />
                    <span className={`font-bold ${!isDark ? 'text-slate-900' : 'text-slate-700'}`}>Light Mode</span>
                    <span className="text-xs text-slate-500 mt-1">High Contrast</span>
                    {!isDark && <CheckCircle className="w-4 h-4 text-cyan-500 mt-3" />}
                  </button>

                </div>
              </div>
            </div>
          )}

          {/* Account & Security Tab */}
          {activeTab === 'account' && (
            <div className="space-y-6 max-w-2xl">
              <div className="glass-panel p-6 rounded-xl border border-slate-800/80 bg-[#0d1520]/80">
                <h2 className="text-sm font-bold uppercase tracking-widest text-slate-300 border-b border-slate-800 pb-3 mb-6 flex items-center gap-2">
                  <Shield className="w-4 h-4 text-cyan-400" />
                  Change Password
                </h2>
                
                {passwordStatus && (
                  <div className={`p-4 mb-6 rounded-lg flex items-center gap-3 border ${
                    passwordStatus.type === 'error' 
                      ? 'bg-rose-500/10 border-rose-500/20 text-rose-400' 
                      : 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
                  }`}>
                    {passwordStatus.type === 'error' ? <AlertTriangle className="w-5 h-5" /> : <CheckCircle className="w-5 h-5" />}
                    <span className="text-sm font-medium">{passwordStatus.message}</span>
                  </div>
                )}

                <form onSubmit={handleChangePassword} className="space-y-5">
                  <div className="space-y-2">
                    <label className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Current Password</label>
                    <input
                      type="password"
                      required
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      className="w-full bg-[#0a0f1a] border border-slate-700 rounded-lg px-4 py-2.5 text-sm focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition-colors"
                      placeholder="••••••••"
                    />
                  </div>

                  <div className="space-y-2">
                    <label className="text-xs font-semibold text-slate-400 uppercase tracking-wider">New Password</label>
                    <input
                      type="password"
                      required
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      className="w-full bg-[#0a0f1a] border border-slate-700 rounded-lg px-4 py-2.5 text-sm focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition-colors"
                      placeholder="••••••••"
                    />
                  </div>

                  <div className="space-y-2">
                    <label className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Confirm New Password</label>
                    <input
                      type="password"
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      className="w-full bg-[#0a0f1a] border border-slate-700 rounded-lg px-4 py-2.5 text-sm focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 transition-colors"
                      placeholder="••••••••"
                    />
                  </div>

                  <div className="pt-2">
                    <button
                      type="submit"
                      disabled={isLoading}
                      className="bg-cyan-500 hover:bg-cyan-600 disabled:opacity-50 text-[#0a0f1a] font-bold text-xs uppercase tracking-wider px-6 py-3 rounded-lg transition-all flex items-center justify-center gap-2 w-full sm:w-auto"
                    >
                      {isLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Shield className="w-4 h-4" />}
                      Update Password
                    </button>
                  </div>
                </form>
              </div>
            </div>
          )}

          {/* API Integrations Tab (Placeholder) */}
          {activeTab === 'apikeys' && (
            <div className="space-y-6 max-w-3xl">
              <div className="glass-panel p-6 rounded-xl border border-slate-800/80 bg-[#0d1520]/80">
                <h2 className="text-sm font-bold uppercase tracking-widest text-slate-300 border-b border-slate-800 pb-3 mb-6">External Integrations</h2>
                
                <div className="space-y-4">
                  <div className="bg-[#121824] border border-slate-800 rounded-lg p-4 flex items-center justify-between opacity-70">
                    <div>
                      <h4 className="font-bold text-slate-200">VirusTotal API Key</h4>
                      <p className="text-xs text-slate-500 mt-1">Used for enriching IP addresses and file hashes.</p>
                    </div>
                    <button className="px-3 py-1.5 border border-slate-600 text-slate-400 rounded text-xs font-semibold hover:bg-slate-800">Configure</button>
                  </div>

                  <div className="bg-[#121824] border border-slate-800 rounded-lg p-4 flex items-center justify-between opacity-70">
                    <div>
                      <h4 className="font-bold text-slate-200">Qwen AI API Key</h4>
                      <p className="text-xs text-slate-500 mt-1">Required for Threat Hunting DSL generation and Executive Reports.</p>
                    </div>
                    <button className="px-3 py-1.5 border border-slate-600 text-slate-400 rounded text-xs font-semibold hover:bg-slate-800">Configure</button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* System Info Tab */}
          {activeTab === 'system' && (
            <div className="space-y-6 max-w-3xl">
              <div className="glass-panel p-6 rounded-xl border border-slate-800/80 bg-[#0d1520]/80">
                <h2 className="text-sm font-bold uppercase tracking-widest text-slate-300 border-b border-slate-800 pb-3 mb-6">NGAO SOC Platform Details</h2>
                
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-y-4 gap-x-8 text-sm">
                  <div>
                    <span className="text-slate-500 font-mono text-xs block mb-1">Platform Version</span>
                    <span className="font-bold text-slate-200">v1.2.4 (NGAO SOC)</span>
                  </div>
                  <div>
                    <span className="text-slate-500 font-mono text-xs block mb-1">Environment</span>
                    <span className="font-bold text-cyan-400">Production</span>
                  </div>
                  <div>
                    <span className="text-slate-500 font-mono text-xs block mb-1">Backend Framework</span>
                    <span className="font-bold text-slate-200">Django REST Framework</span>
                  </div>
                  <div>
                    <span className="text-slate-500 font-mono text-xs block mb-1">Frontend Core</span>
                    <span className="font-bold text-slate-200">React 18 / Vite</span>
                  </div>
                  <div className="col-span-2 mt-4 pt-4 border-t border-slate-800">
                    <span className="text-slate-500 font-mono text-[10px] uppercase block text-center">Proprietary Technology • Developed for Enterprise SOC</span>
                  </div>
                </div>
              </div>
            </div>
          )}

        </div>
      </div>
    </div>
  );
}
