/* ===== SecureFS App Logic ===== */

let currentUser = null;
let loginData = null;
let shareFileId = null;
let threatsBlocked = 0;

// ===== AUTH =====
function toggleAuth(mode) {
    document.getElementById('login-form').classList.toggle('hidden', mode !== 'login');
    document.getElementById('register-form').classList.toggle('hidden', mode !== 'register');
    hideToast('auth-toast');
}

async function handleRegister(e) {
    e.preventDefault();
    const user = document.getElementById('reg-username').value.trim();
    const pass = document.getElementById('reg-password').value;
    if (!user || !pass) return;

    const fd = new FormData();
    fd.append('username', user);
    fd.append('password', pass);

    try {
        const res = await fetch('/register', { method: 'POST', body: fd });
        const data = await res.json();
        if (data.success) {
            showToast('auth-toast', 'Account created! Please sign in.', false);
            toggleAuth('login');
        } else {
            showToast('auth-toast', data.message, true);
        }
    } catch { showToast('auth-toast', 'Connection failed.', true); }
}

async function handleLogin(e) {
    e.preventDefault();
    const user = document.getElementById('login-username').value.trim();
    const pass = document.getElementById('login-password').value;

    const fd = new FormData();
    fd.append('username', user);
    fd.append('password', pass);

    // 2FA verification
    if (loginData && loginData.two_fa_required) {
        const code = document.getElementById('login-2fa').value.trim();
        fd.append('code', code);
        try {
            const res = await fetch('/verify-2fa', { method: 'POST', body: fd });
            const data = await res.json();
            if (data.success) { enterDashboard(user); }
            else { showToast('auth-toast', 'Invalid 2FA code.', true); }
        } catch { showToast('auth-toast', 'Verification failed.', true); }
        return;
    }

    try {
        const res = await fetch('/login', { method: 'POST', body: fd });
        const data = await res.json();
        if (data.success) {
            if (data.two_fa_required) {
                loginData = data;
                document.getElementById('twofa-group').classList.remove('hidden');
                showToast('auth-toast', 'Enter your 2FA code.', false);
            } else {
                enterDashboard(user);
            }
        } else {
            showToast('auth-toast', data.message, true);
        }
    } catch { showToast('auth-toast', 'Login failed.', true); }
}

// ===== DASHBOARD =====
function enterDashboard(username) {
    currentUser = username;
    document.getElementById('auth-screen').classList.add('hidden');
    document.getElementById('dashboard-screen').classList.remove('hidden');
    document.getElementById('user-display').textContent = username;
    document.getElementById('user-avatar').textContent = username.charAt(0).toUpperCase();
    loadFiles();
}

function logout() {
    currentUser = null;
    loginData = null;
    document.getElementById('auth-screen').classList.remove('hidden');
    document.getElementById('dashboard-screen').classList.add('hidden');
    document.getElementById('twofa-group').classList.add('hidden');
    document.getElementById('login-2fa').value = '';
    document.getElementById('login-username').value = '';
    document.getElementById('login-password').value = '';
}

async function loadFiles() {
    try {
        const res = await fetch('/files/' + currentUser);
        const files = await res.json();
        const tbody = document.getElementById('file-table-body');
        const empty = document.getElementById('empty-state');
        tbody.innerHTML = '';

        document.getElementById('stat-files').textContent = files.length;

        if (files.length === 0) {
            empty.classList.remove('hidden');
            return;
        }
        empty.classList.add('hidden');

        files.forEach(f => {
            const tr = document.createElement('tr');
            const sizeKB = (f.size / 1024).toFixed(1);
            const date = f.created_at ? f.created_at.split(' ')[0] : '—';
            tr.innerHTML = `
                <td style="font-weight:500">${escapeHtml(f.filename)}</td>
                <td>${sizeKB} KB</td>
                <td>${escapeHtml(f.owner)}</td>
                <td>${date}</td>
                <td>
                    <button class="action-btn" onclick="readFile(${f.id})" title="Read file contents">View</button>
                    <button class="action-btn" onclick="viewMetadata(${f.id})" title="View metadata">Details</button>
                    <button class="action-btn" onclick="downloadFile(${f.id})">Download</button>
                    <button class="action-btn action-btn-share" onclick="openShareModal(${f.id})">Share</button>
                </td>
            `;
            tbody.appendChild(tr);
        });
    } catch { console.error('Failed to load files'); }
}

// ===== FILE OPERATIONS =====
async function handleUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    showToast('dashboard-toast', 'Scanning & encrypting...', false);
    const fd = new FormData();
    fd.append('username', currentUser);
    fd.append('file', file);

    try {
        const res = await fetch('/upload', { method: 'POST', body: fd });
        const data = await res.json();
        if (data.success) {
            showToast('dashboard-toast', 'File uploaded & encrypted!', false);
            loadFiles();
        } else {
            threatsBlocked++;
            document.getElementById('stat-threats').textContent = threatsBlocked;
            showToast('dashboard-toast', 'BLOCKED: ' + data.message, true);
        }
    } catch { showToast('dashboard-toast', 'Upload failed.', true); }

    event.target.value = '';
}

function downloadFile(id) {
    window.open('/download/' + id + '/' + currentUser, '_blank');
}

// ===== SHARE =====
function openShareModal(id) {
    shareFileId = id;
    document.getElementById('share-modal').classList.remove('hidden');
    document.getElementById('share-target').value = '';
    document.getElementById('share-target').focus();
}

function closeShareModal() {
    document.getElementById('share-modal').classList.add('hidden');
    shareFileId = null;
}

async function confirmShare() {
    const target = document.getElementById('share-target').value.trim();
    if (!target) return;

    const fd = new FormData();
    fd.append('file_id', shareFileId);
    fd.append('owner', currentUser);
    fd.append('target', target);

    try {
        const res = await fetch('/share', { method: 'POST', body: fd });
        const data = await res.json();
        closeShareModal();
        showToast('dashboard-toast', data.message, !data.success);
    } catch {
        closeShareModal();
        showToast('dashboard-toast', 'Share failed.', true);
    }
}

// ===== 2FA =====
async function enable2FA() {
    const fd = new FormData();
    fd.append('username', currentUser);
    try {
        const res = await fetch('/enable-2fa', { method: 'POST', body: fd });
        const data = await res.json();
        if (data.success) {
            document.getElementById('twofa-setup').classList.remove('hidden');
            document.getElementById('twofa-secret').textContent = data.secret;
            document.getElementById('twofa-dot').className = 'security-dot dot-green';
            document.getElementById('twofa-badge').className = 'badge badge-green';
            document.getElementById('twofa-badge').textContent = 'Active';
            document.getElementById('btn-enable-2fa').classList.add('hidden');
            showToast('dashboard-toast', '2FA enabled!', false);
        }
    } catch { showToast('dashboard-toast', 'Failed to enable 2FA.', true); }
}

// ===== UTILITIES =====
function showToast(id, msg, isError) {
    const el = document.getElementById(id);
    el.textContent = msg;
    el.className = 'toast ' + (isError ? 'toast-error' : 'toast-success');
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.add('hidden'), 4000);
}

function hideToast(id) {
    document.getElementById(id).classList.add('hidden');
}

function escapeHtml(str) {
    const d = document.createElement('div');
    d.textContent = str;
    return d.innerHTML;
}

// ===== READ FILE =====
async function readFile(id) {
    showToast('dashboard-toast', 'Decrypting file...', false);
    try {
        const res = await fetch('/read/' + id + '/' + currentUser);
        const data = await res.json();
        if (data.success) {
            document.getElementById('read-filename').textContent = data.filename;
            const contentEl = document.getElementById('read-content');
            
            if (data.binary && data.previewable) {
                // PDF or Image — embed directly
                if (data.is_image) {
                    contentEl.innerHTML = `<img src="${data.preview_url}" style="max-width:100%;border-radius:8px" alt="${escapeHtml(data.filename)}">`;
                } else {
                    // PDF — use iframe
                    contentEl.innerHTML = `<iframe src="${data.preview_url}" style="width:100%;height:500px;border:none;border-radius:8px;background:#fff"></iframe>`;
                }
            } else if (data.binary) {
                // Non-viewable binary
                contentEl.innerHTML = `<div style="text-align:center;padding:2rem;color:var(--text-2)">
                    <p style="font-size:1rem;font-weight:600;color:var(--text-1)">Cannot preview this file type</p>
                    <p style="font-size:0.8rem;margin-top:0.5rem">Size: ${data.size}. Use <strong>Download</strong> to open it.</p>
                </div>`;
            } else {
                // Text file — show content
                contentEl.textContent = data.content;
            }
            
            document.getElementById('read-modal').classList.remove('hidden');
            hideToast('dashboard-toast');
        } else {
            showToast('dashboard-toast', data.message, true);
        }
    } catch { showToast('dashboard-toast', 'Failed to read file.', true); }
}

function closeReadModal() {
    document.getElementById('read-modal').classList.add('hidden');
}

// ===== VIEW METADATA =====
async function viewMetadata(id) {
    try {
        const res = await fetch('/metadata/' + id + '/' + currentUser);
        const data = await res.json();
        if (data.success) {
            const m = data.metadata;
            let permHtml = m.permissions.map(p => 
                `<span style="display:inline-block;padding:0.2rem 0.5rem;background:var(--accent-dim);color:var(--accent);border-radius:6px;font-size:0.75rem;margin:0.2rem">${escapeHtml(p.user)} (${p.type})</span>`
            ).join('');
            
            document.getElementById('meta-content').innerHTML = `
                <div style="display:grid;grid-template-columns:120px 1fr;gap:0.6rem 1rem;align-items:start">
                    <span style="color:var(--text-2)">Filename</span>
                    <span style="font-weight:600">${escapeHtml(m.filename)}</span>
                    
                    <span style="color:var(--text-2)">Owner</span>
                    <span>${escapeHtml(m.owner)}</span>
                    
                    <span style="color:var(--text-2)">Size</span>
                    <span>${m.size_readable} (${m.size_bytes} bytes)</span>
                    
                    <span style="color:var(--text-2)">Created</span>
                    <span>${m.created_at || '—'}</span>
                    
                    <span style="color:var(--text-2)">Encryption</span>
                    <span style="color:var(--accent)">${m.encryption}</span>
                    
                    <span style="color:var(--text-2)">Vault Name</span>
                    <span style="font-family:monospace;font-size:0.8rem">${m.encrypted_name}</span>
                    
                    <span style="color:var(--text-2)">Access</span>
                    <div>${permHtml}</div>
                </div>
            `;
            document.getElementById('meta-modal').classList.remove('hidden');
        } else {
            showToast('dashboard-toast', data.message, true);
        }
    } catch { showToast('dashboard-toast', 'Failed to load metadata.', true); }
}

function closeMetaModal() {
    document.getElementById('meta-modal').classList.add('hidden');
}
